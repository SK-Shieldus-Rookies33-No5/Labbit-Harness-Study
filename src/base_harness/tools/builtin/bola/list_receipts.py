"""Private, bounded evidence for two-account GET cases.

Receipts record observations under credentials, never ownership or delegation.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from secrets import token_urlsafe
from threading import RLock
from typing import Any
from urllib.parse import urlsplit

from base_harness.bola_post_gate import prepared_request_digest
from base_harness.tools.auth import AuthContextStore, canonical_http_origin
from base_harness.tools.builtin.bola.provenance import attested_capture
from base_harness.tools.transactions import SCHEMA_VERSION, TransactionStore
from base_harness.types import CompactionPolicy, ToolContext, ToolOutput, ToolSpec

_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z", re.ASCII)
_MAX_BODY = 32_768
_MAX_ACCOUNTS = 20
_MAX_RUN_RECEIPTS = 8
_TTL = timedelta(minutes=5)


@dataclass(frozen=True, slots=True)
class BolaListReceipt:
    receipt_id: str
    run_id: str
    candidate_id: str
    account_id: str
    source_worker_id: str
    source_intent_id: str
    identity_transaction_id: str
    list_transaction_id: str
    observed_uuid: str
    auth_context_id: str
    auth_snapshot_id: str
    list_url: str
    object_id: str
    source_sha256: str
    response_sha256: str
    expires_at: datetime
    claimed_intent_id: str = ""


@dataclass(frozen=True, slots=True)
class BolaListClaim:
    run_id: str
    candidate_id: str
    intent_id: str
    approval_id: str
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
    approved_calls: tuple[tuple[str, int], ...]
    # Exact operator-approved URL, method, count, and distinct approval reference.
    approved_grants: tuple[tuple[str, str, int, str], ...] = ()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _captured(record: dict[str, Any], method: str, url: str, context_id: str) -> str:
    request, response, execution = (
        record.get(key) or {} for key in ("request", "response", "execution")
    )
    body = response.get("body") or {}
    headers = response.get("headers") or []
    if (
        request.get("method") != method
        or request.get("url") != url
        or request.get("auth_context_id") != context_id
        or not isinstance(response.get("status"), int)
        or response["status"] != 200
        or body.get("state") != "captured"
        or body.get("truncated") is not False
        or not isinstance(body.get("text"), str)
        or len(body["text"].encode()) > _MAX_BODY
        or execution.get("redirects") != []
        or execution.get("error") is not None
        or execution.get("timeout") is not False
        or any(
            isinstance(h, dict)
            and h.get("name", "").lower() in {"age", "x-cache", "x-cache-status"}
            for h in headers
        )
        or any(
            isinstance(h, dict) and h.get("name", "").lower() == "content-range"
            for h in headers
        )
        or any(
            isinstance(h, dict)
            and h.get("name", "").lower() == "cache-control"
            and any(
                word in h.get("value", "").lower() for word in ("max-age", "public", "s-maxage")
            )
            for h in headers
        )
    ):
        raise ValueError("incomplete, cached or mismatched capture")
    return body["text"]


def _sender_attested(
    traffic: TransactionStore, auth: AuthContextStore, worker: str, record: dict[str, Any]
) -> bool:
    """Verify the ordinary HTTP sender record when no proxy ingress exists."""
    request, execution = record.get("request") or {}, record.get("execution") or {}
    transaction_id = record.get("transaction_id")
    if (
        record.get("schema_version") != SCHEMA_VERSION
        or record.get("run_id") != worker
        or not isinstance(transaction_id, str)
        or traffic.get(worker, transaction_id) is not record
        or request.get("method") != "GET"
        or request.get("body") != {"state": "not_applicable", "text": "", "truncated": False}
        or request.get("query") != []
        or not isinstance(request.get("headers"), list)
        or not isinstance(execution.get("prepared_request_sha256"), str)
    ):
        return False
    try:
        sent = datetime.fromisoformat(execution["sent_at"])
        if sent.tzinfo is None or not timedelta(0) <= datetime.now(UTC) - sent <= _TTL:
            return False
        url = request["url"]
        headers = [(item["name"], item["value"]) for item in request["headers"]]
        if (
            auth.snapshot_id(request["auth_context_id"], url) != execution.get("auth_snapshot_id")
            or prepared_request_digest("GET", url, headers, b"")
            != execution["prepared_request_sha256"]
        ):
            return False
        sink = traffic.traffic_store
        if sink is not None:
            binding = traffic.get_worker_binding(worker)
            parent = binding[0] if binding is not None else worker
            stored = sink.get(run_id=parent, worker_run_id=worker, transaction_id=transaction_id)
            if stored is None or stored.source != "tool":
                return False
    except (AttributeError, KeyError, TypeError, ValueError):
        return False
    return True


def _attested(
    traffic: TransactionStore, auth: AuthContextStore, worker: str, record: dict[str, Any]
) -> bool:
    sink = traffic.traffic_store
    if sink is not None:
        binding = traffic.get_worker_binding(worker)
        parent = binding[0] if binding is not None else worker
        try:
            stored = sink.get(
                run_id=parent, worker_run_id=worker, transaction_id=record["transaction_id"]
            )
        except (AttributeError, KeyError, TypeError, ValueError):
            return False
        if stored is not None and stored.source == "proxy":
            return attested_capture(traffic, auth, worker, record)
    return _sender_attested(traffic, auth, worker, record)


class BolaListReceiptRegistry:
    """One run-local private store; worker source records can be discarded after pin."""

    def __init__(
        self, traffic: TransactionStore, auth: AuthContextStore, db_path: Path | None = None
    ) -> None:
        self.traffic = traffic
        self.auth = auth
        self.db_path = db_path
        self._receipts: dict[str, BolaListReceipt] = {}
        self._claims: dict[tuple[str, str], BolaListClaim] = {}
        self._selected_candidates: dict[str, str] = {}
        self._lock = RLock()
        if db_path is not None:
            db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with sqlite3.connect(db_path) as db:
                db.execute("PRAGMA journal_mode=DELETE")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS list_receipts "
                    "(receipt_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, "
                    "candidate_id TEXT NOT NULL, metadata_json TEXT NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS list_claims "
                    "(run_id TEXT NOT NULL, intent_id TEXT NOT NULL, "
                    "metadata_json TEXT NOT NULL, PRIMARY KEY(run_id, intent_id))"
                )
            db_path.chmod(0o600)

    def _persist_receipt(self, receipt: BolaListReceipt) -> None:
        if self.db_path is None:
            return
        metadata = asdict(receipt)
        metadata["expires_at"] = receipt.expires_at.isoformat()
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                "INSERT INTO list_receipts VALUES (?, ?, ?, ?)",
                (
                    receipt.receipt_id,
                    receipt.run_id,
                    receipt.candidate_id,
                    json.dumps(metadata, sort_keys=True),
                ),
            )

    def _persist_claim(
        self, claim: BolaListClaim, owner: BolaListReceipt, requester: BolaListReceipt
    ) -> None:
        if self.db_path is None:
            return
        with sqlite3.connect(self.db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            for receipt in (owner, requester):
                metadata = asdict(receipt)
                metadata["expires_at"] = receipt.expires_at.isoformat()
                cursor = db.execute(
                    "UPDATE list_receipts SET metadata_json=? WHERE receipt_id=? "
                    "AND json_extract(metadata_json, '$.claimed_intent_id')=''",
                    (json.dumps(metadata, sort_keys=True), receipt.receipt_id),
                )
                if cursor.rowcount != 1:
                    raise ValueError("durable receipt claim conflict")
            db.execute(
                "INSERT INTO list_claims VALUES (?, ?, ?)",
                (claim.run_id, claim.intent_id, json.dumps(asdict(claim), sort_keys=True)),
            )

    def bind_selected_candidate(self, worker_run_id: str, candidate_id: str) -> None:
        if not worker_run_id or not candidate_id:
            raise ValueError("selected candidate required")
        with self._lock:
            self._selected_candidates[worker_run_id] = candidate_id

    def clear_selected_candidate(self, worker_run_id: str) -> None:
        with self._lock:
            self._selected_candidates.pop(worker_run_id, None)

    def pin(
        self,
        worker_run_id: str,
        candidate_id: str,
        account_id: str,
        auth_context_id: str,
        identity_transaction_id: str,
        list_transaction_id: str,
    ) -> str:
        binding = self.traffic.get_worker_binding(worker_run_id)
        if binding is None or not all((candidate_id, account_id, auth_context_id)):
            raise ValueError("unbound list source")
        with self._lock:
            if self._selected_candidates.get(worker_run_id) != candidate_id:
                raise ValueError("candidate is not selected for this worker")
        run_id, intent_id = binding
        if identity_transaction_id == list_transaction_id:
            raise ValueError("identity and list transactions must differ")
        identity = self.traffic.get(worker_run_id, identity_transaction_id)
        listing = self.traffic.get(worker_run_id, list_transaction_id)
        if identity is None or listing is None:
            raise ValueError("source transactions must be in this worker")
        list_url = (listing.get("request") or {}).get("url")
        identity_url = (identity.get("request") or {}).get("url")
        if not isinstance(list_url, str) or not isinstance(identity_url, str):
            raise ValueError("missing source URL")
        origin = canonical_http_origin(list_url)
        if list_url != origin + "/api/accounts":
            raise ValueError("list must use exact queryless /api/accounts")
        if identity_url != origin + "/api/users/me":
            raise ValueError("identity must use exact queryless /api/users/me")
        # Workers name accounts by display alias; receipts hold the private account ID.
        account_id = self.auth.resolve_account_id(run_id, origin, account_id)
        if self.auth.acquire_account(run_id, origin, account_id) != auth_context_id:
            raise ValueError("account context mismatch")
        identity_text = _captured(identity, "GET", identity_url, auth_context_id)
        list_text = _captured(listing, "GET", list_url, auth_context_id)
        if not all(
            _attested(self.traffic, self.auth, worker_run_id, record)
            for record in (identity, listing)
        ):
            raise ValueError("source transactions lack wire attestation")
        identity_data = json.loads(identity_text, object_pairs_hook=_unique_object)
        observed = identity_data.get("id") if isinstance(identity_data, dict) else None
        if not isinstance(observed, str) or observed != self.auth.observed_principal_id(
            auth_context_id
        ):
            raise ValueError("observed UUID mismatch")
        listing_data = json.loads(list_text, object_pairs_hook=_unique_object)
        accounts = (
            listing_data
            if isinstance(listing_data, list)
            else (listing_data.get("accounts") if isinstance(listing_data, dict) else None)
        )
        if not isinstance(accounts, list) or not 1 <= len(accounts) <= _MAX_ACCOUNTS:
            raise ValueError("account list missing or over cap")
        ids = [item.get("id") if isinstance(item, dict) else None for item in accounts]
        if len(ids) != 1:
            raise ValueError("account list is not a singleton")
        if (
            not isinstance(ids[0], str)
            or not _SAFE_ID.fullmatch(ids[0])
            or self.traffic.candidate_contains_run_secret(worker_run_id, ids[0]) is not False
        ):
            raise ValueError("account object ID missing, ambiguous or unsafe")
        snapshot = (listing.get("execution") or {}).get("auth_snapshot_id")
        if (
            not isinstance(snapshot, str)
            or snapshot != self.auth.snapshot_id(auth_context_id, list_url)
            or (identity.get("execution") or {}).get("auth_snapshot_id") != snapshot
        ):
            raise ValueError("auth snapshot mismatch")
        receipt_id = "blr_" + token_urlsafe(24)
        receipt = BolaListReceipt(
            receipt_id,
            run_id,
            candidate_id,
            account_id,
            worker_run_id,
            intent_id,
            identity_transaction_id,
            list_transaction_id,
            observed,
            auth_context_id,
            snapshot,
            list_url,
            ids[0],
            _digest(listing),
            hashlib.sha256(list_text.encode()).hexdigest(),
            datetime.now(UTC) + _TTL,
        )
        with self._lock:
            if sum(r.run_id == run_id for r in self._receipts.values()) >= _MAX_RUN_RECEIPTS:
                raise ValueError("run receipt cap reached")
            if any(
                r.run_id == run_id and r.candidate_id == candidate_id and r.account_id == account_id
                for r in self._receipts.values()
            ):
                raise ValueError("duplicate account receipt")
            self._persist_receipt(receipt)
            self._receipts[receipt_id] = receipt
        return receipt_id

    def receipt(self, receipt_id: str) -> BolaListReceipt | None:
        with self._lock:
            item = self._receipts.get(receipt_id)
            return item if item is not None and datetime.now(UTC) < item.expires_at else None

    def list_receipts(self, run_id: str, candidate_id: str) -> tuple[BolaListReceipt, ...]:
        """Private planner view of fresh unclaimed receipts for one selected candidate."""
        with self._lock:
            now = datetime.now(UTC)
            return tuple(
                item
                for item in self._receipts.values()
                if item.run_id == run_id
                and item.candidate_id == candidate_id
                and not item.claimed_intent_id
                and now < item.expires_at
            )

    def _pair(
        self, run_id: str, candidate_id: str, template: str, owner_id: str, requester_id: str
    ) -> tuple[BolaListReceipt, BolaListReceipt, str, str]:
        owner, requester = self.receipt(owner_id), self.receipt(requester_id)
        if (
            owner is None
            or requester is None
            or owner_id == requester_id
            or owner.run_id != run_id
            or requester.run_id != run_id
            or owner.candidate_id != candidate_id
            or requester.candidate_id != candidate_id
            or owner.account_id == requester.account_id
            or owner.auth_context_id == requester.auth_context_id
            or owner.observed_uuid == requester.observed_uuid
            or owner.claimed_intent_id
            or requester.claimed_intent_id
        ):
            raise ValueError("receipt pair unavailable")
        if not isinstance(template, str) or template.count("{object}") != 1:
            raise ValueError("object template must have one placeholder")
        parts = urlsplit(template)
        if (
            parts.query
            or parts.fragment
            or parts.username
            or parts.password
            or not template.startswith(owner.list_url + "/{object}")
            or not template.startswith(requester.list_url + "/{object}")
            or not parts.path.startswith("/api/accounts/{object}")
            or parts.path.split("/").count("{object}") != 1
            or "%" in parts.path
            or canonical_http_origin(template) != canonical_http_origin(owner.list_url)
            or canonical_http_origin(template) != canonical_http_origin(requester.list_url)
        ):
            raise ValueError("unsafe object template")
        urls = (
            template.replace("{object}", owner.object_id),
            template.replace("{object}", requester.object_id),
        )
        for url in urls:
            parsed = urlsplit(url)
            if (
                parsed.query
                or parsed.fragment
                or parsed.scheme != parts.scheme
                or parsed.netloc != parts.netloc
                or parsed.path.count("/") != parts.path.count("/")
            ):
                raise ValueError("derived URL changed structure")
        return owner, requester, *urls

    def derive_pair(
        self,
        run_id: str,
        candidate_id: str,
        object_template: str,
        owner_receipt_id: str,
        requester_receipt_id: str,
    ) -> tuple[str, str]:
        with self._lock:
            _, _, owner_url, requester_url = self._pair(
                run_id, candidate_id, object_template, owner_receipt_id, requester_receipt_id
            )
            return owner_url, requester_url

    def claim_pair(
        self,
        run_id: str,
        candidate_id: str,
        intent_id: str,
        approval_id: str,
        object_template: str,
        owner_receipt_id: str,
        requester_receipt_id: str,
        approved_calls: dict[str, int],
        approved_grants: tuple[tuple[str, str, int, str], ...] | None = None,
    ) -> BolaListClaim:
        """Call only after the existing operator gate approved exact GET URLs and 2/1 counts."""
        with self._lock:
            owner, requester, owner_url, requester_url = self._pair(
                run_id, candidate_id, object_template, owner_receipt_id, requester_receipt_id
            )
            exact_grants = (
                (owner_url, "GET", 2),
                (requester_url, "GET", 1),
            )
            if (
                not intent_id
                or not approval_id
                or approved_grants is None
                or len(approved_grants) != 2
                or any(len(item) != 4 for item in approved_grants)
                or tuple(item[:3] for item in approved_grants) != exact_grants
                or any(not item[3] for item in approved_grants)
                or approved_grants[0][3] != approval_id
                or approved_grants[0][3] == approved_grants[1][3]
                or owner.source_intent_id == intent_id
                or requester.source_intent_id == intent_id
                or approved_calls != {owner_url: 2, requester_url: 1}
                or (run_id, intent_id) in self._claims
                or self.auth.acquire_account(
                    run_id, canonical_http_origin(owner.list_url), owner.account_id
                )
                != owner.auth_context_id
                or self.auth.acquire_account(
                    run_id, canonical_http_origin(requester.list_url), requester.account_id
                )
                != requester.auth_context_id
                or self.auth.snapshot_id(owner.auth_context_id, owner_url) != owner.auth_snapshot_id
                or self.auth.snapshot_id(requester.auth_context_id, requester_url)
                != requester.auth_snapshot_id
            ):
                raise ValueError("approval or live receipt binding mismatch")
            claim = BolaListClaim(
                run_id,
                candidate_id,
                intent_id,
                approval_id,
                owner_receipt_id,
                requester_receipt_id,
                owner_url,
                requester_url,
                owner.auth_context_id,
                requester.auth_context_id,
                owner.auth_snapshot_id,
                requester.auth_snapshot_id,
                owner.object_id,
                requester.object_id,
                tuple(sorted(approved_calls.items())),
                approved_grants,
            )
            claimed_owner = replace(owner, claimed_intent_id=intent_id)
            claimed_requester = replace(requester, claimed_intent_id=intent_id)
            self._persist_claim(claim, claimed_owner, claimed_requester)
            self._receipts[owner_receipt_id] = claimed_owner
            self._receipts[requester_receipt_id] = claimed_requester
            self._claims[(run_id, intent_id)] = claim
            return claim

    def claim_for(self, worker_run_id: str) -> BolaListClaim | None:
        binding = self.traffic.get_worker_binding(worker_run_id)
        if binding is None:
            return None
        with self._lock:
            return self._claims.get(binding)

    def validate_claim(self, claim: BolaListClaim) -> bool:
        with self._lock:
            if len(claim.approved_grants) != 2 or any(
                len(item) != 4 for item in claim.approved_grants
            ):
                return False
            expected = (
                (claim.owner_url, "GET", 2),
                (claim.requester_url, "GET", 1),
            )
            if (
                tuple(item[:3] for item in claim.approved_grants) != expected
                or claim.approved_grants[0][3] != claim.approval_id
                or not claim.approved_grants[1][3]
                or claim.approved_grants[1][3] == claim.approval_id
            ):
                return False
            return self._claims.get((claim.run_id, claim.intent_id)) == claim and all(
                (receipt := self._receipts.get(receipt_id)) is not None
                and receipt.claimed_intent_id == claim.intent_id
                and datetime.now(UTC) < receipt.expires_at
                for receipt_id in (claim.owner_receipt_id, claim.requester_receipt_id)
            )


# What the worker can do about each fixed rejection of BolaListReceiptRegistry.pin. Keys are
# the registry's own static messages; a rejection outside this table (a JSON error, a missing
# key) stays unexplained, so no response text or identifier is ever echoed. The checks
# themselves are unchanged: the text only says which one failed.
_NO_RETRY = "Do not retry in this worker; report REVIEW naming this reason."
PIN_REJECTIONS: dict[str, tuple[str, str]] = {
    "unbound list source": (
        "unbound_source",
        "candidate_id, account_id and auth_context_id must be non-empty and the worker bound "
        "to a run.",
    ),
    "candidate is not selected for this worker": (
        "candidate_not_selected",
        "candidate_id must be the host-selected BOLA candidate of this intent, shown in the "
        "worker instructions as 'Selected BOLA candidate'. An intent ID, a route or a guessed "
        "value is never a candidate ID, and an intent scheduled without bola_candidate_id "
        "cannot pin a receipt. " + _NO_RETRY,
    ),
    "identity and list transactions must differ": (
        "same_transaction",
        "Pass the GET /api/users/me transaction as identity_transaction_id and the GET "
        "/api/accounts transaction as list_transaction_id.",
    ),
    "source transactions must be in this worker": (
        "foreign_transaction",
        "Both IDs must be http_request transactions this worker sent in this run; an earlier "
        "worker's transaction cannot be pinned. Send both GETs here, then pin.",
    ),
    "missing source URL": ("missing_url", "A source transaction recorded no request URL."),
    "list must use exact queryless /api/accounts": (
        "list_url",
        "list_transaction_id must be a GET of exactly <origin>/api/accounts with no query.",
    ),
    "identity must use exact queryless /api/users/me": (
        "identity_url",
        "identity_transaction_id must be a GET of exactly <origin>/api/users/me with no "
        "query, at the same origin as the list.",
    ),
    "account context mismatch": (
        "context_mismatch",
        "auth_context_id is not the context currently acquired for account_id. Acquire it "
        "with auth_context_handoff (revalidate and publish if the lease expired), send both "
        "GETs with that context, then pin.",
    ),
    "incomplete, cached or mismatched capture": (
        "capture_unusable",
        "Each source must be a complete, uncached HTTP 200 GET sent with this "
        "auth_context_id, without a redirect, error or timeout, and at most 32768 bytes.",
    ),
    "source transactions lack wire attestation": (
        "attestation_expired",
        "Both GETs must have been sent by this worker within the last 5 minutes under the "
        "context's current session. Send /api/users/me and /api/accounts again and pin "
        "immediately, before other work.",
    ),
    "observed UUID mismatch": (
        "identity_mismatch",
        "The id in the /api/users/me response is not the identity published for this "
        "context. Publish the context from this worker's own identity GET first.",
    ),
    "account list missing or over cap": (
        "list_shape",
        "The response must be a JSON array of accounts, or an object with an accounts array, "
        "holding 1 to 20 items.",
    ),
    "account list is not a singleton": (
        "list_not_singleton",
        "This receipt names one object, so it needs a list with exactly one account; this "
        "account lists several. Pin an account that owns one object, or assess the route "
        "with same-worker owner, own and cross captures and bola_verify_case. " + _NO_RETRY,
    ),
    "account object ID missing, ambiguous or unsafe": (
        "object_id_unusable",
        "The single account has no plain string id (letters, digits, '-' or '_', at most 64 "
        "characters), or the id matches a secret of this run. " + _NO_RETRY,
    ),
    "auth snapshot mismatch": (
        "session_changed",
        "The session changed between the two GETs or since. Send both again under one "
        "unchanged context, then pin.",
    ),
    "run receipt cap reached": (
        "receipt_cap",
        "This run already holds its maximum of 8 list receipts. " + _NO_RETRY,
    ),
    "duplicate account receipt": (
        "duplicate_receipt",
        "A receipt for this candidate and account already exists; use that receipt ID.",
    ),
}
PIN_UNAVAILABLE = "Account list evidence unavailable"


def pin_rejection_text(exc: Exception) -> str:
    """Model-visible text for one pin rejection: a stable code and the remedy, or neither."""
    known = PIN_REJECTIONS.get(str(exc)) if type(exc) is ValueError else None
    if known is None:
        return PIN_UNAVAILABLE
    code, remedy = known
    return f"{PIN_UNAVAILABLE} [{code}]: {remedy}"


def bola_pin_account_list_tool(registry: BolaListReceiptRegistry) -> ToolSpec:
    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        try:
            receipt_id = registry.pin(
                context.run_id,
                args["candidate_id"],
                args["account_id"],
                args["auth_context_id"],
                args["identity_transaction_id"],
                args["list_transaction_id"],
            )
            return ToolOutput(json.dumps({"receipt_id": receipt_id}))
        except (KeyError, TypeError, ValueError) as exc:
            return ToolOutput(pin_rejection_text(exc), is_error=True)

    return ToolSpec(
        name="bola_pin_account_list",
        description=(
            "Pin one complete, attested GET /api/accounts response and same-worker "
            "GET /api/users/me identity under an acquired account context. "
            "Needs the intent's host-selected BOLA candidate ID, a list with exactly one "
            "account, and both GETs sent by this worker in the last 5 minutes. "
            "A rejection names its reason code. "
            "Returns only an opaque run-local receipt; it proves no ownership."
        ),
        parameters={
            "type": "object",
            "properties": {
                key: {"type": "string", "minLength": 1}
                for key in (
                    "candidate_id",
                    "account_id",
                    "auth_context_id",
                    "identity_transaction_id",
                    "list_transaction_id",
                )
            },
            "required": [
                "candidate_id",
                "account_id",
                "auth_context_id",
                "identity_transaction_id",
                "list_transaction_id",
            ],
            "additionalProperties": False,
        },
        handler=handler,
        compaction=CompactionPolicy(mode="pinned"),
    )
