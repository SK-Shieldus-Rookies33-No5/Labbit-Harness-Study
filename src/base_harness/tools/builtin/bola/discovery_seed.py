"""Trusted, two-stage account GET discovery; never an ownership assertion.

The model may select saved transaction IDs. Only the application supplies exact
approval references, and only this registry can promote an attested own-detail
capture to an ``approved_discovery_get`` source.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from secrets import token_urlsafe
from threading import RLock
from typing import Any
from urllib.parse import urlsplit

from base_harness.redaction import mask_text
from base_harness.tools.auth import AuthContextStore, canonical_http_origin
from base_harness.tools.builtin.bola.provenance import attested_capture
from base_harness.tools.transactions import TransactionStore
from base_harness.types import CompactionPolicy, ToolContext, ToolOutput, ToolSpec

_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z", re.ASCII)
_API_ROUTE_PAIR = re.compile(
    r'''\b(?:const|let|var)\s+[\w$]+\s*=\s*\{\s*accounts:\w+=>'''
    r'''(?P<api>[\w$]+)\("GET","/accounts".{0,500}?'''
    r'''\baccount:\w+=>\s*(?P=api)\("GET",`/accounts/\$\{''',
    re.DOTALL,
)
_TRANSACTIONS_ROUTE = re.compile(
    r'''\btransactions:\([\w$]+,[\w$]+\)=>'''
    r'''(?P<api>[\w$]+)\("GET",`/accounts/\$\{encodeURIComponent\([\w$]+\)\}/transactions`'''
    r''',\{query:[\w$]+\}\)''',
)
_TTL = timedelta(minutes=5)
_MAX_BODY = 32_768

# The app's permission gate owns the approval ledger. It returns the trusted
# issuance time for one exact GET/URL/ref, or None. Model arguments never do.
ApprovalLookup = Callable[[str, str, str, str, str], datetime | None]
ListReviewProvider = Callable[[dict[str, Any], ToolContext], "ApprovedSeedList | None"]
DetailReviewProvider = Callable[[dict[str, Any], ToolContext], "ApprovedSeedDetail | None"]


@dataclass(frozen=True, slots=True)
class ApprovedSeedList:
    root_run_id: str
    worker_run_id: str
    account_id: str
    auth_context_id: str
    js_source_worker_run_id: str
    js_transaction_id: str
    identity_transaction_id: str
    list_transaction_id: str
    identity_approval_ref: str
    list_approval_ref: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class ApprovedSeedDetail:
    receipt_id: str
    worker_run_id: str
    detail_transaction_id: str
    detail_approval_ref: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class SeedListReceipt:
    receipt_id: str
    root_run_id: str
    source_worker_run_id: str
    source_intent_id: str
    account_id: str
    auth_context_id: str
    auth_snapshot_id: str
    origin: str
    object_id: str
    identity_transaction_id: str
    list_transaction_id: str
    js_source_worker_run_id: str
    js_transaction_id: str
    js_capture_sha256: str
    identity_capture_sha256: str
    list_capture_sha256: str
    identity_approval_ref: str
    list_approval_ref: str
    created_at: datetime
    expires_at: datetime

    @property
    def detail_url(self) -> str:
        return self.origin + "/api/accounts/" + self.object_id

    @property
    def transactions_url(self) -> str:
        return self.detail_url + "/transactions"


@dataclass(frozen=True, slots=True)
class AccountDiscoverySeed:
    source_kind: str
    root_run_id: str
    worker_run_id: str
    source_intent_id: str
    transaction_id: str
    receipt_id: str
    account_id: str
    auth_context_id: str
    auth_snapshot_id: str
    detail_url: str
    object_id: str
    js_capture_sha256: str
    identity_transaction_id: str
    list_transaction_id: str
    detail_request_sha256: str
    detail_capture_sha256: str
    detail_durable_sha256: str
    detail_approval_ref: str
    created_at: datetime
    expires_at: datetime


def _unique_json(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _sent_at(record: dict[str, Any]) -> datetime:
    sent = datetime.fromisoformat(record["execution"]["sent_at"])
    if sent.tzinfo is None or not timedelta(0) <= datetime.now(UTC) - sent <= _TTL:
        raise ValueError("stale or invalid capture time")
    return sent


def _complete_json(record: dict[str, Any], method: str, url: str, context_id: str) -> Any:
    request, response, execution = (
        record.get(key) or {} for key in ("request", "response", "execution")
    )
    body = response.get("body") or {}
    headers = response.get("headers") or []
    if (
        request.get("method") != method or request.get("url") != url
        or request.get("auth_context_id") != context_id
        or request.get("query") != []
        or response.get("status") != 200
        or body.get("state") != "captured" or body.get("truncated") is not False
        or not isinstance(body.get("text"), str)
        or len(body["text"].encode()) > _MAX_BODY
        or execution.get("error") is not None or execution.get("timeout") is not False
        or execution.get("redirects") != []
        or any(
            isinstance(h, dict) and h.get("name", "").lower() in {
                "age", "x-cache", "x-cache-status", "content-range"
            }
            for h in headers
        )
        or any(
            isinstance(h, dict) and h.get("name", "").lower() == "cache-control"
            and any(word in h.get("value", "").lower()
                    for word in ("public", "max-age", "s-maxage"))
            for h in headers
        )
    ):
        raise ValueError("incomplete, cached or mismatched GET")
    _sent_at(record)
    return json.loads(body["text"], object_pairs_hook=_unique_json)


def _sha(record: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(
        record, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode()).hexdigest()


def _js_account_routes_grounded(source: str) -> bool:
    """Require one API client object and a call chain through the /api URL wrapper."""
    pair = _API_ROUTE_PAIR.search(source)
    if pair is None:
        return False
    api = re.escape(pair.group("api"))
    forwarding = re.search(
        rf"async function {api}\(s,o,f=\{{\}}\)\{{"
        rf".{{0,100}}?return await (?P<sender>[\w$]+)\(s,o,f\)",
        source,
        re.DOTALL,
    )
    if forwarding is None:
        return False
    sender = re.escape(forwarding.group("sender"))
    dispatch = re.search(
        rf"(?:async )?function {sender}\(s,o,.{{0,150}}?\)\{{"
        rf".{{0,1500}}?[\w$]+\((?P<url_builder>[\w$]+)\(o,f\),[\w$]+\)",
        source,
        re.DOTALL,
    )
    if dispatch is None:
        return False
    builder = re.escape(dispatch.group("url_builder"))
    build = re.search(
        rf"function {builder}\(s,o,.{{0,50}}?\)\{{"
        rf".{{0,400}}?\$\{{(?P<prefix>[\w$]+)\(s\)\}}",
        source,
        re.DOTALL,
    )
    if build is None:
        return False
    prefix = re.escape(build.group("prefix"))
    return re.search(
        rf"function {prefix}\(s\)\{{.{{0,250}}?`/api\$\{{[\w$]+\}}`",
        source,
        re.DOTALL,
    ) is not None


def _js_transactions_route_grounded(source: str) -> bool:
    pair = _API_ROUTE_PAIR.search(source)
    route = _TRANSACTIONS_ROUTE.search(source)
    return bool(
        pair is not None and route is not None
        and pair.group("api") == route.group("api")
        and _js_account_routes_grounded(source)
    )


class AccountDiscoverySeedRegistry:
    """Run-private stage receipts and one-use eligible detail source markers."""

    def __init__(
        self, store: TransactionStore, auth: AuthContextStore,
        approval_lookup: ApprovalLookup, db_path: Path | None = None,
    ) -> None:
        self.store = store
        self.auth = auth
        self.approval_lookup = approval_lookup
        self.db_path = db_path
        self._lists: dict[str, SeedListReceipt] = {}
        self._seeds: dict[tuple[str, str], AccountDiscoverySeed] = {}
        self._lock = RLock()
        if db_path is not None:
            db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with sqlite3.connect(db_path) as db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS discovery_lists "
                    "(receipt_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, "
                    "metadata_json TEXT NOT NULL)"
                )
                db.execute("CREATE TABLE IF NOT EXISTS discovery_seeds "
                           "(run_id TEXT NOT NULL, worker_id TEXT NOT NULL, tx_id TEXT NOT NULL, "
                           "metadata_json TEXT NOT NULL, PRIMARY KEY(worker_id, tx_id))")
            db_path.chmod(0o600)

    def _persist(self, table: str, item: SeedListReceipt | AccountDiscoverySeed) -> None:
        if self.db_path is None:
            return
        data = asdict(item)
        for key in ("created_at", "expires_at"):
            data[key] = data[key].isoformat()
        with sqlite3.connect(self.db_path) as db:
            if table == "discovery_lists":
                db.execute("INSERT INTO discovery_lists VALUES (?,?,?)", (
                    item.receipt_id, item.root_run_id, json.dumps(data, sort_keys=True),
                ))
            else:
                assert isinstance(item, AccountDiscoverySeed)
                db.execute("INSERT INTO discovery_seeds VALUES (?,?,?,?)", (
                    item.root_run_id, item.worker_run_id, item.transaction_id,
                    json.dumps(data, sort_keys=True),
                ))

    def _js_evidence(
        self, root_run_id: str, worker_run_id: str, transaction_id: str, origin: str,
    ) -> str:
        sink = self.store.traffic_store
        if sink is None:
            raise ValueError("durable JS capture unavailable")
        entry = sink.get(
            run_id=root_run_id, worker_run_id=worker_run_id,
            transaction_id=transaction_id,
        )
        if (
            entry is None or entry.source != "proxy"
            or entry.method != "GET" or entry.status_code != 200
        ):
            raise ValueError("JS source is not an actual complete capture")
        record = entry.record
        response = record.get("response") or {}
        execution = record.get("execution") or {}
        body = response.get("body") or {}
        url = entry.url
        if (
            canonical_http_origin(url) != origin
            or not urlsplit(url).path.endswith(".js")
            or body.get("state") != "captured" or body.get("truncated") is not False
            or not isinstance(body.get("text"), str)
            or execution.get("upstream_dispatched") is not True
            or execution.get("error") is not None
            or not _js_account_routes_grounded(body["text"])
        ):
            raise ValueError("JS does not ground account list/detail routes")
        return hashlib.sha256(body["text"].encode()).hexdigest()

    def list_route_lead(
        self, root_run_id: str, js_source_worker_run_id: str,
        js_transaction_id: str, origin: str,
    ) -> bool:
        try:
            self._js_evidence(root_run_id, js_source_worker_run_id, js_transaction_id, origin)
            return True
        except (AttributeError, KeyError, TypeError, ValueError):
            return False

    def transactions_route_lead(
        self, root_run_id: str, js_source_worker_run_id: str,
        js_transaction_id: str, origin: str,
    ) -> bool:
        try:
            self._js_evidence(
                root_run_id, js_source_worker_run_id, js_transaction_id, origin,
            )
            sink = self.store.traffic_store
            assert sink is not None
            entry = sink.get(
                run_id=root_run_id, worker_run_id=js_source_worker_run_id,
                transaction_id=js_transaction_id,
            )
            return bool(entry is not None and _js_transactions_route_grounded(
                entry.record["response"]["body"]["text"]
            ))
        except (AssertionError, AttributeError, KeyError, TypeError, ValueError):
            return False

    def _approval_time(
        self, root_run_id: str, worker_run_id: str, url: str,
        approval_ref: str, sent: datetime,
    ) -> datetime:
        issued = self.approval_lookup(root_run_id, worker_run_id, "GET", url, approval_ref)
        if (
            not isinstance(issued, datetime) or issued.tzinfo is None
            or not issued <= sent <= datetime.now(UTC)
        ):
            raise ValueError("exact GET approval is unavailable")
        return issued

    def pin_list(self, review: ApprovedSeedList) -> SeedListReceipt:
        if not isinstance(review, ApprovedSeedList):
            raise ValueError("invalid stage-one review")
        now = datetime.now(UTC)
        binding = self.store.get_worker_binding(review.worker_run_id)
        if review.identity_transaction_id == review.list_transaction_id:
            raise ValueError("identity and list transactions must differ")
        if (
            binding is None or binding[0] != review.root_run_id
            or not all((review.account_id, review.auth_context_id,
                        review.identity_approval_ref, review.list_approval_ref))
            or review.expires_at.tzinfo is None or not now < review.expires_at <= now + _TTL
        ):
            raise ValueError("invalid stage-one discovery scope")
        identity = self.store.get(review.worker_run_id, review.identity_transaction_id)
        listing = self.store.get(review.worker_run_id, review.list_transaction_id)
        if identity is None or listing is None:
            raise ValueError("stage-one GETs must be captured by this worker")
        identity_url = (identity.get("request") or {}).get("url")
        list_url = (listing.get("request") or {}).get("url")
        if not isinstance(identity_url, str) or not isinstance(list_url, str):
            raise ValueError("stage-one URL missing")
        origin = canonical_http_origin(list_url)
        # Workers name accounts by display alias; receipts hold the private account ID.
        account_id = self.auth.resolve_account_id(review.root_run_id, origin, review.account_id)
        if (
            identity_url != origin + "/api/users/me"
            or list_url != origin + "/api/accounts"
            or self.auth.acquire_account(review.root_run_id, origin, account_id)
            != review.auth_context_id
        ):
            raise ValueError("stage-one account or URL mismatch")
        js_sha = self._js_evidence(
            review.root_run_id, review.js_source_worker_run_id,
            review.js_transaction_id, origin,
        )
        identity_data = _complete_json(identity, "GET", identity_url, review.auth_context_id)
        list_data = _complete_json(listing, "GET", list_url, review.auth_context_id)
        if not all(attested_capture(
            self.store, self.auth, review.worker_run_id, item,
        ) for item in (identity, listing)):
            raise ValueError("stage-one proxy attestation missing")
        if (
            not isinstance(identity_data, dict)
            or identity_data.get("id") != self.auth.observed_principal_id(review.auth_context_id)
        ):
            raise ValueError("identity evidence mismatch")
        accounts = (
            list_data if isinstance(list_data, list)
            else list_data.get("accounts") if isinstance(list_data, dict) else None
        )
        if not isinstance(accounts, list) or len(accounts) != 1:
            raise ValueError("account list must contain exactly one object")
        object_id = accounts[0].get("id") if isinstance(accounts[0], dict) else None
        if (
            not isinstance(object_id, str) or not _SAFE_ID.fullmatch(object_id)
            or mask_text(object_id) != object_id
            or self.store.candidate_contains_run_secret(
                review.worker_run_id, object_id
            ) is not False
        ):
            raise ValueError("unsafe or ambiguous account ID")
        snapshot = self.auth.snapshot_id(review.auth_context_id, list_url)
        if (
            (identity.get("execution") or {}).get("auth_snapshot_id") != snapshot
            or (listing.get("execution") or {}).get("auth_snapshot_id") != snapshot
        ):
            raise ValueError("stage-one auth snapshot mismatch")
        identity_approved = self._approval_time(
            review.root_run_id, review.worker_run_id,
            identity_url, review.identity_approval_ref, _sent_at(identity),
        )
        list_approved = self._approval_time(
            review.root_run_id, review.worker_run_id,
            list_url, review.list_approval_ref, _sent_at(listing),
        )
        if not all((
            self.store.matches_proxy_response(
                review.worker_run_id, tx, record, approved,
            )
            for tx, record, approved in (
                (review.identity_transaction_id, identity, identity_approved),
                (review.list_transaction_id, listing, list_approved),
            )
        )):
            raise ValueError("stage-one sender/proxy response differs or predates approval")
        created = datetime.now(UTC)
        receipt = SeedListReceipt(
            receipt_id="bsl_" + token_urlsafe(18), root_run_id=review.root_run_id,
            source_worker_run_id=review.worker_run_id, source_intent_id=binding[1],
            account_id=account_id, auth_context_id=review.auth_context_id,
            auth_snapshot_id=snapshot, origin=origin, object_id=object_id,
            identity_transaction_id=review.identity_transaction_id,
            list_transaction_id=review.list_transaction_id,
            js_source_worker_run_id=review.js_source_worker_run_id,
            js_transaction_id=review.js_transaction_id, js_capture_sha256=js_sha,
            identity_capture_sha256=_sha(identity), list_capture_sha256=_sha(listing),
            identity_approval_ref=review.identity_approval_ref,
            list_approval_ref=review.list_approval_ref,
            created_at=created, expires_at=min(review.expires_at, created + _TTL),
        )
        with self._lock:
            if any(
                item.root_run_id == receipt.root_run_id
                and item.account_id == receipt.account_id
                and item.expires_at > created
                for item in self._lists.values()
            ):
                raise ValueError("active discovery list already pinned")
            self._persist("discovery_lists", receipt)
            self._lists[receipt.receipt_id] = receipt
        return receipt

    def pin_detail(self, review: ApprovedSeedDetail) -> AccountDiscoverySeed:
        if not isinstance(review, ApprovedSeedDetail):
            raise ValueError("invalid stage-two review")
        now = datetime.now(UTC)
        with self._lock:
            receipt = self._lists.get(review.receipt_id)
        if (
            receipt is None or receipt.expires_at <= now
            or review.expires_at.tzinfo is None or not now < review.expires_at <= now + _TTL
            or not review.detail_approval_ref
        ):
            raise ValueError("stage-one receipt unavailable")
        binding = self.store.get_worker_binding(review.worker_run_id)
        if binding is None or binding[0] != receipt.root_run_id:
            raise ValueError("stage-two worker is not bound to the same run")
        detail = self.store.get(review.worker_run_id, review.detail_transaction_id)
        if detail is None:
            raise ValueError("detail must be captured by this worker")
        data = _complete_json(detail, "GET", receipt.detail_url, receipt.auth_context_id)
        if (
            not isinstance(data, dict) or data.get("id") != receipt.object_id
            or not attested_capture(self.store, self.auth, review.worker_run_id, detail)
            or self.auth.acquire_account(
                receipt.root_run_id, receipt.origin, receipt.account_id
            ) != receipt.auth_context_id
            or self.auth.snapshot_id(receipt.auth_context_id, receipt.detail_url)
            != receipt.auth_snapshot_id
            or (detail.get("execution") or {}).get("auth_snapshot_id")
            != receipt.auth_snapshot_id
        ):
            raise ValueError("detail evidence or auth snapshot mismatch")
        approved_at = self._approval_time(
            receipt.root_run_id, review.worker_run_id, receipt.detail_url,
            review.detail_approval_ref, _sent_at(detail),
        )
        if approved_at <= receipt.created_at:
            raise ValueError("detail approval must follow list ID discovery")
        if not self.store.matches_proxy_response(
            review.worker_run_id, review.detail_transaction_id, detail, approved_at,
        ):
            raise ValueError("detail sender/proxy response differs or predates approval")
        request_sha = (detail.get("execution") or {}).get("prepared_request_sha256")
        if not isinstance(request_sha, str) or len(request_sha) != 64:
            raise ValueError("detail request digest missing")
        durable = self._durable_detail(
            receipt.root_run_id, review.worker_run_id,
            review.detail_transaction_id, receipt.detail_url, request_sha,
        )
        if durable is None:
            raise ValueError("durable detail capture unavailable")
        created = datetime.now(UTC)
        seed = AccountDiscoverySeed(
            source_kind="approved_discovery_get", root_run_id=receipt.root_run_id,
            worker_run_id=review.worker_run_id, source_intent_id=binding[1],
            transaction_id=review.detail_transaction_id, receipt_id=receipt.receipt_id,
            account_id=receipt.account_id, auth_context_id=receipt.auth_context_id,
            auth_snapshot_id=receipt.auth_snapshot_id, detail_url=receipt.detail_url,
            object_id=receipt.object_id, js_capture_sha256=receipt.js_capture_sha256,
            identity_transaction_id=receipt.identity_transaction_id,
            list_transaction_id=receipt.list_transaction_id,
            detail_request_sha256=request_sha, detail_capture_sha256=_sha(detail),
            detail_durable_sha256=_sha(durable.record),
            detail_approval_ref=review.detail_approval_ref, created_at=created,
            expires_at=min(receipt.expires_at, review.expires_at, created + _TTL),
        )
        with self._lock:
            key = (seed.worker_run_id, seed.transaction_id)
            if key in self._seeds:
                raise ValueError("detail source is already registered")
            self._persist("discovery_seeds", seed)
            self._seeds[key] = seed
        return seed

    def pin_transactions(self, review: ApprovedSeedDetail) -> AccountDiscoverySeed:
        """Promote only an exact, approved own transactions GET to a source.

        The page has no account ID. Its route ID is bound to a prior singleton
        account-list receipt; this is request provenance, not ownership proof.
        """
        if not isinstance(review, ApprovedSeedDetail):
            raise ValueError("invalid transactions review")
        now = datetime.now(UTC)
        with self._lock:
            receipt = self._lists.get(review.receipt_id)
        if (
            receipt is None or receipt.expires_at <= now
            or review.expires_at.tzinfo is None or not now < review.expires_at <= now + _TTL
            or not review.detail_approval_ref
        ):
            raise ValueError("stage-one receipt unavailable")
        binding = self.store.get_worker_binding(review.worker_run_id)
        if binding is None or binding[0] != receipt.root_run_id:
            raise ValueError("transactions worker is not bound to the same run")
        record = self.store.get(review.worker_run_id, review.detail_transaction_id)
        if record is None:
            raise ValueError("transactions GET must be captured by this worker")
        exact_url = receipt.transactions_url
        data = _complete_json(record, "GET", exact_url, receipt.auth_context_id)
        response_headers = (record.get("response") or {}).get("headers") or []
        if (
            not isinstance(data, dict)
            or set(data) != {"items", "nextCursor", "totalCount"}
            or not isinstance(data["items"], list)
            or len(data["items"]) > 100
            or data["nextCursor"] is not None
            and not isinstance(data["nextCursor"], str)
            or type(data["totalCount"]) is not int
            or data["totalCount"] < len(data["items"])
            or not any(
                isinstance(header, dict)
                and header.get("name", "").lower() == "content-type"
                and header.get("value", "").split(";", 1)[0].strip().lower()
                == "application/json"
                for header in response_headers
            )
            or not attested_capture(self.store, self.auth, review.worker_run_id, record)
            or self.auth.acquire_account(
                receipt.root_run_id, receipt.origin, receipt.account_id
            ) != receipt.auth_context_id
            or self.auth.snapshot_id(receipt.auth_context_id, exact_url)
            != receipt.auth_snapshot_id
            or (record.get("execution") or {}).get("auth_snapshot_id")
            != receipt.auth_snapshot_id
        ):
            raise ValueError("transactions response or auth snapshot mismatch")
        approved_at = self._approval_time(
            receipt.root_run_id, review.worker_run_id, exact_url,
            review.detail_approval_ref, _sent_at(record),
        )
        if approved_at <= receipt.created_at:
            raise ValueError("transactions approval must follow list ID discovery")
        if not self.store.matches_proxy_response(
            review.worker_run_id, review.detail_transaction_id, record, approved_at,
        ):
            raise ValueError("transactions sender/proxy response differs or predates approval")
        request_sha = (record.get("execution") or {}).get("prepared_request_sha256")
        if not isinstance(request_sha, str) or len(request_sha) != 64:
            raise ValueError("transactions request digest missing")
        durable = self._durable_detail(
            receipt.root_run_id, review.worker_run_id,
            review.detail_transaction_id, exact_url, request_sha,
        )
        if durable is None:
            raise ValueError("durable transactions capture unavailable")
        created = datetime.now(UTC)
        seed = AccountDiscoverySeed(
            source_kind="approved_discovery_get", root_run_id=receipt.root_run_id,
            worker_run_id=review.worker_run_id, source_intent_id=binding[1],
            transaction_id=review.detail_transaction_id, receipt_id=receipt.receipt_id,
            account_id=receipt.account_id, auth_context_id=receipt.auth_context_id,
            auth_snapshot_id=receipt.auth_snapshot_id, detail_url=exact_url,
            object_id=receipt.object_id, js_capture_sha256=receipt.js_capture_sha256,
            identity_transaction_id=receipt.identity_transaction_id,
            list_transaction_id=receipt.list_transaction_id,
            detail_request_sha256=request_sha, detail_capture_sha256=_sha(record),
            detail_durable_sha256=_sha(durable.record),
            detail_approval_ref=review.detail_approval_ref, created_at=created,
            expires_at=min(receipt.expires_at, review.expires_at, created + _TTL),
        )
        with self._lock:
            key = (seed.worker_run_id, seed.transaction_id)
            if key in self._seeds:
                raise ValueError("transactions source is already registered")
            self._persist("discovery_seeds", seed)
            self._seeds[key] = seed
        return seed

    def _durable_detail(
        self, root_run_id: str, worker_run_id: str, transaction_id: str,
        exact_url: str, request_sha: str,
    ) -> Any | None:
        sink = self.store.traffic_store
        if sink is None:
            return None
        entry = sink.get(
            run_id=root_run_id, worker_run_id=worker_run_id,
            transaction_id=transaction_id,
        )
        if (
            entry is None or entry.source != "proxy" or entry.method != "GET"
            or entry.url != exact_url or entry.status_code != 200
            or (entry.record.get("execution") or {}).get("upstream_dispatched") is not True
            or (entry.record.get("execution") or {}).get("proxy_request_sha256")
            != request_sha
        ):
            return None
        return entry

    def get_list_receipt(self, receipt_id: str) -> SeedListReceipt | None:
        with self._lock:
            receipt = self._lists.get(receipt_id)
        return receipt if receipt is not None and receipt.expires_at > datetime.now(UTC) else None

    def list_receipts(self, root_run_id: str) -> tuple[SeedListReceipt, ...]:
        now = datetime.now(UTC)
        with self._lock:
            return tuple(item for item in self._lists.values()
                         if item.root_run_id == root_run_id and item.expires_at > now)

    def eligible(self, worker_run_id: str, transaction_id: str) -> AccountDiscoverySeed | None:
        with self._lock:
            seed = self._seeds.get((worker_run_id, transaction_id))
        if seed is None or seed.expires_at <= datetime.now(UTC):
            return None
        record = self.store.get(worker_run_id, transaction_id)
        if record is not None:
            return seed if _sha(record) == seed.detail_capture_sha256 else None
        durable = self._durable_detail(
            seed.root_run_id, worker_run_id, transaction_id,
            seed.detail_url, seed.detail_request_sha256,
        )
        return (
            seed if durable is not None
            and _sha(durable.record) == seed.detail_durable_sha256 else None
        )

    def eligible_ids(self, worker_run_id: str) -> frozenset[str]:
        with self._lock:
            ids = [tx_id for (worker, tx_id) in self._seeds if worker == worker_run_id]
        return frozenset(tx_id for tx_id in ids if self.eligible(worker_run_id, tx_id))


# The application's review provider answers "no" without a reason (it reads the planner's
# pending discovery stage and the operator's approvals). The text names every condition it
# checks so a worker stops guessing IDs; it echoes no argument and changes no check.
# BUG-22: live planners named this tool in ordinary bola_idor intents, where no stage is open;
# the text also says what such a worker can still do instead of only stopping it.
STAGE_ONE_UNAVAILABLE = (
    "REVIEW: exact stage-one approval unavailable [stage_not_open]: this tool works only in "
    "the intent the planner opened as the list stage of an approved discovery case, for that "
    "stage's accounts, with the JavaScript source worker and transaction IDs assigned to "
    "that stage, and with one operator-approved GET each for the identity and list URLs "
    "bound to this intent. A task that only mentions this tool opens no stage. Do not retry "
    "with other IDs; report REVIEW naming this reason. The identity and list GETs you "
    "captured stay ordinary evidence: report their transaction IDs and whether each list "
    "holds exactly one account. A read case needs no seed receipt: bola_verify_case takes "
    "an owner baseline, a requester-own baseline and a cross GET sent back-to-back."
)
_STAGE_ONLY = (
    " Works only in an intent the planner opened as this discovery stage (its tools are "
    "http_request, auth_context_handoff and this tool); anywhere else it returns "
    "stage_not_open and records nothing."
)
_NO_RETRY = "Do not retry with other IDs; report REVIEW naming this code."
_CAPTURE_AGAIN = "Send the GET again under the stage approval and pin immediately."
# Each pin rejection (a plain ValueError with one of these fixed texts) -> code and remedy.
_SEED_REJECTIONS: dict[str, tuple[str, str]] = {
    "identity and list transactions must differ": (
        "same_transaction",
        "identity_transaction_id is this worker's GET /api/users/me and list_transaction_id "
        "its GET /api/accounts, sent with the same auth_context_id; cite two different "
        "captures.",
    ),
    "invalid stage-one discovery scope": (
        "scope_invalid", "The stage review is incomplete or expired. " + _NO_RETRY,
    ),
    "stage-one GETs must be captured by this worker": (
        "capture_missing",
        "Both IDs must be GETs this worker sent in this intent (an http_request "
        "transaction_id, not an auth_context_handoff or another worker's ID).",
    ),
    "stage-one URL missing": ("capture_missing", "A cited capture has no request URL."),
    "stage-one account or URL mismatch": (
        "url_or_account_mismatch",
        "The identity GET must be the exact queryless <origin>/api/users/me and the list GET "
        "the exact queryless <origin>/api/accounts, both sent with the auth_context_id "
        "currently acquired for account_id (use the account label the stage names).",
    ),
    "durable JS capture unavailable": (
        "js_source_unusable",
        "js_source_worker_run_id and js_transaction_id must be the stage's JavaScript lead "
        "exactly as the planner assigned it. " + _NO_RETRY,
    ),
    "JS source is not an actual complete capture": (
        "js_source_unusable",
        "js_source_worker_run_id and js_transaction_id must be the stage's JavaScript lead "
        "exactly as the planner assigned it. " + _NO_RETRY,
    ),
    "JS does not ground account list/detail routes": (
        "js_source_unusable",
        "js_source_worker_run_id and js_transaction_id must be the stage's JavaScript lead "
        "exactly as the planner assigned it. " + _NO_RETRY,
    ),
    "incomplete, cached or mismatched GET": (
        "capture_unusable",
        "Each GET must be a complete, uncached HTTP 200 JSON response to the exact queryless "
        "URL, sent with this auth_context_id, without a redirect, error or timeout, at most "
        "32768 bytes.",
    ),
    "duplicate JSON key": ("capture_unusable", "A response repeats a JSON key. " + _NO_RETRY),
    "stale or invalid capture time": (
        "capture_stale",
        "Every cited GET must have been sent in the last 5 minutes. " + _CAPTURE_AGAIN,
    ),
    "stage-one proxy attestation missing": (
        "attestation_missing",
        "Both GETs must be wire-attested captures this worker sent with http_request in this "
        "intent. " + _CAPTURE_AGAIN,
    ),
    "identity evidence mismatch": (
        "identity_mismatch",
        "The id in the /api/users/me response is not the identity published for this "
        "context. Acquire the context with auth_context_handoff action=ensure and send both "
        "GETs with it.",
    ),
    "account list must contain exactly one object": (
        "list_not_singleton",
        "The /api/accounts response must hold exactly one account; this account lists none "
        "or several. " + _NO_RETRY,
    ),
    "unsafe or ambiguous account ID": (
        "object_id_unusable",
        "The single account has no plain string id (letters, digits, '-' or '_', at most 64 "
        "characters), or the id matches a secret of this run. " + _NO_RETRY,
    ),
    "stage-one auth snapshot mismatch": (
        "session_changed",
        "The session changed between or since the two GETs. Send both again under one "
        "unchanged context, then pin.",
    ),
    "exact GET approval is unavailable": (
        "approval_missing",
        "Each GET must use this intent's operator-approved exact URL grant and be sent after "
        "it was issued. " + _NO_RETRY,
    ),
    "stage-one sender/proxy response differs or predates approval": (
        "proxy_mismatch",
        "The proxy saw a different response, or the GET predates its approval. "
        + _CAPTURE_AGAIN,
    ),
    "active discovery list already pinned": (
        "duplicate_receipt",
        "This account already holds an active list receipt in this run; use that receipt.",
    ),
    "stage-one receipt unavailable": (
        "receipt_unavailable",
        "receipt_id must be the active list receipt this stage names; receipts expire after 5 "
        "minutes. " + _NO_RETRY,
    ),
    "stage-two worker is not bound to the same run": (
        "scope_invalid", "The stage review is incomplete or expired. " + _NO_RETRY,
    ),
    "transactions worker is not bound to the same run": (
        "scope_invalid", "The stage review is incomplete or expired. " + _NO_RETRY,
    ),
    "detail must be captured by this worker": (
        "capture_missing",
        "detail_transaction_id must be an http_request GET this worker sent in this intent.",
    ),
    "transactions GET must be captured by this worker": (
        "capture_missing",
        "detail_transaction_id must be an http_request GET this worker sent in this intent.",
    ),
    "detail evidence or auth snapshot mismatch": (
        "detail_mismatch",
        "The GET must be the receipt's exact detail URL, sent with the receipt's context "
        "under an unchanged session, and return the receipt's object id.",
    ),
    "transactions response or auth snapshot mismatch": (
        "detail_mismatch",
        "The GET must be the receipt's exact transactions URL, sent with the receipt's "
        "context under an unchanged session, and return one JSON page with exactly items, "
        "nextCursor and totalCount.",
    ),
    "detail approval must follow list ID discovery": (
        "approval_order",
        "The detail GET's approval must be issued after the list receipt. " + _NO_RETRY,
    ),
    "transactions approval must follow list ID discovery": (
        "approval_order",
        "The transactions GET's approval must be issued after the list receipt. " + _NO_RETRY,
    ),
    "detail sender/proxy response differs or predates approval": (
        "proxy_mismatch",
        "The proxy saw a different response, or the GET predates its approval. "
        + _CAPTURE_AGAIN,
    ),
    "transactions sender/proxy response differs or predates approval": (
        "proxy_mismatch",
        "The proxy saw a different response, or the GET predates its approval. "
        + _CAPTURE_AGAIN,
    ),
    "detail request digest missing": (
        "durable_capture_missing", "The GET has no durable proxy capture. " + _CAPTURE_AGAIN,
    ),
    "transactions request digest missing": (
        "durable_capture_missing", "The GET has no durable proxy capture. " + _CAPTURE_AGAIN,
    ),
    "durable detail capture unavailable": (
        "durable_capture_missing", "The GET has no durable proxy capture. " + _CAPTURE_AGAIN,
    ),
    "durable transactions capture unavailable": (
        "durable_capture_missing", "The GET has no durable proxy capture. " + _CAPTURE_AGAIN,
    ),
    "detail source is already registered": (
        "duplicate_source", "This capture is already a registered source; use its receipt.",
    ),
    "transactions source is already registered": (
        "duplicate_source", "This capture is already a registered source; use its receipt.",
    ),
}


def seed_rejection_text(prefix: str, exc: Exception) -> str:
    """Model-visible text of one pin rejection: a stable code and its remedy, or the bare
    prefix for a rejection without a fixed text (an auth store error, say)."""
    known = _SEED_REJECTIONS.get(str(exc)) if type(exc) is ValueError else None
    if known is None:
        return prefix
    code, remedy = known
    return f"{prefix} [{code}]: {remedy}"

def bola_discovery_seed_tools(
    registry: AccountDiscoverySeedRegistry,
    list_review_provider: ListReviewProvider,
    detail_review_provider: DetailReviewProvider,
) -> tuple[ToolSpec, ...]:
    """Model chooses existing IDs; the application supplies trusted approvals."""

    def list_handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        review = list_review_provider(args, context)
        if review is None or review.worker_run_id != context.run_id:
            return ToolOutput(STAGE_ONE_UNAVAILABLE, is_error=True)
        try:
            receipt = registry.pin_list(review)
            # The receipt keeps the private ID; the worker only ever sees its label.
            label = registry.auth.account_label(
                receipt.root_run_id, receipt.origin, receipt.account_id,
            )
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            return ToolOutput(seed_rejection_text(
                "REVIEW: account list discovery evidence incomplete", exc,
            ), is_error=True)
        return ToolOutput(json.dumps({
            "receipt_id": receipt.receipt_id, "account_id": label,
            "object_id": receipt.object_id, "detail_url": receipt.detail_url,
            "source_kind": "approved_discovery_get_pending",
        }))

    def detail_handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        review = detail_review_provider(args, context)
        if review is None or review.worker_run_id != context.run_id:
            return ToolOutput("REVIEW: exact stage-two approval unavailable", is_error=True)
        try:
            seed = registry.pin_detail(review)
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            return ToolOutput(seed_rejection_text(
                "REVIEW: approved detail discovery evidence incomplete", exc,
            ), is_error=True)
        return ToolOutput(json.dumps({
            "source_kind": seed.source_kind, "transaction_id": seed.transaction_id,
            "receipt_id": seed.receipt_id,
        }))

    def transactions_handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        review = detail_review_provider(args, context)
        if review is None or review.worker_run_id != context.run_id:
            return ToolOutput("REVIEW: exact transactions approval unavailable", is_error=True)
        try:
            seed = registry.pin_transactions(review)
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            return ToolOutput(seed_rejection_text(
                "REVIEW: approved transactions discovery evidence incomplete", exc,
            ), is_error=True)
        return ToolOutput(json.dumps({
            "source_kind": seed.source_kind, "transaction_id": seed.transaction_id,
            "receipt_id": seed.receipt_id,
        }))

    list_spec = ToolSpec(
        name="bola_seed_account_list",
        description=(
            "Pin exact approved identity and singleton account list GET evidence; "
            "no ownership claim." + _STAGE_ONLY
        ),
        parameters={"type": "object", "properties": {
            "account_id": {"type": "string"},
            "auth_context_id": {"type": "string"},
            "js_source_worker_run_id": {"type": "string"},
            "js_transaction_id": {"type": "string"},
            "identity_transaction_id": {"type": "string"},
            "list_transaction_id": {"type": "string"},
        }, "required": ["account_id", "auth_context_id", "js_source_worker_run_id",
                        "js_transaction_id", "identity_transaction_id", "list_transaction_id"],
            "additionalProperties": False},
        handler=list_handler,
        compaction=CompactionPolicy(mode="pinned"),
    )
    detail_spec = ToolSpec(
        name="bola_seed_account_detail",
        description=(
            "Pin exact approved own-detail GET from an earlier list receipt; "
            "no ownership claim." + _STAGE_ONLY
        ),
        parameters={"type": "object", "properties": {
            "receipt_id": {"type": "string"},
            "detail_transaction_id": {"type": "string"},
        }, "required": ["receipt_id", "detail_transaction_id"],
            "additionalProperties": False},
        handler=detail_handler,
        compaction=CompactionPolicy(mode="pinned"),
    )
    transactions_spec = ToolSpec(
        name="bola_seed_account_transactions",
        description=(
            "Pin exact approved own transactions GET from an earlier account-list "
            "receipt; this records request provenance and makes no ownership claim."
            + _STAGE_ONLY
        ),
        parameters={"type": "object", "properties": {
            "receipt_id": {"type": "string"},
            "detail_transaction_id": {"type": "string"},
        }, "required": ["receipt_id", "detail_transaction_id"],
            "additionalProperties": False},
        handler=transactions_handler,
        compaction=CompactionPolicy(mode="pinned"),
    )
    return list_spec, detail_spec, transactions_spec
