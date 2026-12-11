"""Approved, short-lived inquiry-list and own-detail GET source markers.

These records prove request and object-ID lineage under two observed account
contexts. They never assert ownership, nondelegation, or a PASS/FAIL verdict.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from secrets import token_urlsafe
from typing import Any
from urllib.parse import urlsplit

from base_harness.bola_coverage import observed_get_candidate_id
from base_harness.redaction import mask_text
from base_harness.tools.auth import canonical_http_origin
from base_harness.tools.builtin.bola.candidates import record_candidates
from base_harness.tools.builtin.bola.discovery_seed import (
    _API_ROUTE_PAIR,
    _SAFE_ID,
    _TTL,
    AccountDiscoverySeedRegistry,
    ApprovedSeedDetail,
    ApprovedSeedList,
    _complete_json,
    _js_account_routes_grounded,
    _sent_at,
    _sha,
    bola_discovery_seed_tools,
)
from base_harness.tools.builtin.bola.family_receipts import BolaFamilyReceiptRegistry
from base_harness.tools.builtin.bola.provenance import attested_capture
from base_harness.types import CompactionPolicy, ToolContext, ToolOutput, ToolSpec

_INQUIRY_ROUTE_PAIR = re.compile(
    r'''\binquiries:[\w$]+=>(?P<api>[\w$]+)\("GET","/inquiries",\{query:[\w$]+\}\)'''
    r'''.{0,500}?\binquiry:[\w$]+=>\s*(?P=api)\("GET",`/inquiries/\$\{''',
    re.DOTALL,
)


def _js_inquiry_routes_grounded(source: str) -> bool:
    """Bind the support routes to the same /api dispatch wrapper as accounts."""
    account = _API_ROUTE_PAIR.search(source)
    inquiry = _INQUIRY_ROUTE_PAIR.search(source)
    return bool(
        account is not None and inquiry is not None
        and account.group("api") == inquiry.group("api")
        and _js_account_routes_grounded(source)
    )


@dataclass(frozen=True, slots=True)
class InquiryListReceipt:
    receipt_id: str
    root_run_id: str
    source_worker_run_id: str
    source_intent_id: str
    account_id: str
    auth_context_id: str
    auth_snapshot_id: str
    observed_principal_id: str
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
        return self.origin + "/api/inquiries/" + self.object_id


@dataclass(frozen=True, slots=True)
class ApprovedInquiryFamily:
    receipt_id: str
    worker_run_id: str
    identity_transaction_id: str
    list_transaction_id: str
    detail_transaction_id: str
    identity_approval_ref: str
    list_approval_ref: str
    detail_approval_ref: str
    expires_at: datetime


class InquiryDiscoverySeedRegistry(AccountDiscoverySeedRegistry):
    """Reuse exact own-detail attestation with an inquiry-specific list stage."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._family_candidate_ids: dict[str, str] = {}

    def family_candidate_id(self, run_id: str) -> str | None:
        return self._family_candidate_ids.get(run_id)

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
            raise ValueError("JS source is not a complete proxy capture")
        response = (entry.record.get("response") or {}).get("body") or {}
        execution = entry.record.get("execution") or {}
        source = response.get("text")
        if (
            canonical_http_origin(entry.url) != origin
            or not urlsplit(entry.url).path.endswith(".js")
            or response.get("state") != "captured"
            or response.get("truncated") is not False
            or not isinstance(source, str)
            or len(source.encode()) > 5_000_000
            or execution.get("upstream_dispatched") is not True
            or execution.get("error") is not None
            or not _js_inquiry_routes_grounded(source)
        ):
            raise ValueError("JS does not ground inquiry routes through /api")
        return hashlib.sha256(source.encode()).hexdigest()

    def pin_list(self, review: ApprovedSeedList) -> InquiryListReceipt:
        if not isinstance(review, ApprovedSeedList):
            raise ValueError("invalid inquiry list review")
        now = datetime.now(UTC)
        binding = self.store.get_worker_binding(review.worker_run_id)
        if (
            binding is None or binding[0] != review.root_run_id
            or not all((review.account_id, review.auth_context_id,
                        review.identity_approval_ref, review.list_approval_ref))
            or review.identity_transaction_id == review.list_transaction_id
            or review.expires_at.tzinfo is None
            or not now < review.expires_at <= now + _TTL
        ):
            raise ValueError("invalid inquiry list scope")
        identity = self.store.get(review.worker_run_id, review.identity_transaction_id)
        listing = self.store.get(review.worker_run_id, review.list_transaction_id)
        if identity is None or listing is None:
            raise ValueError("inquiry identity and list must be captured by this worker")
        order = self.store.ids(review.worker_run_id)
        if order.index(review.identity_transaction_id) >= order.index(
            review.list_transaction_id,
        ):
            raise ValueError("inquiry identity must precede list")
        identity_url = (identity.get("request") or {}).get("url")
        list_url = (listing.get("request") or {}).get("url")
        if not isinstance(identity_url, str) or not isinstance(list_url, str):
            raise ValueError("inquiry source URL missing")
        origin = canonical_http_origin(list_url)
        # Workers name accounts by display alias; receipts hold the private account ID.
        account_id = self.auth.resolve_account_id(review.root_run_id, origin, review.account_id)
        if (
            identity_url != origin + "/api/users/me"
            or list_url != origin + "/api/inquiries"
            or self.auth.acquire_account(
                review.root_run_id, origin, account_id,
            ) != review.auth_context_id
        ):
            raise ValueError("inquiry account or exact list URL mismatch")
        js_sha = self._js_evidence(
            review.root_run_id, review.js_source_worker_run_id,
            review.js_transaction_id, origin,
        )
        identity_data = _complete_json(
            identity, "GET", identity_url, review.auth_context_id,
        )
        list_data = _complete_json(listing, "GET", list_url, review.auth_context_id)
        if not all(attested_capture(self.store, self.auth, review.worker_run_id, item)
                   for item in (identity, listing)):
            raise ValueError("inquiry source attestation missing")
        principal = self.auth.observed_principal_id(review.auth_context_id)
        if (
            not isinstance(identity_data, dict)
            or not isinstance(principal, str)
            or not principal
            or identity_data.get("id") != principal
        ):
            raise ValueError("inquiry identity subject mismatch")
        if (
            not isinstance(list_data, dict)
            or set(list_data) != {
                "items", "nextCursor", "totalElements", "size", "totalPages",
            }
            or not isinstance(list_data["items"], list)
            or not 1 <= len(list_data["items"]) <= 20
            or list_data["nextCursor"] is not None
            or type(list_data["totalElements"]) is not int
            or list_data["totalElements"] != len(list_data["items"])
            or type(list_data["size"]) is not int
            or list_data["size"] < len(list_data["items"])
            or type(list_data["totalPages"]) is not int
            or list_data["totalPages"] != 1
        ):
            raise ValueError("empty or incomplete inquiry first page")
        ids = [item.get("id") if isinstance(item, dict) else None
               for item in list_data["items"]]
        if (
            any(not isinstance(value, str) or not _SAFE_ID.fullmatch(value)
                or mask_text(value) != value for value in ids)
            or len(set(ids)) != len(ids)
        ):
            raise ValueError("unsafe inquiry list IDs")
        object_id = ids[0]
        if self.store.candidate_contains_run_secret(
            review.worker_run_id, object_id,
        ) is not False:
            raise ValueError("inquiry ID overlaps a run secret")
        snapshot = self.auth.snapshot_id(review.auth_context_id, list_url)
        if (
            (identity.get("execution") or {}).get("auth_snapshot_id") != snapshot
            or (listing.get("execution") or {}).get("auth_snapshot_id") != snapshot
        ):
            raise ValueError("inquiry auth snapshot mismatch")
        identity_approved = self._approval_time(
            review.root_run_id, review.worker_run_id,
            identity_url, review.identity_approval_ref, _sent_at(identity),
        )
        list_approved = self._approval_time(
            review.root_run_id, review.worker_run_id,
            list_url, review.list_approval_ref, _sent_at(listing),
        )
        if not all(self.store.matches_proxy_response(
            review.worker_run_id, tx, record, approved,
        ) for tx, record, approved in (
            (review.identity_transaction_id, identity, identity_approved),
            (review.list_transaction_id, listing, list_approved),
        )):
            raise ValueError("inquiry sender/proxy response differs or predates approval")
        created = datetime.now(UTC)
        receipt = InquiryListReceipt(
            receipt_id="bil_" + token_urlsafe(18), root_run_id=review.root_run_id,
            source_worker_run_id=review.worker_run_id, source_intent_id=binding[1],
            account_id=account_id, auth_context_id=review.auth_context_id,
            auth_snapshot_id=snapshot, observed_principal_id=principal,
            origin=origin, object_id=object_id,
            identity_transaction_id=review.identity_transaction_id,
            list_transaction_id=review.list_transaction_id,
            js_source_worker_run_id=review.js_source_worker_run_id,
            js_transaction_id=review.js_transaction_id, js_capture_sha256=js_sha,
            identity_capture_sha256=_sha(identity), list_capture_sha256=_sha(listing),
            identity_approval_ref=review.identity_approval_ref,
            list_approval_ref=review.list_approval_ref, created_at=created,
            expires_at=min(review.expires_at, created + _TTL),
        )
        with self._lock:
            if any(
                item.root_run_id == receipt.root_run_id
                and item.expires_at > created
                and (
                    item.account_id == receipt.account_id
                    or item.auth_context_id == receipt.auth_context_id
                    or item.observed_principal_id == receipt.observed_principal_id
                    or item.object_id == receipt.object_id
                )
                for item in self._lists.values()
            ):
                raise ValueError("inquiry list subject or object is not distinct")
            self._persist("discovery_lists", receipt)
            self._lists[receipt.receipt_id] = receipt
        return receipt

    def ready_lists(self, run_id: str, js_transaction_id: str) -> tuple[InquiryListReceipt, ...]:
        receipts = tuple(
            item for item in self.list_receipts(run_id)
            if item.js_transaction_id == js_transaction_id
        )
        if len(receipts) != 2 or len({item.account_id for item in receipts}) != 2:
            return ()
        if len({item.auth_context_id for item in receipts}) != 2:
            return ()
        if len({item.observed_principal_id for item in receipts}) != 2:
            return ()
        if len({item.object_id for item in receipts}) != 2:
            return ()
        if len({item.js_source_worker_run_id for item in receipts}) != 1:
            return ()
        if len({item.js_capture_sha256 for item in receipts}) != 1:
            return ()
        if len({item.origin for item in receipts}) != 1:
            return ()
        return tuple(sorted(receipts, key=lambda item: item.account_id))

    def pin_family_source(
        self, family: BolaFamilyReceiptRegistry, receipt_id: str,
        worker_run_id: str, identity_transaction_id: str,
        list_transaction_id: str, detail_transaction_id: str,
        identity_approval_ref: str, list_approval_ref: str,
        detail_approval_ref: str, expires_at: datetime,
    ) -> tuple[str, str]:
        """Review a new same-worker /me→list→detail triple, then pin family proof.

        The family registry's operator reviewer is mandatory. A discovery marker
        alone cannot arm a cross-object read gate.
        """
        now = datetime.now(UTC)
        receipt = self.get_list_receipt(receipt_id)
        binding = self.store.get_worker_binding(worker_run_id)
        if (
            receipt is None or binding is None or binding[0] != receipt.root_run_id
            or len({identity_transaction_id, list_transaction_id,
                    detail_transaction_id}) != 3
            or expires_at.tzinfo is None or not now < expires_at <= now + _TTL
            or not all((identity_approval_ref, list_approval_ref, detail_approval_ref))
        ):
            raise ValueError("inquiry family source scope unavailable")
        records = [self.store.get(worker_run_id, tx) for tx in (
            identity_transaction_id, list_transaction_id, detail_transaction_id,
        )]
        if any(record is None for record in records):
            raise ValueError("family source requires three same-worker GETs")
        identity, listing, detail = records
        order = self.store.ids(worker_run_id)
        if not (
            order.index(identity_transaction_id) < order.index(list_transaction_id)
            < order.index(detail_transaction_id)
        ):
            raise ValueError("family source GETs are out of order")
        identity_url = receipt.origin + "/api/users/me"
        list_url = receipt.origin + "/api/inquiries"
        data_identity = _complete_json(
            identity, "GET", identity_url, receipt.auth_context_id,
        )
        data_list = _complete_json(listing, "GET", list_url, receipt.auth_context_id)
        data_detail = _complete_json(
            detail, "GET", receipt.detail_url, receipt.auth_context_id,
        )
        if (
            not isinstance(data_identity, dict)
            or data_identity.get("id") != receipt.observed_principal_id
            or not isinstance(data_list, dict)
            or set(data_list) != {
                "items", "nextCursor", "totalElements", "size", "totalPages",
            }
            or not isinstance(data_list["items"], list)
            or not 1 <= len(data_list["items"]) <= 20
            or data_list["nextCursor"] is not None
            or data_list["totalElements"] != len(data_list["items"])
            or not isinstance(data_detail, dict)
            or data_detail.get("id") != receipt.object_id
            or receipt.object_id not in [
                item.get("id") for item in data_list["items"]
                if isinstance(item, dict)
            ]
            or self.auth.acquire_account(
                receipt.root_run_id, receipt.origin, receipt.account_id,
            ) != receipt.auth_context_id
            or any((record.get("execution") or {}).get("auth_snapshot_id")
                   != receipt.auth_snapshot_id for record in records)
            or not all(attested_capture(
                self.store, self.auth, worker_run_id, record,
            ) for record in records)
        ):
            raise ValueError("family source identity, list, detail or auth mismatch")
        for tx, record, url, approval_ref in (
            (identity_transaction_id, identity, identity_url, identity_approval_ref),
            (list_transaction_id, listing, list_url, list_approval_ref),
            (detail_transaction_id, detail, receipt.detail_url, detail_approval_ref),
        ):
            approved_at = self._approval_time(
                receipt.root_run_id, worker_run_id, url,
                approval_ref, _sent_at(record),
            )
            if approved_at <= receipt.created_at or not self.store.matches_proxy_response(
                worker_run_id, tx, record, approved_at,
            ):
                raise ValueError("family source approval or proxy mismatch")
        detail_sha = (detail.get("execution") or {}).get("prepared_request_sha256")
        if not isinstance(detail_sha, str) or re.fullmatch(r"[0-9a-f]{64}", detail_sha) is None:
            raise ValueError("family detail request digest missing")
        if self._durable_detail(
            receipt.root_run_id, worker_run_id, detail_transaction_id,
            receipt.detail_url, detail_sha,
        ) is None or (worker_run_id, detail_transaction_id) in self._seeds:
            raise ValueError("family durable detail missing or already pinned")
        template = list_url + "/{object}"
        selector_json = json.dumps({"path_index": 2}, sort_keys=True)
        if not any(
            item.get("source") == "request" and item.get("location") == "path"
            and item.get("selector") == {"path_index": 2}
            and item.get("value") == receipt.object_id
            for item in record_candidates(detail)
        ):
            raise ValueError("family detail has no actual path ID candidate")
        source_id = observed_get_candidate_id(
            template, detail_transaction_id, detail_sha,
            "path", selector_json, receipt.object_id,
        )
        candidate_id = self._family_candidate_ids.get(receipt.root_run_id, source_id)
        family.bind_source(
            worker_run_id, candidate_id, "inquiries", list_url, template,
            list_pointer="/items", list_id_pointer="/id", detail_id_pointer="/id",
            reviewed_read_ref="inquiry-read-v1",
            account_id=receipt.account_id, auth_context_id=receipt.auth_context_id,
            list_transaction_id=list_transaction_id,
            detail_transaction_id=detail_transaction_id,
        )
        family_receipt_id = family.pin(
            worker_run_id, candidate_id, receipt.account_id,
            receipt.auth_context_id, identity_transaction_id,
            list_transaction_id, detail_transaction_id,
        )
        if candidate_id == source_id:
            # A denied operator source review must never make this HTTP source
            # eligible. The family receipt is already independently reviewed;
            # marker promotion follows it rather than preceding it.
            review = ApprovedSeedDetail(
                receipt_id, worker_run_id, detail_transaction_id,
                detail_approval_ref, expires_at,
            )
            self.pin_detail(review)
        self._family_candidate_ids.setdefault(receipt.root_run_id, candidate_id)
        return candidate_id, family_receipt_id


class CompositeDiscoverySeedRegistry:
    """Keep existing account discovery API while merging eligible source markers."""

    def __init__(
        self, accounts: AccountDiscoverySeedRegistry,
        inquiries: InquiryDiscoverySeedRegistry,
    ) -> None:
        self.accounts = accounts
        self.inquiries = inquiries

    def eligible(self, worker_run_id: str, transaction_id: str) -> Any | None:
        return self.accounts.eligible(worker_run_id, transaction_id) or self.inquiries.eligible(
            worker_run_id, transaction_id,
        )

    def eligible_ids(self, worker_run_id: str) -> frozenset[str]:
        return self.accounts.eligible_ids(worker_run_id) | self.inquiries.eligible_ids(
            worker_run_id,
        )

    def __getattr__(self, name: str) -> Any:
        if name.startswith("inquiry_"):
            return getattr(self.inquiries, name.removeprefix("inquiry_"))
        return getattr(self.accounts, name)


def bola_inquiry_discovery_tools(
    registry: InquiryDiscoverySeedRegistry,
    list_review_provider: Any,
    detail_review_provider: Any,
    family: BolaFamilyReceiptRegistry,
    family_review_provider: Any,
) -> tuple[ToolSpec, ToolSpec]:
    """Reuse exact stage handlers under inquiry-only tool names."""
    account_list, _account_detail, _transactions = bola_discovery_seed_tools(
        registry, list_review_provider, detail_review_provider,
    )
    def family_handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        review = family_review_provider(args, context)
        if not isinstance(review, ApprovedInquiryFamily) or review.worker_run_id != context.run_id:
            return ToolOutput("REVIEW: exact inquiry family approval unavailable", is_error=True)
        try:
            candidate_id, receipt_id = registry.pin_family_source(
                family, review.receipt_id, review.worker_run_id,
                review.identity_transaction_id, review.list_transaction_id,
                review.detail_transaction_id, review.identity_approval_ref,
                review.list_approval_ref, review.detail_approval_ref,
                review.expires_at,
            )
        except (AttributeError, KeyError, TypeError, ValueError):
            return ToolOutput(
                "REVIEW: inquiry family source or independent operator review incomplete",
                is_error=True,
            )
        return ToolOutput(json.dumps({
            "candidate_id": candidate_id, "family_receipt_id": receipt_id,
            "source_kind": "approved_discovery_get",
        }))

    family_spec = ToolSpec(
        name="bola_pin_inquiry_family",
        description=(
            "Review and pin an exact same-worker inquiry /me, list and own-detail "
            "GET triple; independent operator source review is mandatory."
        ),
        parameters={"type": "object", "properties": {
            "receipt_id": {"type": "string"},
            "identity_transaction_id": {"type": "string"},
            "list_transaction_id": {"type": "string"},
            "detail_transaction_id": {"type": "string"},
        }, "required": ["receipt_id", "identity_transaction_id",
                        "list_transaction_id", "detail_transaction_id"],
            "additionalProperties": False},
        handler=family_handler,
        compaction=CompactionPolicy(mode="pinned"),
    )
    return (
        replace(
            account_list, name="bola_seed_inquiry_list",
            description=(
                "Pin approved own inquiry identity/list evidence with one nonempty, "
                "complete page; no ownership claim."
            ),
        ),
        family_spec,
    )


__all__ = (
    "CompositeDiscoverySeedRegistry",
    "ApprovedInquiryFamily",
    "InquiryDiscoverySeedRegistry",
    "InquiryListReceipt",
    "bola_inquiry_discovery_tools",
)
