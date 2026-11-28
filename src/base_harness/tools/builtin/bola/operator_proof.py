"""Optional operator-reviewed, route-scoped BOLA policy evidence.

This module never accepts model tool arguments as an attestation. The caller must
load a manifest outside the worker and provide an independent review callback.
Account and generic family receipts are independently bound to captured GETs.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from base_harness.tools.auth import AuthContextError, AuthContextStore, canonical_http_origin

from .family_receipts import (
    BolaFamilyClaim,
    BolaFamilyReceipt,
    BolaFamilyReceiptRegistry,
    _json_capture,
)
from .list_receipts import BolaListClaim, BolaListReceipt, BolaListReceiptRegistry

_MAX_LEASE = timedelta(minutes=15)
_ACCOUNT_ROUTE_PREFIX = "/api/accounts/{object}"
_MANIFEST_KEYS = {
    "version",
    "run_id",
    "candidate_id",
    "origin",
    "family",
    "method",
    "route_template",
    "id_location",
    "path_index",
    "expires_at",
    "reviewed_by",
    "accounts",
}
_ACCOUNT_KEYS = {
    "account_id",
    "expected_principal_id",
    "receipt_id",
    "identity_transaction_id",
    "list_transaction_id",
    "source_sha256",
    "response_sha256",
    "owned_object_ids",
    "delegated_object_ids",
    "shared_object_ids",
    "owned_complete",
    "delegated_complete",
    "shared_complete",
}
_FAMILY_MANIFEST_KEYS = _MANIFEST_KEYS | {
    "list_url", "list_pointer", "list_id_pointer", "detail_id_pointer", "source_review_ref",
}
_FAMILY_ACCOUNT_KEYS = {
    "role", "account_id", "expected_principal_id", "receipt_id",
    "identity_transaction_id", "list_transaction_id", "detail_transaction_id",
    "source_sha256", "source_capture_sha256", "list_sha256", "detail_sha256",
    "list_response_sha256", "detail_response_sha256", "owned_object_ids",
    "delegated_object_ids", "shared_object_ids", "owned_complete",
    "delegated_complete", "shared_complete",
}


def _plain(value: Any, *, limit: int = 128) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > limit
        or any(ord(character) < 32 for character in value)
    ):
        raise ValueError("invalid operator proof field")
    return value


def _ids(value: Any) -> frozenset[str]:
    if not isinstance(value, list) or len(value) > 200:
        raise ValueError("invalid operator object inventory")
    ids = [_plain(item, limit=64) for item in value]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate operator object ID")
    return frozenset(ids)


def _digest(value: Mapping[str, Any]) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class _AccountPolicy:
    account_id: str
    expected_principal_id: str
    receipt_id: str
    identity_transaction_id: str
    list_transaction_id: str
    source_sha256: str
    response_sha256: str
    owned_object_ids: frozenset[str] = field(repr=False)
    delegated_object_ids: frozenset[str] = field(repr=False)
    shared_object_ids: frozenset[str] = field(repr=False)


@dataclass(frozen=True, slots=True, repr=False)
class _Manifest:
    run_id: str
    candidate_id: str
    origin: str
    family: str
    method: str
    route_template: str
    path_index: int
    expires_at: datetime
    reviewed_by: str
    accounts: tuple[_AccountPolicy, _AccountPolicy] = field(repr=False)


@dataclass(frozen=True, slots=True, repr=False)
class _FamilyAccountPolicy:
    role: str
    account_id: str
    expected_principal_id: str
    receipt_id: str
    identity_transaction_id: str
    list_transaction_id: str
    detail_transaction_id: str
    source_sha256: str
    source_capture_sha256: str
    list_sha256: str
    detail_sha256: str
    list_response_sha256: str
    detail_response_sha256: str
    owned_object_ids: frozenset[str] = field(repr=False)
    delegated_object_ids: frozenset[str] = field(repr=False)
    shared_object_ids: frozenset[str] = field(repr=False)


@dataclass(frozen=True, slots=True, repr=False)
class _FamilyManifest:
    run_id: str
    candidate_id: str
    origin: str
    family: str
    method: str
    route_template: str
    path_index: int
    list_url: str
    list_pointer: str
    list_id_pointer: str
    detail_id_pointer: str
    source_review_ref: str
    expires_at: datetime
    reviewed_by: str
    accounts: tuple[_FamilyAccountPolicy, _FamilyAccountPolicy] = field(repr=False)


@dataclass(frozen=True, slots=True, repr=False)
class ScopedOperatorProof:
    """Private proof for exactly one claimed, read-only BOLA case."""

    manifest_sha256: str
    run_id: str
    candidate_id: str
    intent_id: str
    family: str
    method: str
    route_template: str
    owner_context_id: str
    requester_context_id: str
    owner_principal_id: str
    requester_principal_id: str
    owner_object_id: str
    requester_object_id: str
    expires_at: datetime
    owner_policy: _AccountPolicy | _FamilyAccountPolicy = field(repr=False)
    requester_policy: _AccountPolicy | _FamilyAccountPolicy = field(repr=False)
    # Populated only after the private manifest validator and reviewer pass.
    reviewed_by: str = ""

    @property
    def review_ref(self) -> str:
        """Validated operator review reference from the private manifest."""
        return self.reviewed_by

    def access(
        self,
        *,
        family: str,
        method: str,
        route_template: str,
        context_id: str,
        object_id: str,
    ) -> Literal["owner", "delegated", "shared", "none", "unknown"]:
        """Never apply an object's raw ID to another API family or route."""
        if datetime.now(UTC) >= self.expires_at or (family, method, route_template) != (
            self.family,
            self.method,
            self.route_template,
        ):
            return "unknown"
        policy = (
            self.owner_policy
            if context_id == self.owner_context_id
            else self.requester_policy
            if context_id == self.requester_context_id
            else None
        )
        if policy is None:
            return "unknown"
        if object_id in policy.owned_object_ids:
            return "owner"
        if object_id in policy.delegated_object_ids:
            return "delegated"
        if object_id in policy.shared_object_ids:
            return "shared"
        return "none"


def _parse_manifest(raw: Mapping[str, Any]) -> _Manifest:
    if (
        not isinstance(raw, dict)
        or set(raw) != _MANIFEST_KEYS
        or type(raw["version"]) is not int
        or raw["version"] != 1
    ):
        raise ValueError("invalid operator proof manifest")
    run_id = _plain(raw["run_id"])
    candidate_id = _plain(raw["candidate_id"])
    origin = canonical_http_origin(_plain(raw["origin"], limit=256))
    if raw["origin"] != origin:
        raise ValueError("operator proof requires a canonical bare origin")
    family = _plain(raw["family"])
    method = raw["method"]
    route_template = _plain(raw["route_template"], limit=512)
    parts = urlsplit(route_template)
    if (
        family != "accounts"
        or method != "GET"
        or raw["id_location"] != "path"
        or not isinstance(raw["path_index"], int)
        or isinstance(raw["path_index"], bool)
        or parts.path.count("{object}") != 1
        or not parts.path.startswith(_ACCOUNT_ROUTE_PREFIX)
        or parts.query
        or parts.fragment
        or parts.username
        or parts.password
        or canonical_http_origin(route_template) != origin
        or route_template != origin + parts.path
        or "%" in parts.path
    ):
        raise ValueError("operator proof route is not a supported account GET")
    segments = parts.path.strip("/").split("/")
    if not 0 <= raw["path_index"] < len(segments) or segments[raw["path_index"]] != "{object}":
        raise ValueError("operator proof ID path index mismatch")
    try:
        expires_at = datetime.fromisoformat(_plain(raw["expires_at"], limit=64))
    except ValueError as exc:
        raise ValueError("invalid operator proof expiry") from exc
    now = datetime.now(UTC)
    if expires_at.tzinfo is None or expires_at <= now or expires_at - now > _MAX_LEASE:
        raise ValueError("operator proof expiry is stale or overlong")
    reviewed_by = _plain(raw["reviewed_by"])
    accounts_raw = raw["accounts"]
    if not isinstance(accounts_raw, list) or len(accounts_raw) != 2:
        raise ValueError("operator proof needs two accounts")
    accounts: list[_AccountPolicy] = []
    for item in accounts_raw:
        if not isinstance(item, dict) or set(item) != _ACCOUNT_KEYS:
            raise ValueError("invalid operator account proof")
        if any(
            item[key] is not True
            for key in ("owned_complete", "delegated_complete", "shared_complete")
        ):
            raise ValueError("operator policy inventories must be complete")
        owned = _ids(item["owned_object_ids"])
        delegated = _ids(item["delegated_object_ids"])
        shared = _ids(item["shared_object_ids"])
        if not owned or owned & delegated or owned & shared or delegated & shared:
            raise ValueError("ambiguous operator object access")
        hashes = (_plain(item["source_sha256"]), _plain(item["response_sha256"]))
        if any(
            len(value) != 64 or any(c not in "0123456789abcdef" for c in value) for value in hashes
        ):
            raise ValueError("invalid operator source digest")
        accounts.append(
            _AccountPolicy(
                _plain(item["account_id"]),
                _plain(item["expected_principal_id"]),
                _plain(item["receipt_id"]),
                _plain(item["identity_transaction_id"]),
                _plain(item["list_transaction_id"]),
                hashes[0],
                hashes[1],
                owned,
                delegated,
                shared,
            )
        )
    if (
        accounts[0].account_id == accounts[1].account_id
        or accounts[0].expected_principal_id == accounts[1].expected_principal_id
        or accounts[0].receipt_id == accounts[1].receipt_id
    ):
        raise ValueError("operator account proofs are not distinct")
    return _Manifest(
        run_id,
        candidate_id,
        origin,
        family,
        method,
        route_template,
        raw["path_index"],
        expires_at,
        reviewed_by,
        (accounts[0], accounts[1]),
    )


def _hash(value: Any) -> str:
    digest = _plain(value)
    if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
        raise ValueError("invalid operator source digest")
    return digest


def _parse_family_manifest(raw: Mapping[str, Any]) -> _FamilyManifest:
    if (
        not isinstance(raw, dict)
        or set(raw) != _FAMILY_MANIFEST_KEYS
        or type(raw["version"]) is not int
        or raw["version"] != 2
    ):
        raise ValueError("invalid family operator manifest")
    run_id = _plain(raw["run_id"])
    candidate_id = _plain(raw["candidate_id"])
    origin = canonical_http_origin(_plain(raw["origin"], limit=256))
    if raw["origin"] != origin:
        raise ValueError("family operator origin must be canonical")
    family = _plain(raw["family"])
    route_template = _plain(raw["route_template"], limit=512)
    list_url = _plain(raw["list_url"], limit=512)
    parts = urlsplit(route_template)
    segments = parts.path.strip("/").split("/")
    path_index = raw["path_index"]
    if (
        family == "accounts"
        or not family.replace("_", "").replace("-", "").isalnum()
        or raw["method"] != "GET"
        or raw["id_location"] != "path"
        or type(path_index) is not int
        or path_index < 0
        or path_index >= len(segments)
        or segments[path_index] != "{object}"
        or parts.path.count("{object}") != 1
        or route_template != list_url + "/{object}"
        or not list_url.startswith(origin + "/api/")
        or not urlsplit(list_url).path.endswith("/" + family)
        or list_url != origin + urlsplit(list_url).path
        or canonical_http_origin(route_template) != origin
        or any((parts.query, parts.fragment, parts.username, parts.password))
        or "%" in parts.path
    ):
        raise ValueError("family operator route is not the exact observed GET family")
    list_pointer = raw["list_pointer"]
    list_id_pointer = raw["list_id_pointer"]
    detail_id_pointer = raw["detail_id_pointer"]
    if any(
        not isinstance(value, str) or (value and not value.startswith("/"))
        for value in (list_pointer, list_id_pointer, detail_id_pointer)
    ) or not list_id_pointer or not detail_id_pointer:
        raise ValueError("invalid family object ID selector")
    try:
        expires_at = datetime.fromisoformat(_plain(raw["expires_at"], limit=64))
    except ValueError as exc:
        raise ValueError("invalid family operator expiry") from exc
    now = datetime.now(UTC)
    if expires_at.tzinfo is None or expires_at <= now or expires_at - now > _MAX_LEASE:
        raise ValueError("family operator expiry is stale or overlong")
    accounts_raw = raw["accounts"]
    if not isinstance(accounts_raw, list) or len(accounts_raw) != 2:
        raise ValueError("family operator requires exact A/B policies")
    accounts = []
    for item in accounts_raw:
        if not isinstance(item, dict) or set(item) != _FAMILY_ACCOUNT_KEYS:
            raise ValueError("invalid family operator account proof")
        if item["role"] not in ("owner", "requester") or any(
            item[key] is not True
            for key in ("owned_complete", "delegated_complete", "shared_complete")
        ):
            raise ValueError("family operator policy inventory is incomplete")
        owned = _ids(item["owned_object_ids"])
        delegated = _ids(item["delegated_object_ids"])
        shared = _ids(item["shared_object_ids"])
        if not owned or owned & delegated or owned & shared or delegated & shared:
            raise ValueError("ambiguous family operator object access")
        accounts.append(
            _FamilyAccountPolicy(
                item["role"],
                _plain(item["account_id"]),
                _plain(item["expected_principal_id"]),
                _plain(item["receipt_id"]),
                _plain(item["identity_transaction_id"]),
                _plain(item["list_transaction_id"]),
                _plain(item["detail_transaction_id"]),
                *(
                    _hash(item[key])
                    for key in (
                        "source_sha256", "source_capture_sha256", "list_sha256", "detail_sha256",
                        "list_response_sha256", "detail_response_sha256",
                    )
                ),
                owned,
                delegated,
                shared,
            )
        )
    if (
        {item.role for item in accounts} != {"owner", "requester"}
        or accounts[0].account_id == accounts[1].account_id
        or accounts[0].expected_principal_id == accounts[1].expected_principal_id
        or accounts[0].receipt_id == accounts[1].receipt_id
    ):
        raise ValueError("family operator A/B roles must be distinct")
    return _FamilyManifest(
        run_id,
        candidate_id,
        origin,
        family,
        "GET",
        route_template,
        path_index,
        list_url,
        list_pointer,
        list_id_pointer,
        detail_id_pointer,
        _plain(raw["source_review_ref"]),
        expires_at,
        _plain(raw["reviewed_by"]),
        (accounts[0], accounts[1]),
    )


class OperatorProofRegistry:
    """An optional, out-of-model review gate for a scoped account read claim."""

    def __init__(
        self,
        manifest: Mapping[str, Any] | None = None,
        *,
        reviewer: Callable[[str], bool] | None = None,
    ) -> None:
        self._manifest: _Manifest | _FamilyManifest | None = None
        self._manifest_sha256 = ""
        if manifest is None:
            return
        if reviewer is None:
            raise ValueError("operator proof requires an independent reviewer")
        parsed = (
            _parse_family_manifest(manifest)
            if isinstance(manifest, dict) and manifest.get("version") == 2
            else _parse_manifest(manifest)
        )
        digest = _digest(manifest)
        if not reviewer(digest):
            return
        self._manifest, self._manifest_sha256 = parsed, digest

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        reviewer: Callable[[str], bool] | None = None,
    ) -> OperatorProofRegistry:
        with Path(path).open(encoding="utf-8") as stream:
            value = json.load(stream)
        return cls(value, reviewer=reviewer)

    def attest_read_claim(
        self,
        claim: BolaListClaim,
        auth: AuthContextStore,
        receipts: BolaListReceiptRegistry,
    ) -> ScopedOperatorProof | None:
        manifest = self._manifest
        if not isinstance(manifest, _Manifest) or datetime.now(UTC) >= manifest.expires_at:
            return None
        if (
            claim.run_id != manifest.run_id
            or claim.candidate_id != manifest.candidate_id
            or not receipts.validate_claim(claim)
            or claim.owner_url != manifest.route_template.replace("{object}", claim.owner_object_id)
            or claim.requester_url
            != manifest.route_template.replace("{object}", claim.requester_object_id)
        ):
            return None
        owner = receipts.receipt(claim.owner_receipt_id)
        requester = receipts.receipt(claim.requester_receipt_id)
        if owner is None or requester is None:
            return None
        policies = {item.account_id: item for item in manifest.accounts}
        owner_policy = policies.get(owner.account_id)
        requester_policy = policies.get(requester.account_id)
        if owner_policy is None or requester_policy is None or owner_policy is requester_policy:
            return None
        if not all(
            (
                self._valid_account(
                    owner_policy, owner, claim.owner_context_id, claim.owner_object_id
                ),
                self._valid_account(
                    requester_policy,
                    requester,
                    claim.requester_context_id,
                    claim.requester_object_id,
                ),
                claim.owner_object_id not in requester_policy.owned_object_ids,
                claim.owner_object_id not in requester_policy.delegated_object_ids,
                claim.owner_object_id not in requester_policy.shared_object_ids,
            )
        ):
            return None
        try:
            for item, policy, url in (
                (owner, owner_policy, claim.owner_url),
                (requester, requester_policy, claim.requester_url),
            ):
                if (
                    auth.acquire_account(manifest.run_id, manifest.origin, item.account_id)
                    != item.auth_context_id
                    or auth.observed_principal_id(item.auth_context_id)
                    != policy.expected_principal_id
                    or auth.snapshot_id(item.auth_context_id, url) != item.auth_snapshot_id
                ):
                    return None
        except AuthContextError:
            return None
        return ScopedOperatorProof(
            self._manifest_sha256,
            claim.run_id,
            claim.candidate_id,
            claim.intent_id,
            manifest.family,
            manifest.method,
            manifest.route_template,
            claim.owner_context_id,
            claim.requester_context_id,
            owner_policy.expected_principal_id,
            requester_policy.expected_principal_id,
            claim.owner_object_id,
            claim.requester_object_id,
            min(manifest.expires_at, owner.expires_at, requester.expires_at),
            owner_policy,
            requester_policy,
            manifest.reviewed_by,
        )

    @staticmethod
    def _valid_account(
        policy: _AccountPolicy,
        receipt: BolaListReceipt,
        context_id: str,
        object_id: str,
    ) -> bool:
        return (
            policy.receipt_id == receipt.receipt_id
            and policy.identity_transaction_id == receipt.identity_transaction_id
            and policy.list_transaction_id == receipt.list_transaction_id
            and policy.expected_principal_id == receipt.observed_uuid
            and policy.source_sha256 == receipt.source_sha256
            and policy.response_sha256 == receipt.response_sha256
            and receipt.auth_context_id == context_id
            and receipt.object_id == object_id
            and object_id in policy.owned_object_ids
        )

    def attest_family_claim(
        self,
        claim: BolaFamilyClaim,
        auth: AuthContextStore,
        receipts: BolaFamilyReceiptRegistry,
    ) -> ScopedOperatorProof | None:
        """Bind a reviewed family policy to exact claimed normal GET lineage."""
        manifest = self._manifest
        if not isinstance(manifest, _FamilyManifest) or datetime.now(UTC) >= manifest.expires_at:
            return None
        if (
            claim.run_id != manifest.run_id
            or claim.candidate_id != manifest.candidate_id
            or claim.family != manifest.family
            or claim.route_template != manifest.route_template
            or not receipts.validate_claim(claim)
            or claim.owner_url != manifest.route_template.replace("{object}", claim.owner_object_id)
            or claim.requester_url
            != manifest.route_template.replace("{object}", claim.requester_object_id)
        ):
            return None
        owner = receipts.receipt(claim.owner_receipt_id)
        requester = receipts.receipt(claim.requester_receipt_id)
        policies = {item.role: item for item in manifest.accounts}
        owner_policy, requester_policy = policies["owner"], policies["requester"]
        if (
            owner is None
            or requester is None
            or not self._valid_family_account(
                owner_policy, owner, manifest, claim.owner_context_id, claim.owner_object_id
            )
            or not self._valid_family_account(
                requester_policy,
                requester,
                manifest,
                claim.requester_context_id,
                claim.requester_object_id,
            )
            or claim.owner_object_id in requester_policy.owned_object_ids
            or claim.owner_object_id in requester_policy.delegated_object_ids
            or claim.owner_object_id in requester_policy.shared_object_ids
        ):
            return None
        try:
            for item, policy, url in (
                (owner, owner_policy, claim.owner_url),
                (requester, requester_policy, claim.requester_url),
            ):
                if (
                    auth.acquire_account(claim.run_id, manifest.origin, item.account_id)
                    != item.auth_context_id
                    or auth.observed_principal_id(item.auth_context_id)
                    != policy.expected_principal_id
                    or auth.snapshot_id(item.auth_context_id, url) != item.auth_snapshot_id
                    or not self._family_capture_intact(receipts, item)
                ):
                    return None
        except AuthContextError:
            return None
        return ScopedOperatorProof(
            self._manifest_sha256,
            claim.run_id,
            claim.candidate_id,
            claim.intent_id,
            manifest.family,
            manifest.method,
            manifest.route_template,
            claim.owner_context_id,
            claim.requester_context_id,
            owner_policy.expected_principal_id,
            requester_policy.expected_principal_id,
            claim.owner_object_id,
            claim.requester_object_id,
            min(manifest.expires_at, owner.expires_at, requester.expires_at),
            owner_policy,
            requester_policy,
            manifest.reviewed_by,
        )

    @staticmethod
    def _valid_family_account(
        policy: _FamilyAccountPolicy,
        receipt: BolaFamilyReceipt,
        manifest: _FamilyManifest,
        context_id: str,
        object_id: str,
    ) -> bool:
        return bool(
            policy.account_id == receipt.account_id
            and policy.receipt_id == receipt.receipt_id
            and policy.expected_principal_id == receipt.observed_uuid
            and policy.identity_transaction_id == receipt.identity_transaction_id
            and policy.list_transaction_id == receipt.list_transaction_id
            and policy.detail_transaction_id == receipt.detail_transaction_id
            and policy.source_sha256 == receipt.source_sha256
            and policy.source_capture_sha256 == receipt.source_capture_sha256
            and policy.list_sha256 == receipt.list_sha256
            and policy.detail_sha256 == receipt.detail_sha256
            and policy.list_response_sha256 == receipt.list_response_sha256
            and policy.detail_response_sha256 == receipt.detail_response_sha256
            and receipt.auth_context_id == context_id
            and receipt.object_id == object_id
            and object_id in policy.owned_object_ids
            and receipt.run_id == manifest.run_id
            and receipt.candidate_id == manifest.candidate_id
            and receipt.family == manifest.family
            and receipt.method == manifest.method
            and receipt.route_template == manifest.route_template
            and receipt.list_url == manifest.list_url
            and receipt.list_pointer == manifest.list_pointer
            and receipt.list_id_pointer == manifest.list_id_pointer
            and receipt.detail_id_pointer == manifest.detail_id_pointer
            and receipt.reviewed_read_ref == manifest.source_review_ref
        )

    @staticmethod
    def _family_capture_intact(
        receipts: BolaFamilyReceiptRegistry, receipt: BolaFamilyReceipt
    ) -> bool:
        from .family_receipts import _digest as capture_digest  # private, exact record hash
        from .list_receipts import _attested

        traffic = receipts.traffic
        binding = traffic.get_worker_binding(receipt.source_worker_id)
        if binding != (receipt.run_id, receipt.source_intent_id):
            return False
        identity = traffic.get(receipt.source_worker_id, receipt.identity_transaction_id)
        listing = traffic.get(receipt.source_worker_id, receipt.list_transaction_id)
        detail = traffic.get(receipt.source_worker_id, receipt.detail_transaction_id)
        if identity is None or listing is None or detail is None:
            return False
        try:
            if any(
                (record.get("execution") or {}).get("capture_provenance") is not None
                or not _attested(traffic, receipts.auth, receipt.source_worker_id, record)
                for record in (identity, listing, detail)
            ):
                return False
            identity_body = _json_capture(
                identity,
                canonical_http_origin(receipt.list_url) + "/api/users/me",
                receipt.auth_context_id,
            )
            _json_capture(listing, receipt.list_url, receipt.auth_context_id)
            _json_capture(detail, receipt.detail_url, receipt.auth_context_id)
            list_text = listing["response"]["body"]["text"]
            detail_text = detail["response"]["body"]["text"]
            return bool(
                identity["request"]["url"]
                == canonical_http_origin(receipt.list_url) + "/api/users/me"
                and identity_body.get("id") == receipt.observed_uuid
                and listing["request"]["url"] == receipt.list_url
                and detail["request"]["url"] == receipt.detail_url
                and capture_digest(listing) == receipt.list_sha256
                and capture_digest(detail) == receipt.detail_sha256
                and hashlib.sha256(list_text.encode()).hexdigest() == receipt.list_response_sha256
                and hashlib.sha256(detail_text.encode()).hexdigest()
                == receipt.detail_response_sha256
            )
        except (KeyError, TypeError, ValueError, AttributeError):
            return False


__all__ = ("OperatorProofRegistry", "ScopedOperatorProof")
