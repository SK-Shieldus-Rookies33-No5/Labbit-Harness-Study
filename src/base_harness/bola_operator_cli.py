"""Explicit, run-scoped human review bridge for BOLA CLI executions.

The browser/model cannot create approvals through this module. A reviewer must
create a private JSON file and type its SHA-256 at each requested stage. The
existing proof and POST gates validate the exact evidence once more.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from collections.abc import Callable, Mapping
from dataclasses import asdict, fields
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from base_harness.bola_post_gate import BolaPostGate, ExactPostGrant, SourcePostPreview
from base_harness.redaction import mask_url, sanitize_output
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.bola.family_receipts import (
    BolaFamilyReceiptRegistry,
    BolaFamilySourceReview,
    _json_capture,
)
from base_harness.tools.builtin.bola.normal_capture import (
    NormalFlowApproval,
    NormalFlowApprovalLedger,
    NormalRequestPreview,
)
from base_harness.tools.builtin.bola.observed_post import (
    CrossPostPreview,
    ObservedPostCase,
    ObservedPostCaseReview,
    OperatorCrossApproval,
    OperatorPostReviewBook,
)
from base_harness.tools.builtin.bola.operator_proof import OperatorProofRegistry
from base_harness.tools.builtin.bola.preview_sender import (
    ExactPreviewReadGrant,
    ExactStateReadGrant,
    PostPreviewSourceBundle,
    _selected_object_id,
)
from base_harness.tools.builtin.bola.provenance import attested_capture
from base_harness.tools.builtin.bola.target_routes import identity_url
from base_harness.tools.transactions import PointerError, TransactionStore, resolve_pointer

_MAX_REVIEW_BYTES = 256 * 1024


def _plain(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 256 or any(
        ord(char) < 32 for char in value
    ):
        raise ValueError("invalid review identifier")
    return value


def _exact_grant(value: Any) -> ExactPostGrant:
    if not isinstance(value, dict) or not set(value).issubset(
        {item.name for item in fields(ExactPostGrant)}
    ):
        raise ValueError("invalid exact POST grant")
    return ExactPostGrant(**value)


def _strict_case(value: Any) -> ObservedPostCase:
    if not isinstance(value, dict) or not set(value).issubset(
        {item.name for item in fields(ObservedPostCase)}
    ):
        raise ValueError("invalid observed POST case")
    return ObservedPostCase(**value)


class OperatorReviewSession:
    """One run's private packets and explicit human file confirmations."""

    def __init__(
        self, review_root: Path, run_dir: Path, run_id: str,
        *, prompt: Callable[[str], str] | None = None,
    ) -> None:
        self.run_id = _plain(run_id)
        self.run_dir = run_dir
        self.directory = review_root.expanduser().resolve() / self.run_id
        self.directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        if self.directory.is_symlink() or self.directory.stat().st_mode & 0o077:
            raise ValueError("operator review directory must be private")
        self._prompt = prompt if prompt is not None else (input if sys.stdin.isatty() else None)
        self._lock = Lock()
        self._seen: set[tuple[str, str]] = set()
        self.normal_flow_approvals = NormalFlowApprovalLedger()
        self._family_sources: dict[str, tuple[BolaFamilySourceReview, str]] = {}
        self._family_registry: BolaFamilyReceiptRegistry | None = None

    def _packet_path(self, stage: str, key: str) -> tuple[Path, Path]:
        stem = hashlib.sha256(f"{self.run_id}:{stage}:{key}".encode()).hexdigest()[:24]
        return (
            self.directory / f"{stage}-{stem}.packet.json",
            self.directory / f"{stage}-{stem}.review.json",
        )

    def _write_packet(self, path: Path, packet: Mapping[str, Any]) -> None:
        clean = sanitize_output(dict(packet), redact_paths=False)
        data = (json.dumps(clean, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
        if len(data) > _MAX_REVIEW_BYTES:
            raise ValueError("operator review packet is too large")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags, 0o600)
        except FileExistsError:
            try:
                descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    info = os.fstat(descriptor)
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_uid != os.getuid()
                        or info.st_mode & 0o077
                        or info.st_nlink != 1
                        or info.st_size != len(data)
                        or os.read(descriptor, len(data) + 1) != data
                    ):
                        raise ValueError("operator review packet changed")
                finally:
                    os.close(descriptor)
            except OSError as exc:
                raise ValueError("operator review packet changed") from exc
            return
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)

    def _read_review(
        self, stage: str, key: str, packet: Mapping[str, Any],
    ) -> tuple[dict[str, Any], str] | None:
        if self._prompt is None:
            return None
        with self._lock:
            marker = (stage, key)
            if marker in self._seen:
                return None
            self._seen.add(marker)
            packet_path, review_path = self._packet_path(stage, key)
            try:
                self._write_packet(packet_path, packet)
                typed = self._prompt(
                    f"BOLA {stage} review: inspect {packet_path}; create {review_path}. "
                    "Enter the reviewed file SHA-256 (blank denies): "
                ).strip().lower()
                if len(typed) != 64 or any(char not in "0123456789abcdef" for char in typed):
                    return None
                if review_path.is_symlink() or review_path.resolve().parent != self.directory:
                    return None
                descriptor = os.open(
                    review_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                )
                try:
                    info = os.fstat(descriptor)
                    if (
                        not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_mode & 0o077 or info.st_size > _MAX_REVIEW_BYTES
                        or info.st_nlink != 1
                    ):
                        return None
                    data = os.read(descriptor, _MAX_REVIEW_BYTES + 1)
                finally:
                    os.close(descriptor)
                if len(data) > _MAX_REVIEW_BYTES or hashlib.sha256(data).hexdigest() != typed:
                    return None
                value = json.loads(data)
                if not isinstance(value, dict):
                    return None
                return value, typed
            except (OSError, ValueError, EOFError, KeyboardInterrupt, UnicodeError):
                return None

    def read_proof(self, packet_path: Path) -> OperatorProofRegistry | None:
        try:
            packet = json.loads(packet_path.read_text(encoding="utf-8"))
            if not isinstance(packet, dict) or packet.get("run_id") != self.run_id:
                return None
            candidate = _plain(packet["candidate_id"])
            result = self._read_review("read", candidate, packet)
            if result is None:
                return None
            value, _file_hash = result
            return OperatorProofRegistry(value, reviewer=lambda _canonical_digest: True)
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def post_book(self, run_dir: Path, run_id: str) -> OperatorPostReviewBook | None:
        if run_id != self.run_id or run_dir.resolve() != self.run_dir.resolve():
            return None
        return _InteractivePostBook(
            run_dir / "post_reviews.sqlite3", run_id=run_id, session=self
        )

    def normal_flow_provider(
        self, run_dir: Path, run_id: str,
    ) -> tuple[
        NormalFlowApprovalLedger, Callable[..., tuple[NormalFlowApproval, ...] | None]
    ] | None:
        if run_id != self.run_id or run_dir.resolve() != self.run_dir.resolve():
            return None
        return self.normal_flow_approvals, self.review_normal_flow

    def review_normal_flow(
        self, *, run_id: str, worker_run_id: str, intent_id: str,
        account_id: str, approval_ref: str,
        allowed_requests: Mapping[tuple[str, str], int],
        preview_method: str, preview_url: str, login_url: str,
        action_fills: tuple[tuple[str, str], ...] = (),
        action_selectors: tuple[str, ...] = (),
    ) -> tuple[NormalFlowApproval, ...] | None:
        """Human-review the exact browser send set before reserving a lease."""
        if run_id != self.run_id or not allowed_requests:
            return None
        try:
            entries = sorted(
                ({"method": method, "url": url, "max_calls": count}
                 for (method, url), count in allowed_requests.items()),
                key=lambda item: (item["method"], item["url"]),
            )
            preview = {"method": preview_method, "url": preview_url, "max_calls": 1}
            if any(
                not isinstance(entry["max_calls"], int)
                or entry["max_calls"] < 1
                or mask_url(entry["url"]) != entry["url"]
                for entry in [*entries, preview]
            ):
                return None
            packet = {
                "stage": "capture", "run_id": run_id,
                "worker_run_id": worker_run_id, "intent_id": intent_id,
                "account_id": account_id, "approval_ref": approval_ref,
                "login_url": login_url, "requests": entries, "preview": preview,
                "note": "Preview is aborted; each sent request needs an exact grant.",
            }
            if action_fills:
                if (
                    preview_method != "POST"
                    or not action_selectors
                    or len(action_fills) > 2
                    or any(
                        not isinstance(selector, str) or not selector
                        or not isinstance(value, str) or not value
                        for selector, value in action_fills
                    )
                ):
                    return None
                packet["action_fills"] = [
                    {"selector": selector, "value": value}
                    for selector, value in action_fills
                ]
                packet["action_selectors"] = list(action_selectors)
            key = (
                f"{worker_run_id}:{intent_id}:{account_id}:"
                f"{approval_ref}:{preview_method}:{preview_url}"
            )
            result = self._read_review("capture", key, packet)
            if result is None:
                return None
            value, _digest = result
            reviewed_fields = {key: item for key, item in packet.items() if key != "note"}
            if set(value) != set(reviewed_fields) | {"expires_at"}:
                return None
            if any(value.get(field) != expected for field, expected in reviewed_fields.items()):
                return None
            expiry = datetime.fromisoformat(value["expires_at"])
            if (
                expiry.tzinfo is None
                or not datetime.now(UTC) < expiry.astimezone(UTC)
                <= datetime.now(UTC) + timedelta(minutes=10)
            ):
                return None
            return tuple(NormalFlowApproval(
                    run_id=run_id, worker_run_id=worker_run_id, intent_id=intent_id,
                    approval_ref=approval_ref, account_id=account_id,
                    method=entry["method"], url=entry["url"],
                    max_calls=entry["max_calls"], expires_at=expiry,
                ) for entry in [*entries, preview])
        except (KeyError, TypeError, ValueError):
            return None

    def review_preview_read(
        self, preview: NormalRequestPreview, transaction_id: str,
    ) -> ExactPreviewReadGrant | None:
        """Authorize one actual GET send from an aborted browser preview."""
        if (
            preview.run_id != self.run_id
            or preview.method != "GET"
            or preview.raw_body
            or mask_url(preview.url) != preview.url
            or not transaction_id
        ):
            return None
        packet = {
            "stage": "preview-read", "run_id": preview.run_id,
            "worker_run_id": preview.worker_run_id,
            "intent_id": preview.intent_id, "account_id": preview.account_id,
            "approval_ref": preview.approval_ref,
            "preview_id": preview.preview_id,
            "transaction_id": transaction_id,
            "method": preview.method, "url": preview.url,
            "auth_context_id": preview.auth_context_id,
            "auth_snapshot_id": preview.auth_snapshot_id,
            "request_sha256": preview.request_sha256,
            "note": "The browser aborted this GET. Confirm read semantics before one actual send.",
        }
        result = self._read_review(
            "preview-read", f"{preview.worker_run_id}:{preview.preview_id}:{transaction_id}",
            packet,
        )
        if result is None:
            return None
        value, _digest = result
        if (
            set(value) != set(packet) | {"expires_at", "read_semantics_confirmed"}
            or any(value.get(key) != expected for key, expected in packet.items())
            or value["read_semantics_confirmed"] is not True
        ):
            return None
        try:
            expiry = datetime.fromisoformat(value["expires_at"])
            now = datetime.now(UTC)
            if expiry.tzinfo is None or not now < expiry.astimezone(UTC) <= now + timedelta(
                minutes=10
            ):
                return None
            return ExactPreviewReadGrant(
                run_id=preview.run_id, worker_run_id=preview.worker_run_id,
                intent_id=preview.intent_id, account_id=preview.account_id,
                approval_ref=preview.approval_ref, preview_id=preview.preview_id,
                transaction_id=transaction_id, method="GET", url=preview.url,
                auth_context_id=preview.auth_context_id,
                auth_snapshot_id=preview.auth_snapshot_id,
                request_sha256=preview.request_sha256, expires_at=expiry,
                read_semantics_confirmed=True,
            )
        except (TypeError, ValueError):
            return None

    def trusted_principal_binder(
        self, run_dir: Path, run_id: str, traffic: TransactionStore,
        auth: AuthContextStore,
    ) -> Callable[..., bool] | None:
        if run_id != self.run_id or run_dir.resolve() != self.run_dir.resolve():
            return None

        def bind(
            *, worker_run_id: str, account_id: str, context_id: str,
            identity_transaction_id: str, origin: str,
        ) -> bool:
            if traffic.get_worker_binding(worker_run_id) is None:
                return False
            if traffic.get_worker_binding(worker_run_id)[0] != self.run_id:
                return False
            record = traffic.get(worker_run_id, identity_transaction_id)
            if not isinstance(record, dict):
                return False
            request = record.get("request") or {}
            response = record.get("response") or {}
            execution = record.get("execution") or {}
            body = response.get("body") or {}
            identity = identity_url(origin.rstrip("/"))
            if (
                request.get("method") != "GET" or request.get("url") != identity
                or request.get("auth_context_id") != context_id
                or response.get("status") != 200
                or body.get("state") != "captured" or body.get("truncated") is not False
                or not isinstance(body.get("text"), str)
            ):
                return False
            try:
                observed = json.loads(body["text"])["id"]
                snapshot = auth.snapshot_id(context_id, identity)
                if (
                    not isinstance(observed, str)
                    or execution.get("auth_snapshot_id") != snapshot
                    or not isinstance(execution.get("prepared_request_sha256"), str)
                ):
                    return False
                packet = {
                    "stage": "principal-bind", "run_id": self.run_id,
                    "worker_run_id": worker_run_id, "account_id": account_id,
                    "context_id": context_id, "origin": origin,
                    "identity_transaction_id": identity_transaction_id,
                    "identity_url": identity, "observed_principal_id": observed,
                    "auth_snapshot_id": snapshot,
                    "request_sha256": execution["prepared_request_sha256"],
                    "response_sha256": hashlib.sha256(body["text"].encode()).hexdigest(),
                    "note": (
                        "Confirm this observed UUID against the independent "
                        "test-account roster."
                    ),
                }
                result = self._read_review(
                    "principal-bind", f"{worker_run_id}:{account_id}:{identity_transaction_id}",
                    packet,
                )
                if result is None:
                    return False
                value, _digest = result
                if (
                    set(value) != set(packet) | {
                        "expected_principal_id", "reviewed_roster_digest", "expires_at",
                    }
                    or any(value.get(key) != expected for key, expected in packet.items())
                    or value["expected_principal_id"] != observed
                ):
                    return False
                expiry = datetime.fromisoformat(value["expires_at"])
                auth.bind_trusted_principal(
                    self.run_id, origin, account_id, context_id,
                    observed, identity_transaction_id,
                    value["reviewed_roster_digest"], expiry,
                )
                return True
            except (AuthContextError, KeyError, TypeError, ValueError):
                return False

        return bind

    def post_preview_bundle_provider(
        self, run_dir: Path, run_id: str, traffic: TransactionStore,
        auth: AuthContextStore, book: OperatorPostReviewBook,
    ) -> Callable[[NormalRequestPreview, str], PostPreviewSourceBundle | None] | None:
        if run_id != self.run_id or run_dir.resolve() != self.run_dir.resolve():
            return None

        def review(
            preview: NormalRequestPreview, source_call_id: str,
        ) -> PostPreviewSourceBundle | None:
            if (
                preview.run_id != self.run_id or preview.method != "POST"
                or not preview.raw_body or mask_url(preview.url) != preview.url
                or any(token in urlsplit(preview.url).path.lower() for token in (
                    "transfer", "withdraw", "delete", "password", "payment", "send-money",
                ))
                or traffic.get_worker_binding(preview.worker_run_id) is None
                or traffic.get_worker_binding(preview.worker_run_id)[0] != self.run_id
            ):
                return None
            options: list[dict[str, Any]] = []
            for tx_id in traffic.ids(preview.worker_run_id):
                record = traffic.get(preview.worker_run_id, tx_id)
                if not isinstance(record, dict) or not attested_capture(
                    traffic, auth, preview.worker_run_id, record
                ):
                    continue
                request = record.get("request") or {}
                response = record.get("response") or {}
                url = request.get("url")
                if (
                    not isinstance(url, str) or mask_url(url) != url
                    or request.get("auth_context_id") != preview.auth_context_id
                    or response.get("status") not in range(200, 300)
                ):
                    continue
                method = request.get("method")
                row = {
                    "transaction_id": tx_id, "method": method, "url": url,
                    "status": response.get("status"),
                    "request_sha256": (record.get("execution") or {}).get(
                        "prepared_request_sha256"
                    ),
                    "auth_snapshot_id": (record.get("execution") or {}).get(
                        "auth_snapshot_id"
                    ),
                }
                if method == "GET":
                    body = response.get("body") or {}
                    if body.get("state") != "captured" or body.get("truncated") is not False:
                        continue
                    try:
                        canonical = json.dumps(
                            json.loads(body["text"]), sort_keys=True, ensure_ascii=False,
                            separators=(",", ":"),
                        ).encode()
                    except (KeyError, TypeError, ValueError):
                        continue
                    row["state_sha256"] = hashlib.sha256(canonical).hexdigest()
                elif method == "POST":
                    raw = traffic.raw_request_body(preview.worker_run_id, tx_id)
                    if raw is None:
                        continue
                    row["body_sha256"] = hashlib.sha256(raw).hexdigest()
                    row["body_length"] = len(raw)
                else:
                    continue
                options.append(row)
            if not any(item["method"] == "GET" for item in options) or not any(
                item["method"] == "POST" for item in options
            ):
                return None
            packet = {
                "stage": "post-preview-bundle", "run_id": self.run_id,
                "worker_run_id": preview.worker_run_id,
                "intent_id": preview.intent_id, "account_id": preview.account_id,
                "approval_ref": preview.approval_ref,
                "preview_id": preview.preview_id, "source_call_id": source_call_id,
                "source_url": preview.url,
                "source_body_sha256": hashlib.sha256(preview.raw_body).hexdigest(),
                "source_body_length": len(preview.raw_body),
                "source_request_sha256": preview.request_sha256,
                "object_id_locations_supported": ["path", "query", "json", "form"],
                "object_id_selector_rules": (
                    "path: zero-based index; query/form: unique name#0; "
                    "json: RFC6901 pointer"
                ),
                "auth_context_id": preview.auth_context_id,
                "auth_snapshot_id": preview.auth_snapshot_id,
                "observed_principal_id": auth.observed_principal_id(
                    preview.auth_context_id
                ),
                "observed_options": options,
                "note": (
                    "Review raw bytes in private traffic store; approve exact "
                    "B inverse and reads."
                ),
            }
            result = self._read_review(
                "post-preview-bundle",
                f"{preview.worker_run_id}:{preview.preview_id}:{source_call_id}", packet,
            )
            if result is None:
                return None
            value, reviewer_digest = result
            extra = {
                "identity_transaction_id", "baseline_transaction_id",
                "restore_observation_transaction_id", "baseline_state_sha256",
                "object_pointer", "object_id", "state_field", "mutation_field",
                "safe_reversible", "post_read", "final_read", "source_grant",
                "restore_grant", "source_approval_ref", "object_id_location",
                "object_id_selector",
            }
            if (
                set(value) != set(packet) | extra
                or any(value.get(key) != expected for key, expected in packet.items())
                or value["safe_reversible"] is not True
            ):
                return None
            baseline = next((row for row in options if row["method"] == "GET"
                             and row["transaction_id"] == value["baseline_transaction_id"]), None)
            inverse = next((row for row in options if row["method"] == "POST"
                            and row["transaction_id"] == value[
                                "restore_observation_transaction_id"
                            ]), None)
            if (
                baseline is None or inverse is None
                or options.index(inverse) >= options.index(baseline)
                or baseline["state_sha256"] != value["baseline_state_sha256"]
            ):
                return None
            try:
                source_grant = _exact_grant(value["source_grant"])
                restore_grant = _exact_grant(value["restore_grant"])
                restore_raw = traffic.raw_request_body(
                    preview.worker_run_id, value["restore_observation_transaction_id"]
                )
                location = value["object_id_location"]
                selector = value["object_id_selector"]
                if (
                    not isinstance(location, str)
                    or not isinstance(selector, str)
                    or not selector
                    or not isinstance(restore_raw, bytes)
                    or _selected_object_id(
                        location, selector, preview.url, preview.raw_body
                    ) != str(value["object_id"])
                    or _selected_object_id(
                        location, selector, restore_grant.url, restore_raw
                    ) != str(value["object_id"])
                    or source_grant.selector != selector
                    or restore_grant.selector != selector
                ):
                    return None
                now = datetime.now(UTC)
                source_expiry = datetime.fromisoformat(source_grant.expires_at)
                restore_expiry = datetime.fromisoformat(restore_grant.expires_at)
                if (
                    source_grant.purpose != "source"
                    or source_grant.run_id != preview.worker_run_id
                    or source_grant.call_id != source_call_id
                    or source_grant.url != preview.url
                    or source_grant.body_sha256 != hashlib.sha256(
                        preview.raw_body
                    ).hexdigest()
                    or source_grant.request_sha256 != preview.request_sha256
                    or source_grant.auth_context_id != preview.auth_context_id
                    or source_grant.auth_snapshot_id != preview.auth_snapshot_id
                    or source_grant.principal_id != auth.observed_principal_id(
                        preview.auth_context_id
                    )
                    or source_grant.source_side_effect_free
                    or source_grant.required_restore_call_id != source_call_id + "-restore"
                    or restore_grant.purpose != "requester_restore"
                    or restore_grant.call_id != source_call_id + "-restore"
                    or restore_grant.url != inverse["url"]
                    or restore_grant.body_sha256 != inverse["body_sha256"]
                    or restore_grant.request_sha256 != inverse["request_sha256"]
                    or restore_grant.auth_snapshot_id != inverse["auth_snapshot_id"]
                    or restore_grant.auth_context_id != preview.auth_context_id
                    or restore_grant.principal_id != source_grant.principal_id
                    or restore_grant.source_transaction_id != source_call_id
                    or restore_grant.source_sha256 != preview.request_sha256
                    or restore_grant.candidate_id != source_grant.candidate_id
                    or restore_grant.selector != source_grant.selector
                    or not value["source_approval_ref"]
                    or source_expiry.tzinfo is None
                    or restore_expiry.tzinfo is None
                    or not now < source_expiry.astimezone(UTC)
                    <= now + timedelta(minutes=10)
                    or restore_expiry != source_expiry
                ):
                    return None

                def read_grant(raw: Any, call_id: str) -> ExactStateReadGrant:
                    if not isinstance(raw, dict) or set(raw) != {
                        "run_id", "worker_run_id", "account_id", "auth_context_id",
                        "auth_snapshot_id", "transaction_id", "url", "request_sha256",
                        "expires_at", "read_semantics_confirmed",
                    }:
                        raise ValueError("invalid state read grant")
                    grant = ExactStateReadGrant(
                        **{**raw, "expires_at": datetime.fromisoformat(raw["expires_at"])}
                    )
                    now = datetime.now(UTC)
                    if (
                        grant.run_id != self.run_id
                        or grant.worker_run_id != preview.worker_run_id
                        or grant.account_id != preview.account_id
                        or grant.auth_context_id != preview.auth_context_id
                        or grant.auth_snapshot_id != preview.auth_snapshot_id
                        or grant.transaction_id != call_id
                        or grant.url != baseline["url"]
                        or grant.request_sha256 != baseline["request_sha256"]
                        or grant.read_semantics_confirmed is not True
                        or grant.expires_at.tzinfo is None
                        or not now < grant.expires_at.astimezone(UTC)
                        <= now + timedelta(minutes=10)
                    ):
                        raise ValueError("state read grant mismatch")
                    return grant

                return PostPreviewSourceBundle(
                    identity_transaction_id=value["identity_transaction_id"],
                    baseline_transaction_id=value["baseline_transaction_id"],
                    restore_observation_transaction_id=value[
                        "restore_observation_transaction_id"
                    ],
                    baseline_state_sha256=value["baseline_state_sha256"],
                    object_pointer=value["object_pointer"],
                    object_id=value["object_id"],
                    state_field=value["state_field"],
                    mutation_field=value["mutation_field"],
                    safe_reversible=True,
                    source_grant=source_grant, restore_grant=restore_grant,
                    post_read=read_grant(value["post_read"], source_call_id + "-post"),
                    final_read=read_grant(value["final_read"], source_call_id + "-final"),
                    source_approval_ref=value["source_approval_ref"],
                    reviewer_digest=reviewer_digest,
                    object_id_location=location,
                    object_id_selector=selector,
                )
            except (KeyError, TypeError, ValueError, PointerError):
                return None

        return review

    def family_source_reviewer(self, review: BolaFamilySourceReview) -> bool:
        if review.run_id != self.run_id or review.worker_run_id in self._family_sources:
            return False
        packet = {"stage": "family-source", **asdict(review)}
        result = self._read_review(
            "family-source", f"{review.worker_run_id}:{review.candidate_id}", packet,
        )
        if result is None:
            return False
        value, _digest = result
        identity_id = value.get("identity_transaction_id")
        if (
            set(value) != set(packet) | {"identity_transaction_id"}
            or any(value.get(key) != expected for key, expected in packet.items())
            or not isinstance(identity_id, str)
            or not identity_id
            or identity_id in {review.list_transaction_id, review.detail_transaction_id}
        ):
            return False
        self._family_sources[review.worker_run_id] = review, identity_id
        return True

    def family_source_pinner(
        self, registry: BolaFamilyReceiptRegistry, _traffic: TransactionStore,
        _auth: AuthContextStore, worker_run_id: str, run_id: str, _intent_id: str,
    ) -> None:
        if run_id != self.run_id:
            return
        self._family_registry = registry
        saved = self._family_sources.pop(worker_run_id, None)
        if saved is None:
            return
        review, identity_id = saved
        try:
            registry.pin(
                worker_run_id, review.candidate_id, review.account_id,
                review.auth_context_id, identity_id,
                review.list_transaction_id, review.detail_transaction_id,
            )
        except (KeyError, TypeError, ValueError):
            return

    def family_role_provider(
        self, run_id: str, candidate_id: str,
    ) -> tuple[str, str] | None:
        registry = self._family_registry
        if run_id != self.run_id or registry is None:
            return None
        receipts = registry.list_receipts(run_id, candidate_id)
        choices = sorted({receipt.account_id for receipt in receipts})
        packet = {
            "stage": "family-roles", "run_id": run_id,
            "candidate_id": candidate_id,
            "receipts": [
                {"receipt_id": receipt.receipt_id, "account_id": receipt.account_id,
                 "source_worker_id": receipt.source_worker_id,
                 "detail_transaction_id": receipt.detail_transaction_id,
                 "object_id": receipt.observed_uuid}
                for receipt in receipts
            ],
        }
        result = self._read_review("family-roles", candidate_id, packet)
        if result is None:
            return None
        value, _digest = result
        if (
            set(value) != set(packet) | {"owner_account_id", "requester_account_id"}
            or any(value.get(key) != expected for key, expected in packet.items())
        ):
            return None
        owner, requester = value["owner_account_id"], value["requester_account_id"]
        if owner == requester or owner not in choices or requester not in choices:
            return None
        return owner, requester

    def observed_post_source_pinner(
        self, traffic: TransactionStore, auth: AuthContextStore,
        gate: BolaPostGate, worker_run_id: str, run_id: str, intent_id: str,
    ) -> None:
        """Offer only saved, dispatched source POSTs for explicit operator pinning."""
        if run_id != self.run_id or traffic.get_worker_binding(worker_run_id) != (
            run_id, intent_id
        ):
            return
        post_options: list[dict[str, Any]] = []
        get_options: list[dict[str, Any]] = []
        for call_id in traffic.ids(worker_run_id):
            record = traffic.get(worker_run_id, call_id)
            if not isinstance(record, dict):
                continue
            request = record.get("request") or {}
            response = record.get("response") or {}
            method, url = request.get("method"), request.get("url")
            if not isinstance(url, str) or mask_url(url) != url:
                continue
            row = {
                "transaction_id": call_id, "method": method, "url": url,
                "auth_context_id": request.get("auth_context_id"),
                "status": response.get("status"),
            }
            if method == "GET":
                get_options.append(row)
            elif method == "POST":
                grant = gate.grant_for(worker_run_id, call_id)
                sender, proxy = gate.receipts(worker_run_id, call_id)
                raw = traffic.raw_request_body(worker_run_id, call_id)
                if (
                    grant is not None and grant.purpose == "source"
                    and sender is not None and proxy is not None
                    and raw is not None and response.get("status") in range(200, 300)
                ):
                    post_options.append({
                        **row, "candidate_id": grant.candidate_id,
                        "body_sha256": hashlib.sha256(raw).hexdigest(),
                        "source_sha256": hashlib.sha256(json.dumps(
                            record, sort_keys=True, ensure_ascii=False,
                            separators=(",", ":"),
                        ).encode()).hexdigest(),
                    })
        if not post_options:
            return
        packet = {
            "stage": "post-pin", "run_id": run_id,
            "worker_run_id": worker_run_id, "intent_id": intent_id,
            "post_options": post_options, "get_options": get_options,
            "note": "Select one saved POST and its B pre/post/final GETs.",
        }
        result = self._read_review("post-pin", worker_run_id, packet)
        if result is None:
            return
        value, _digest = result
        required = {
            "source_transaction_id", "source_sha256", "b_pre_id", "b_post_id",
            "b_final_id", "b_restore_id", "b_context_id", "b_object_id",
            "b_object_url", "b_object_pointer",
        }
        if (
            set(value) != set(packet) | required
            or any(value.get(key) != expected for key, expected in packet.items())
        ):
            return
        source_id, source_sha = value["source_transaction_id"], value["source_sha256"]
        if not any(
            row["transaction_id"] == source_id and row["source_sha256"] == source_sha
            for row in post_options
        ):
            return
        try:
            traffic.pin_observed_post(
                worker_run_id, source_id, source_sha256=source_sha,
                b_pre_id=value["b_pre_id"], b_post_id=value["b_post_id"],
                b_final_id=value["b_final_id"], b_restore_id=value["b_restore_id"],
                auth=auth, gate=gate, b_context_id=value["b_context_id"],
                b_object_id=value["b_object_id"], b_object_url=value["b_object_url"],
                b_object_pointer=value["b_object_pointer"],
            )
        except (KeyError, TypeError, ValueError):
            return


class _InteractivePostBook(OperatorPostReviewBook):
    def __init__(self, ledger_path: Path, *, run_id: str, session: OperatorReviewSession):
        super().__init__(ledger_path, run_id=run_id)
        self._session = session

    def review_source(self, preview: SourcePostPreview) -> tuple[ExactPostGrant, ...] | None:
        existing = super().review_source(preview)
        if existing is not None:
            return existing
        if mask_url(preview.url) != preview.url:
            return None
        result = self._session._read_review(
            "post-source", f"{preview.run_id}:{preview.call_id}", {
            "stage": "source", "run_id": self._session.run_id,
            "worker_run_id": preview.run_id, "call_id": preview.call_id,
            "method": preview.method, "url": preview.url,
            "body_sha256": preview.body_sha256,
            "request_sha256": preview.request_sha256,
            "auth_context_id": preview.auth_context_id,
            "auth_snapshot_id": preview.auth_snapshot_id,
            "required_review_fields": [
                "approval_ref", "expires_at", "source", "requester_restore"
            ],
            },
        )
        if result is None:
            return None
        value, digest = result
        try:
            if set(value) != {
                "stage", "approval_ref", "expires_at", "source", "requester_restore"
            } or value["stage"] != "source":
                return None
            source = _exact_grant(value["source"])
            restore = (
                _exact_grant(value["requester_restore"])
                if value["requester_restore"] is not None else None
            )
            self.add_source_bundle(
                source, restore, approval_ref=_plain(value["approval_ref"]),
                reviewer_digest=digest,
                expires_at=datetime.fromisoformat(value["expires_at"]),
            )
            return super().review_source(preview)
        except (KeyError, TypeError, ValueError):
            return None

    def review_case(self, review: ObservedPostCaseReview) -> ObservedPostCase | None:
        existing = super().review_case(review)
        if existing is not None:
            return existing
        result = self._session._read_review(
            "post-case", f"{review.worker_run_id}:{review.selected_candidate_id}", {
            "stage": "case", "run_id": self._session.run_id,
            "worker_run_id": review.worker_run_id,
            "candidate_id": review.selected_candidate_id,
            "source_transaction_id": review.capsule.source_call_id,
            "source_sha256": review.capsule.source_sha256,
            "evidence_transaction_ids": sorted(review.evidence_ids),
            "required_review_fields": [
                "approval_ref", "expires_at", "case", "access_policy"
            ],
            "access_policy_rules": (
                "Complete run/case/candidate/origin/family/list_url/route_template/"
                "expires_at/accounts manifest; two owner/requester accounts with "
                "complete owned/delegated/shared lists, account/context/principal/"
                "object IDs, saved identity/list/detail transaction IDs and JSON "
                "pointers. Set case.policy_evidence_ref to the SHA-256 of canonical "
                "JSON access_policy (sorted keys, compact separators, UTF-8)."
            ),
            },
        )
        if result is None:
            return None
        value, digest = result
        try:
            if (
                set(value) != {
                    "stage", "approval_ref", "expires_at", "case", "access_policy"
                }
                or value["stage"] != "case"
            ):
                return None
            case = _strict_case(value["case"])
            policy_expiry = datetime.fromisoformat(value["access_policy"]["expires_at"])
            case_expiry = datetime.fromisoformat(value["expires_at"])
            if policy_expiry > case_expiry:
                return None
            self._bind_case_policy(review, case, value["access_policy"])
            self.add_case(
                case, approval_ref=_plain(value["approval_ref"]),
                reviewer_digest=digest,
                expires_at=datetime.fromisoformat(value["expires_at"]),
            )
            return super().review_case(review)
        except (AuthContextError, KeyError, PointerError, TypeError, ValueError):
            return None

    def _bind_case_policy(
        self, review: ObservedPostCaseReview, case: ObservedPostCase,
        policy: Any,
    ) -> None:
        """Validate complete operator policy against saved normal A/B GETs."""
        if not isinstance(policy, dict) or set(policy) != {
            "run_id", "case_run_id", "candidate_id", "origin", "family",
            "list_url", "route_template", "expires_at", "accounts",
        }:
            raise ValueError("complete case access policy required")
        origin = policy["origin"]
        family = policy["family"]
        list_url = policy["list_url"]
        route = policy["route_template"]
        own_parts = urlsplit(case.requester_object_url)
        source_url = review.capsule.source_record["request"]["url"]
        if (
            policy["run_id"] != self._session.run_id
            or policy["case_run_id"] != review.worker_run_id
            or policy["candidate_id"] != review.selected_candidate_id
            or case.case_id != review.selected_candidate_id
            or case.run_id != review.worker_run_id
            or not isinstance(origin, str) or not isinstance(family, str)
            or urlsplit(origin).scheme not in {"http", "https"}
            or origin != f"{urlsplit(origin).scheme}://{urlsplit(origin).netloc}"
            or not family or not family.replace("_", "").replace("-", "").isalnum()
            or list_url != origin + "/api/" + family
            or route != list_url + "/{object}"
            or case.requester_object_url != route.replace(
                "{object}", case.requester_object_id
            )
            or own_parts.query or own_parts.fragment
            or not isinstance(source_url, str)
            or review.capsule.source_record["request"].get("method") != "POST"
            or not source_url.startswith(list_url + "/")
            and source_url != list_url
            or mask_url(source_url) != source_url
        ):
            raise ValueError("case policy family or source route differs")
        policy_ref = hashlib.sha256(json.dumps(
            policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode()).hexdigest()
        if case.policy_evidence_ref != policy_ref or case.policy_complete is not True:
            raise ValueError("case policy reference is not the reviewed manifest")
        expiry = datetime.fromisoformat(policy["expires_at"])
        accounts = policy["accounts"]
        if not isinstance(accounts, list) or len(accounts) != 2:
            raise ValueError("A/B policy accounts required")
        expected = {
            "owner": (
                case.owner_context_id, case.owner_principal_id,
                case.owner_object_id, case.owner_identity_transaction_id,
                case.owner_read_transaction_id,
            ),
            "requester": (
                case.requester_context_id, case.requester_principal_id,
                case.requester_object_id, case.requester_identity_transaction_id,
                case.requester_read_transaction_id,
            ),
        }
        confirmed: dict[str, tuple[str, str, frozenset[str], frozenset[str], frozenset[str]]] = {}
        for item in accounts:
            if not isinstance(item, dict) or set(item) != {
                "role", "account_id", "context_id", "principal_id", "object_id",
                "identity_transaction_id", "list_transaction_id",
                "detail_transaction_id", "list_pointer", "list_id_pointer",
                "detail_id_pointer", "owned_object_ids", "delegated_object_ids",
                "shared_object_ids", "owned_complete", "delegated_complete",
                "shared_complete",
            }:
                raise ValueError("case account policy is incomplete")
            role = item["role"]
            if role not in expected or role in confirmed:
                raise ValueError("case account roles differ")
            context_id, principal_id, object_id, identity_id, detail_id = expected[role]
            account_id = item["account_id"]
            if (
                not isinstance(account_id, str) or not account_id
                or any(item[key] is not True for key in (
                    "owned_complete", "delegated_complete", "shared_complete"
                ))
                or (
                    item["context_id"], item["principal_id"], item["object_id"],
                    item["identity_transaction_id"], item["detail_transaction_id"]
                ) != (context_id, principal_id, object_id, identity_id, detail_id)
                or review.auth.trusted_principal_for(
                    context_id, self._session.run_id, account_id, origin
                ) != principal_id
            ):
                raise ValueError("trusted case account identity differs")
            groups: list[frozenset[str]] = []
            for key in ("owned_object_ids", "delegated_object_ids", "shared_object_ids"):
                raw = item[key]
                if (
                    not isinstance(raw, list) or len(raw) > 200
                    or any(not isinstance(v, str) or not v or len(v) > 64 for v in raw)
                    or len(set(raw)) != len(raw)
                ):
                    raise ValueError("invalid complete case inventory")
                groups.append(frozenset(raw))
            owned, delegated, shared = groups
            if not owned or owned & delegated or owned & shared or delegated & shared:
                raise ValueError("ambiguous case object access")
            if object_id not in owned:
                raise ValueError("normal object absent from owner inventory")
            list_id = item["list_transaction_id"]
            if not isinstance(list_id, str) or list_id not in review.evidence_ids:
                raise ValueError("normal list not in current worker evidence")
            for tx_id in (identity_id, detail_id):
                if tx_id not in review.evidence_ids:
                    raise ValueError("normal identity or detail not in current worker evidence")
            records = [review.store.get(review.worker_run_id, tx_id) for tx_id in (
                identity_id, list_id, detail_id,
            )]
            if any(not isinstance(record, dict) or not attested_capture(
                review.store, review.auth, review.worker_run_id, record
            ) for record in records):
                raise ValueError("normal account captures are untrusted")
            identity = _json_capture(
                records[0], identity_url(origin), context_id
            )
            listing = _json_capture(records[1], list_url, context_id)
            detail = _json_capture(
                records[2], route.replace("{object}", object_id), context_id
            )
            for pointer in (
                item["list_pointer"], item["list_id_pointer"],
                item["detail_id_pointer"],
            ):
                if not isinstance(pointer, str) or (pointer and not pointer.startswith("/")):
                    raise ValueError("invalid reviewed JSON pointer")
            rows = resolve_pointer(listing, item["list_pointer"])
            list_ids = {
                str(resolve_pointer(row, item["list_id_pointer"])) for row in rows
            } if isinstance(rows, list) else set()
            if (
                not isinstance(identity, dict) or identity.get("id") != principal_id
                or not isinstance(rows, list) or not rows
                or object_id not in list_ids
                or not owned.issubset(list_ids)
                or not list_ids.issubset(owned | delegated | shared)
                or str(resolve_pointer(detail, item["detail_id_pointer"])) != object_id
                or any(
                    record["execution"]["auth_snapshot_id"]
                    != review.auth.snapshot_id(context_id, record["request"]["url"])
                    for record in records
                )
            ):
                raise ValueError("normal A/B list, detail or identity evidence differs")
            confirmed[role] = (account_id, principal_id, owned, delegated, shared)
        if set(confirmed) != {"owner", "requester"}:
            raise ValueError("both A/B account policies required")
        owner = confirmed["owner"]
        requester = confirmed["requester"]
        review.auth.bind_reviewed_inventory_pair(
            run_id=self._session.run_id, case_run_id=review.worker_run_id,
            origin=origin, family=family, policy_ref=policy_ref, expires_at=expiry,
            owner_context_id=case.owner_context_id,
            requester_context_id=case.requester_context_id,
            owner_account_id=owner[0], requester_account_id=requester[0],
            owner_principal_id=owner[1], requester_principal_id=requester[1],
            owner_object_id=case.owner_object_id,
            requester_object_id=case.requester_object_id,
            owner_owned=owner[2], owner_delegated=owner[3], owner_shared=owner[4],
            requester_owned=requester[2], requester_delegated=requester[3],
            requester_shared=requester[4],
        )

    def review_cross(
        self, preview: CrossPostPreview,
    ) -> tuple[ExactPostGrant, ExactPostGrant] | None:
        existing = super().review_cross(preview)
        if existing is not None:
            return existing
        result = self._session._read_review(
            "post-cross", f"{preview.case.run_id}:{preview.case.case_id}", {
            "stage": "cross", "run_id": self._session.run_id,
            "worker_run_id": preview.case.run_id,
            "candidate_id": preview.case.case_id,
            "owner_pre_call_id": preview.owner_pre_call_id,
            "requester_own_call_id": preview.requester_own_call_id,
            "cross_url": preview.cross_args.get("url"),
            "cross_body_sha256": hashlib.sha256(
                str(preview.cross_args.get("body", "")).encode()
            ).hexdigest(),
            "owner_restore_url": preview.restore_args.get("url"),
            "owner_restore_body_sha256": hashlib.sha256(
                str(preview.restore_args.get("body", "")).encode()
            ).hexdigest(),
            "required_review_fields": [
                "approval_ref", "expires_at", "owner_pre_call_id",
                "requester_own_call_id", "owner_state_sha256",
                "requester_state_sha256", "cross", "owner_restore"
            ],
            },
        )
        if result is None:
            return None
        value, digest = result
        try:
            if set(value) != {
                "stage", "approval_ref", "expires_at", "owner_pre_call_id",
                "requester_own_call_id", "owner_state_sha256",
                "requester_state_sha256", "cross", "owner_restore"
            } or value["stage"] != "cross":
                return None
            approval = OperatorCrossApproval(
                case_id=preview.case.case_id,
                owner_pre_call_id=value["owner_pre_call_id"],
                requester_own_call_id=value["requester_own_call_id"],
                owner_state_sha256=value["owner_state_sha256"],
                requester_state_sha256=value["requester_state_sha256"],
                cross=_exact_grant(value["cross"]),
                owner_restore=_exact_grant(value["owner_restore"]),
                approval_ref=_plain(value["approval_ref"]),
            )
            self.add_cross_approval(
                approval, reviewer_digest=digest,
                expires_at=datetime.fromisoformat(value["expires_at"]),
            )
            return super().review_cross(preview)
        except (KeyError, TypeError, ValueError):
            return None


__all__ = ("OperatorReviewSession",)
