"""Promote an operator-approved browser preview through the common sender.

The preview itself is an aborted browser request, never source evidence. The
common HTTP sender owns the actual transaction and its request/response record.
POST previews require an exact observed inverse, B baseline, grants, and
post-restore state checks before their transaction can become a source.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx

from base_harness.bola_post_gate import (
    BolaPostGate,
    ExactPostGrant,
    SourcePostPreview,
    prepared_request_digest,
)
from base_harness.config import PolicyConfig, ToolLimits
from base_harness.redaction import is_sensitive_name
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.common.http import (
    ProxySource,
    http_tools,
    send_private_post_bytes,
)
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.transactions import PointerError, TransactionStore, resolve_pointer
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .normal_capture import NormalRequestPreview, NormalRequestPreviewRegistry
from .observed_post import OperatorPostReviewBook
from .provenance import attested_capture


@dataclass(frozen=True, slots=True)
class ExactPreviewReadGrant:
    """Trusted operator decision for one fully prepared GET transaction."""

    run_id: str
    worker_run_id: str
    intent_id: str
    account_id: str
    approval_ref: str
    preview_id: str
    transaction_id: str
    method: str
    url: str
    auth_context_id: str
    auth_snapshot_id: str
    request_sha256: str
    expires_at: datetime
    read_semantics_confirmed: bool


ReadReviewer = Callable[[NormalRequestPreview, str], ExactPreviewReadGrant | None]


@dataclass(frozen=True, slots=True)
class ExactStateReadGrant:
    """Operator-approved B state read at one fixed stage."""

    run_id: str
    worker_run_id: str
    account_id: str
    auth_context_id: str
    auth_snapshot_id: str
    transaction_id: str
    url: str
    request_sha256: str
    expires_at: datetime
    read_semantics_confirmed: bool


@dataclass(frozen=True, slots=True)
class PostPreviewSourceBundle:
    """Private operator input; never accepted from a model tool argument."""

    baseline_transaction_id: str
    identity_transaction_id: str
    restore_observation_transaction_id: str
    baseline_state_sha256: str
    object_pointer: str
    object_id: str
    state_field: str
    mutation_field: str
    safe_reversible: bool
    source_grant: ExactPostGrant
    restore_grant: ExactPostGrant
    post_read: ExactStateReadGrant
    final_read: ExactStateReadGrant
    source_approval_ref: str
    reviewer_digest: str
    object_id_location: str = ""
    object_id_selector: str = ""


PostBundleProvider = Callable[[NormalRequestPreview, str], PostPreviewSourceBundle | None]
TrustedPrincipalBinder = Callable[..., bool]


def _record_headers(record: dict[str, Any]) -> tuple[tuple[str, str], ...] | None:
    try:
        return tuple((item["name"], item["value"]) for item in record["request"]["headers"])
    except (KeyError, TypeError, ValueError):
        return None


def _state(record: dict[str, Any]) -> Any | None:
    response = record.get("response") or {}
    body = response.get("body") or {}
    if (
        response.get("status") != 200
        or body.get("state") != "captured"
        or body.get("truncated") is not False
    ):
        return None
    try:
        return json.loads(body["text"])
    except (KeyError, TypeError, ValueError):
        return None


def _complete_post(record: dict[str, Any]) -> bool:
    response = record.get("response") or {}
    body = response.get("body") or {}
    execution = record.get("execution") or {}
    return bool(
        response.get("status") in range(200, 300)
        and body.get("state") == "captured"
        and body.get("truncated") is False
        and execution.get("error") is None
        and execution.get("timeout") is False
        and execution.get("redirects") == []
    )


def _state_sha256(state: Any) -> str:
    return hashlib.sha256(
        json.dumps(state, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _unique_json(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    output: dict[str, Any] = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("duplicate JSON field")
        output[key] = value
    return output


def _replace_json_pointer(document: Any, pointer: str, value: Any) -> Any:
    if not pointer.startswith("/"):
        raise ValueError("missing field pointer")
    copy = deepcopy(document)
    tokens = [token.replace("~1", "/").replace("~0", "~") for token in pointer[1:].split("/")]
    parent = copy
    for token in tokens[:-1]:
        parent = parent[int(token)] if isinstance(parent, list) else parent[token]
    key = tokens[-1]
    if isinstance(parent, list):
        parent[int(key)] = value
    elif isinstance(parent, dict) and key in parent:
        parent[key] = value
    else:
        raise ValueError("field pointer does not select a value")
    return copy


def _selected_object_id(
    location: str,
    selector: str,
    url: str,
    raw_body: bytes,
) -> str | None:
    """Read exactly one scalar ID at the reviewed replay location."""
    try:
        if location == "path":
            if not selector.isdecimal() or str(int(selector)) != selector:
                return None
            segments = [segment for segment in urlsplit(url).path.split("/") if segment]
            value = segments[int(selector)]
        elif location in {"query", "form"}:
            if not selector or "#" not in selector:
                return None
            name, occurrence = selector.rsplit("#", 1)
            if not name or occurrence != "0":
                return None
            raw = urlsplit(url).query if location == "query" else raw_body.decode("utf-8")
            pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=True)
            selected = [value for key, value in pairs if key == name]
            if len(selected) != 1:
                return None
            value = selected[0]
        elif location == "json":
            document = json.loads(raw_body.decode("utf-8"), object_pairs_hook=_unique_json)
            value = resolve_pointer(document, selector)
        else:
            return None
    except (
        IndexError,
        KeyError,
        PointerError,
        TypeError,
        ValueError,
        UnicodeDecodeError,
        RecursionError,
    ):
        return None
    return str(value) if type(value) in {str, int} and str(value) else None


def _reversible_body_values(
    source_raw: bytes,
    restore_raw: bytes,
    field: str,
) -> tuple[str | int, str | int] | None:
    """Require one reviewed application field to be the only body change."""
    try:
        source_text, restore_text = source_raw.decode("utf-8"), restore_raw.decode("utf-8")
        if field.startswith("/"):
            source = json.loads(source_text, object_pairs_hook=_unique_json)
            restore = json.loads(restore_text, object_pairs_hook=_unique_json)
            old, new = resolve_pointer(restore, field), resolve_pointer(source, field)
            if _replace_json_pointer(source, field, old) != restore:
                return None
        else:
            if not field or any(char in field for char in "#&=/?"):
                return None
            source_pairs = parse_qsl(source_text, keep_blank_values=True, strict_parsing=True)
            restore_pairs = parse_qsl(restore_text, keep_blank_values=True, strict_parsing=True)
            if [key for key, _ in source_pairs] != [key for key, _ in restore_pairs]:
                return None
            indexes = [index for index, (key, _) in enumerate(source_pairs) if key == field]
            if len(indexes) != 1:
                return None
            index = indexes[0]
            old, new = restore_pairs[index][1], source_pairs[index][1]
            if any(
                source_pairs[pos] != restore_pairs[pos]
                for pos in range(len(source_pairs))
                if pos != index
            ):
                return None
        if type(old) not in {str, int} or type(new) is not type(old) or old == new:
            return None
        return old, new
    except (
        UnicodeDecodeError,
        KeyError,
        PointerError,
        TypeError,
        ValueError,
        IndexError,
        RecursionError,
    ):
        return None


def _matches(
    grant: ExactPreviewReadGrant | None,
    preview: NormalRequestPreview,
    transaction_id: str,
) -> bool:
    if not isinstance(grant, ExactPreviewReadGrant):
        return False
    return bool(
        grant.run_id == preview.run_id
        and grant.worker_run_id == preview.worker_run_id
        and grant.intent_id == preview.intent_id
        and grant.account_id == preview.account_id
        and grant.approval_ref == preview.approval_ref
        and grant.preview_id == preview.preview_id
        and grant.transaction_id == transaction_id
        and grant.method == "GET"
        and grant.url == preview.url
        and grant.auth_context_id == preview.auth_context_id
        and grant.auth_snapshot_id == preview.auth_snapshot_id
        and grant.request_sha256 == preview.request_sha256
        and grant.expires_at.tzinfo is not None
        and grant.expires_at > datetime.now(UTC)
        and grant.read_semantics_confirmed is True
    )


def _replay_headers(
    preview: NormalRequestPreview,
    auth_store: AuthContextStore,
    transport: httpx.BaseTransport | None,
) -> dict[str, str] | None:
    """Prove the common sender will prepare the exact browser request pre-send."""
    if preview.method != "GET" or preview.raw_body != b"":
        return None
    return _exact_headers(
        "GET",
        preview.url,
        preview.headers,
        b"",
        preview.auth_context_id,
        preview.request_sha256,
        auth_store,
        transport,
    )


def _exact_headers(
    method: str,
    url: str,
    headers: tuple[tuple[str, str], ...],
    raw_body: bytes,
    auth_context_id: str,
    expected_sha256: str,
    auth_store: AuthContextStore,
    transport: httpx.BaseTransport | None,
) -> dict[str, str] | None:
    """Retain every application header while stripping only transport fields."""
    if len({name.lower() for name, _ in headers}) != len(headers):
        return None
    protected = {"authorization", "cookie", "proxy-authorization", "x-api-key"}
    transport_headers = {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "proxy-connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
    }
    if any(
        name.lower() == "connection"
        and any(token.strip().lower() not in transport_headers for token in value.split(","))
        for name, value in headers
    ):
        return None
    observed_hosts = [value for name, value in headers if name.lower() == "host"]
    if observed_hosts and observed_hosts != [urlsplit(url).netloc]:
        return None
    if any(
        (name.lower() in protected and name.lower() != "authorization")
        or (is_sensitive_name(name) and name.lower() != "authorization")
        for name, _ in headers
    ):
        return None
    ordinary = {
        name: value
        for name, value in headers
        if name.lower() != "authorization" and name.lower() not in transport_headers
    }
    try:
        injected = auth_store.inject(auth_context_id, url, ordinary, method=method)
    except AuthContextError:
        return None
    observed_auth = [value for name, value in headers if name.lower() == "authorization"]
    actual_auth = [value for name, value in injected.items() if name.lower() == "authorization"]
    if len(observed_auth) != 1 or observed_auth != actual_auth:
        return None
    try:
        with httpx.Client(transport=transport, follow_redirects=False) as client:
            request = client.build_request(
                method, url, headers=injected, content=raw_body if method == "POST" else None
            )
            prepared = prepared_request_digest(
                request.method, str(request.url), request.headers.multi_items(), request.content
            )
    except (httpx.HTTPError, ValueError, TypeError):
        return None
    if prepared != expected_sha256:
        return None
    return ordinary


def _validate_state_read(
    grant: ExactStateReadGrant,
    preview: NormalRequestPreview,
    call_id: str,
    baseline: dict[str, Any],
    auth: AuthContextStore,
    transport: httpx.BaseTransport | None,
) -> dict[str, str] | None:
    if (
        not isinstance(grant, ExactStateReadGrant)
        or grant.run_id != preview.run_id
        or grant.worker_run_id != preview.worker_run_id
        or grant.account_id != preview.account_id
        or grant.auth_context_id != preview.auth_context_id
        or grant.auth_snapshot_id != preview.auth_snapshot_id
        or grant.transaction_id != call_id
        or grant.url != baseline["request"]["url"]
        or grant.request_sha256 != baseline["execution"].get("prepared_request_sha256")
        or grant.expires_at.tzinfo is None
        or grant.expires_at <= datetime.now(UTC)
        or grant.read_semantics_confirmed is not True
    ):
        return None
    headers = _record_headers(baseline)
    if headers is None:
        return None
    return _exact_headers(
        "GET",
        grant.url,
        headers,
        b"",
        grant.auth_context_id,
        grant.request_sha256,
        auth,
        transport,
    )


def _validate_post_bundle(
    preview: NormalRequestPreview,
    source_call_id: str,
    bundle: PostPreviewSourceBundle,
    store: TransactionStore,
    auth: AuthContextStore,
    book: OperatorPostReviewBook,
    transport: httpx.BaseTransport | None,
    policy: PolicyConfig,
    trusted_principal_binder: TrustedPrincipalBinder | None,
    gate: BolaPostGate,
) -> (
    tuple[dict[str, str], dict[str, str], dict[str, str], dict[str, str], bytes, str, str | int]
    | None
):
    if not isinstance(bundle, PostPreviewSourceBundle) or bundle.safe_reversible is not True:
        return None
    origin = f"{urlsplit(preview.url).scheme}://{urlsplit(preview.url).netloc}"
    if trusted_principal_binder is None or not bundle.identity_transaction_id:
        return None
    try:
        identity_bound = trusted_principal_binder(
            worker_run_id=preview.worker_run_id,
            account_id=preview.account_id,
            context_id=preview.auth_context_id,
            identity_transaction_id=bundle.identity_transaction_id,
            origin=origin,
        )
    except Exception:
        identity_bound = False
    if identity_bound is not True:
        return None
    principal = auth.trusted_principal_for(
        preview.auth_context_id, preview.run_id, preview.account_id, origin
    )
    source, restore = bundle.source_grant, bundle.restore_grant
    if (
        not principal
        or not isinstance(source, ExactPostGrant)
        or not isinstance(restore, ExactPostGrant)
    ):
        return None
    if (
        source.run_id != preview.worker_run_id
        or source.call_id != source_call_id
        or source.purpose != "source"
        or source.method != "POST"
        or source.url != preview.url
        or source.body_sha256 != hashlib.sha256(preview.raw_body).hexdigest()
        or source.request_sha256 != preview.request_sha256
        or source.selector != bundle.object_id_selector
        or source.auth_context_id != preview.auth_context_id
        or source.auth_snapshot_id != preview.auth_snapshot_id
        or source.principal_id != principal
        or source.max_calls != 1
        or source.source_side_effect_free
        or not source.required_restore_call_id
        or restore.run_id != source.run_id
        or restore.call_id != source_call_id + "-restore"
        or source.required_restore_call_id != restore.call_id
        or restore.purpose != "requester_restore"
        or restore.method != "POST"
        or restore.max_calls != 1
        or restore.candidate_id != source.candidate_id
        or restore.selector != source.selector
        or restore.auth_context_id != source.auth_context_id
        or restore.auth_snapshot_id != source.auth_snapshot_id
        or restore.principal_id != principal
        or restore.source_transaction_id != source_call_id
        or restore.source_sha256 != source.request_sha256
        or not source.expires_at
        or not restore.expires_at
        or datetime.fromisoformat(source.expires_at) <= datetime.now(UTC)
        or datetime.fromisoformat(restore.expires_at) <= datetime.now(UTC)
        or not bundle.source_approval_ref
        or len(bundle.reviewer_digest) != 64
    ):
        return None
    risky = ("transfer", "withdraw", "delete", "password", "payment", "send-money")
    if any(token in urlsplit(preview.url).path.lower() for token in risky):
        return None
    for url in (preview.url, restore.url):
        if policy.url_scope_error("url", url) is not None:
            return None
    if restore.url != source.url:
        return None
    if bundle.object_id_location not in {"path", "query", "json", "form"}:
        return None
    ids = (bundle.restore_observation_transaction_id, bundle.baseline_transaction_id)
    if not all(ids) or len(set(ids)) != 2:
        return None
    baseline = store.get(preview.worker_run_id, bundle.baseline_transaction_id)
    restore_observed = store.get(preview.worker_run_id, ids[0])
    if baseline is None or restore_observed is None:
        return None
    order = store.ids(preview.worker_run_id)
    if order.index(ids[0]) >= order.index(ids[1]):
        return None
    if not all(
        attested_capture(store, auth, preview.worker_run_id, record)
        for record in (baseline, restore_observed)
    ):
        return None
    if (
        baseline["request"].get("method") != "GET"
        or baseline["request"].get("auth_context_id") != preview.auth_context_id
        or baseline["execution"].get("auth_snapshot_id") != preview.auth_snapshot_id
        or restore_observed["request"].get("method") != "POST"
        or restore_observed["request"].get("auth_context_id") != preview.auth_context_id
        or restore_observed["request"].get("url") != restore.url
        or restore_observed["execution"].get("auth_snapshot_id") != preview.auth_snapshot_id
        or restore_observed["execution"].get("prepared_request_sha256") != restore.request_sha256
        or (restore_observed.get("response") or {}).get("status") not in range(200, 300)
    ):
        return None
    baseline_state = _state(baseline)
    if baseline_state is None or _state_sha256(baseline_state) != bundle.baseline_state_sha256:
        return None
    try:
        if str(resolve_pointer(baseline_state, bundle.object_pointer)) != bundle.object_id:
            return None
        raw_restore = store.raw_request_body(preview.worker_run_id, ids[0])
        if raw_restore is None or len(raw_restore) > 65_536:
            return None
        if (
            _selected_object_id(
                bundle.object_id_location,
                bundle.object_id_selector,
                preview.url,
                preview.raw_body,
            )
            != bundle.object_id
            or _selected_object_id(
                bundle.object_id_location,
                bundle.object_id_selector,
                restore.url,
                raw_restore,
            )
            != bundle.object_id
        ):
            return None
        before = resolve_pointer(baseline_state, bundle.state_field)
        values = _reversible_body_values(preview.raw_body, raw_restore, bundle.mutation_field)
        if values is None:
            return None
        original, changed = values
        if original != before or any(token in bundle.mutation_field.lower() for token in risky):
            return None
    except (
        PointerError,
        UnicodeDecodeError,
        KeyError,
        TypeError,
        ValueError,
        IndexError,
        RecursionError,
    ):
        return None
    if hashlib.sha256(raw_restore).hexdigest() != restore.body_sha256:
        return None
    source_headers = _exact_headers(
        "POST",
        preview.url,
        preview.headers,
        preview.raw_body,
        preview.auth_context_id,
        preview.request_sha256,
        auth,
        transport,
    )
    restore_pairs = _record_headers(restore_observed)
    restore_headers = (
        _exact_headers(
            "POST",
            restore.url,
            restore_pairs,
            raw_restore,
            preview.auth_context_id,
            restore.request_sha256,
            auth,
            transport,
        )
        if restore_pairs is not None
        else None
    )
    post_headers = _validate_state_read(
        bundle.post_read, preview, source_call_id + "-post", baseline, auth, transport
    )
    final_headers = _validate_state_read(
        bundle.final_read, preview, source_call_id + "-final", baseline, auth, transport
    )
    if None in (source_headers, restore_headers, post_headers, final_headers):
        return None
    # Every internal call ID must be free before exposing the source grant. A
    # late collision on the restore ID could otherwise strand B's changed state.
    if not _post_call_ids_available(store, preview.worker_run_id, source_call_id):
        return None
    gate.guard_url(source.url)
    gate.guard_url(restore.url)
    store.register_normal_preview_attempt(
        preview.worker_run_id, source_call_id, preview.request_sha256
    )
    # Expose the source grant to the gate only after the complete recovery
    # bundle and observed B evidence have passed all preflight checks.
    book.add_source_bundle(
        source,
        restore,
        approval_ref=bundle.source_approval_ref,
        reviewer_digest=bundle.reviewer_digest,
        expires_at=datetime.fromisoformat(source.expires_at),
    )
    reviewed = book.review_source(
        SourcePostPreview(
            preview.worker_run_id,
            source_call_id,
            "POST",
            preview.url,
            source.body_sha256,
            source.request_sha256,
            preview.auth_context_id,
            preview.auth_snapshot_id,
            preview.headers,
            preview.raw_body,
        )
    )
    if reviewed != (source, restore) or not book.audit_id_for(
        "source", preview.worker_run_id, source_call_id
    ):
        return None
    return (
        source_headers,
        restore_headers,
        post_headers,
        final_headers,
        raw_restore,
        bundle.baseline_state_sha256,
        changed,
    )


def _post_call_ids_available(
    store: TransactionStore, worker_run_id: str, source_call_id: str
) -> bool:
    ids = (
        source_call_id,
        source_call_id + "-post",
        source_call_id + "-restore",
        source_call_id + "-final",
    )
    return len(set(ids)) == len(ids) and all(
        store.get(worker_run_id, transaction_id) is None
        and store.get_reference(worker_run_id, transaction_id) is None
        and store.normal_preview_source_status(worker_run_id, transaction_id) is None
        for transaction_id in ids
    )


def _post_result(
    source_id: str,
    reason: str,
    *,
    restore_id: str = "",
    final_id: str = "",
    source_eligible: bool = False,
    manual_recovery: bool = False,
) -> ToolOutput:
    return ToolOutput(
        json.dumps(
            {
                "assessment": "REVIEW" if not source_eligible else "SOURCE_READY",
                "source_eligible": source_eligible,
                "source_transaction_id": source_id,
                "restore_transaction_id": restore_id,
                "final_transaction_id": final_id,
                "manual_recovery_required": manual_recovery,
                "reason": reason,
            },
            sort_keys=True,
        ),
        is_error=not source_eligible,
    )


def _run_post_preview(
    *,
    preview: NormalRequestPreview,
    context: ToolContext,
    store: TransactionStore,
    auth: AuthContextStore,
    policy: PolicyConfig,
    limits: ToolLimits,
    transport: httpx.BaseTransport | None,
    proxy: ProxySource | None,
    budget: NetworkRequestBudget | None,
    gate: BolaPostGate | None,
    book: OperatorPostReviewBook | None,
    provider: PostBundleProvider | None,
    binder: TrustedPrincipalBinder | None,
    common_get: ToolSpec,
) -> tuple[ToolOutput, bool]:
    """Return result and whether source dispatch was attempted or uncertain."""
    source_id = context.call_id
    if gate is None or book is None or provider is None:
        return _post_result(source_id, "operator source and restore review unavailable"), False
    try:
        bundle = provider(preview, source_id)
    except Exception:
        bundle = None
    if bundle is None:
        return _post_result(source_id, "operator B source/restore bundle missing"), False
    try:
        prepared = _validate_post_bundle(
            preview, source_id, bundle, store, auth, book, transport, policy, binder, gate
        )
    except (
        AuthContextError,
        PointerError,
        KeyError,
        TypeError,
        ValueError,
        IndexError,
        RecursionError,
    ):
        prepared = None
    if prepared is None:
        return _post_result(
            source_id, "B baseline, inverse request, identity or exact grants missing"
        ), False
    (
        source_headers,
        restore_headers,
        post_headers,
        final_headers,
        raw_restore,
        baseline_hash,
        changed,
    ) = prepared
    source, restore = bundle.source_grant, bundle.restore_grant
    source_output = send_private_post_bytes(
        store=store,
        limits=limits,
        auth_store=auth,
        bola_post_gate=gate,
        context=context,
        auth_context_id=preview.auth_context_id,
        url=source.url,
        headers=source_headers,
        raw_body=preview.raw_body,
        transport=transport,
        proxy=proxy,
        network_budget=budget,
    )
    source_record = store.get(context.run_id, source_id)
    if source_record is None:
        return _post_result(source_id, "common POST sender rejected before dispatch"), False
    error = (source_record.get("execution") or {}).get("error")
    if error in {
        "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED",
        "AuthContextError",
        "BOLA_POST_EXACT_GRANT_REQUIRED",
    }:
        return _post_result(
            source_id, "exact POST grant or network budget denied before send"
        ), False
    source_evidence_ok = not (
        source_output.is_error
        or not attested_capture(
            store, auth, context.run_id, source_record, allow_pending_preview=True
        )
        or source_record["execution"].get("prepared_request_sha256") != preview.request_sha256
        or not _complete_post(source_record)
        or gate.grant_for(context.run_id, source_id) != source
        or not all(gate.receipts(context.run_id, source_id))
    )
    # Once the common sender reached a possibly dispatched POST, an incomplete
    # response or proxy receipt cannot prove B's state stayed unchanged. Keep
    # the source ineligible, but continue with the pre-reviewed B recovery and
    # a final state read instead of leaving B changed on this REVIEW path.
    source_audit = book.source_dispatch_ref(source) is not None
    post_id = source_id + "-post"
    post_result = common_get.handler(
        {
            "method": "GET",
            "url": bundle.post_read.url,
            "headers": post_headers,
            "auth_context_id": preview.auth_context_id,
        },
        ToolContext(context.run_id, post_id, context.evidence_ids, context.timeout_s),
    )
    post_record = store.get(context.run_id, post_id)
    post_state = _state(post_record) if post_record is not None else None
    try:
        post_values_ok = (
            post_state is not None
            and str(resolve_pointer(post_state, bundle.object_pointer)) == bundle.object_id
            and resolve_pointer(post_state, bundle.state_field) == changed
        )
    except (PointerError, KeyError, TypeError, ValueError, IndexError):
        post_values_ok = False
    post_ok = (
        not post_result.is_error
        and post_record is not None
        and post_values_ok
        and post_record["execution"].get("prepared_request_sha256")
        == bundle.post_read.request_sha256
        and attested_capture(store, auth, context.run_id, post_record)
    )
    # A successful source may have changed B. Restore once even if the state
    # read failed; the reviewed inverse is the only permitted recovery action.
    restore_id = source_id + "-restore"
    origin = f"{urlsplit(preview.url).scheme}://{urlsplit(preview.url).netloc}"
    if (
        auth.trusted_principal_for(
            preview.auth_context_id, preview.run_id, preview.account_id, origin
        )
        != source.principal_id
        or auth.snapshot_id(preview.auth_context_id, restore.url) != restore.auth_snapshot_id
    ):
        return _post_result(
            source_id, "B authentication changed before restore", manual_recovery=True
        ), True
    restore_result = send_private_post_bytes(
        store=store,
        limits=limits,
        auth_store=auth,
        bola_post_gate=gate,
        context=ToolContext(context.run_id, restore_id, context.evidence_ids, context.timeout_s),
        auth_context_id=preview.auth_context_id,
        url=restore.url,
        headers=restore_headers,
        raw_body=raw_restore,
        transport=transport,
        proxy=proxy,
        network_budget=budget,
    )
    restore_record = store.get(context.run_id, restore_id)
    if (
        restore_result.is_error
        or restore_record is None
        or not _complete_post(restore_record)
        or not attested_capture(store, auth, context.run_id, restore_record)
        or restore_record["execution"].get("prepared_request_sha256") != restore.request_sha256
        or gate.grant_for(context.run_id, restore_id) != restore
        or not all(gate.receipts(context.run_id, restore_id))
    ):
        return _post_result(
            source_id,
            "B restore failed or dispatch uncertain",
            restore_id=restore_id,
            manual_recovery=True,
        ), True
    restore_audit = book.source_dispatch_ref(restore) is not None
    final_id = source_id + "-final"
    final_result = common_get.handler(
        {
            "method": "GET",
            "url": bundle.final_read.url,
            "headers": final_headers,
            "auth_context_id": preview.auth_context_id,
        },
        ToolContext(context.run_id, final_id, context.evidence_ids, context.timeout_s),
    )
    final_record = store.get(context.run_id, final_id)
    final_state = _state(final_record) if final_record is not None else None
    baseline_record = store.get(context.run_id, bundle.baseline_transaction_id)
    baseline_state = _state(baseline_record) if baseline_record is not None else None
    try:
        final_values_ok = (
            final_state is not None
            and baseline_state is not None
            and str(resolve_pointer(final_state, bundle.object_pointer)) == bundle.object_id
            and resolve_pointer(final_state, bundle.state_field)
            == resolve_pointer(baseline_state, bundle.state_field)
        )
    except (PointerError, KeyError, TypeError, ValueError, IndexError):
        final_values_ok = False
    final_ok = (
        not final_result.is_error
        and final_record is not None
        and final_values_ok
        and _state_sha256(final_state) == baseline_hash
        and final_record["execution"].get("prepared_request_sha256")
        == bundle.final_read.request_sha256
        and attested_capture(store, auth, context.run_id, final_record)
    )
    if not all((source_evidence_ok, post_ok, source_audit, restore_audit, final_ok)):
        return _post_result(
            source_id,
            (
                "source dispatch or response uncertain; B final state checked"
                if not source_evidence_ok and final_ok
                else "B source/restore evidence or final state incomplete"
            ),
            restore_id=restore_id,
            final_id=final_id,
            manual_recovery=not final_ok,
        ), True
    try:
        store.promote_normal_preview_source(context.run_id, source_id, preview.request_sha256)
    except ValueError:
        return _post_result(
            source_id,
            "source promotion failed after B restore",
            restore_id=restore_id,
            final_id=final_id,
        ), True
    return _post_result(
        source_id,
        "B source sent once and state restored",
        restore_id=restore_id,
        final_id=final_id,
        source_eligible=True,
    ), True


def bola_send_normal_preview_tool(
    store: TransactionStore,
    auth_store: AuthContextStore,
    previews: NormalRequestPreviewRegistry,
    policy: PolicyConfig,
    limits: ToolLimits,
    *,
    reviewer: ReadReviewer | None = None,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
    network_budget: NetworkRequestBudget | None = None,
    require_proxy_receipt: bool = True,
    bola_post_gate: BolaPostGate | None = None,
    post_review_book: OperatorPostReviewBook | None = None,
    post_bundle_provider: PostBundleProvider | None = None,
    trusted_principal_binder: TrustedPrincipalBinder | None = None,
) -> ToolSpec:
    """One-use normal sender; POST needs a trusted reversible source bundle."""
    common_get = http_tools(
        store,
        limits,
        auth_store=auth_store,
        transport=transport,
        proxy=proxy,
        network_budget=network_budget,
    )[0]

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        preview_id = args.get("preview_id")
        if not isinstance(preview_id, str) or not preview_id:
            return ToolOutput("REVIEW: a private preview ID is required", is_error=True)
        preview = previews.reserve(context.run_id, preview_id)
        if preview is None:
            return ToolOutput(
                "REVIEW: preview missing, expired, busy or already sent", is_error=True
            )
        attempted = False
        try:
            binding = store.get_worker_binding(context.run_id)
            parts = urlsplit(preview.url)
            if (
                not all(
                    (
                        preview.run_id,
                        preview.intent_id,
                        preview.account_id,
                        preview.approval_ref,
                        preview.auth_context_id,
                    )
                )
                or preview.worker_run_id != context.run_id
                or binding != (preview.run_id, preview.intent_id)
                or preview.method not in {"GET", "POST"}
                or parts.scheme not in {"http", "https"}
                or not parts.netloc
                or parts.fragment
                or policy.url_scope_error("url", preview.url) is not None
                or store.get(context.run_id, context.call_id) is not None
                or store.get_reference(context.run_id, context.call_id) is not None
            ):
                return ToolOutput(
                    "REVIEW: preview scope or transaction binding mismatch", is_error=True
                )
            if preview.method == "POST":
                return ToolOutput(
                    "REVIEW: POST requires the separate mutating preview sender",
                    is_error=True,
                )
            try:
                snapshot = auth_store.snapshot_id(preview.auth_context_id, preview.url)
            except AuthContextError:
                return ToolOutput("REVIEW: authentication context unavailable", is_error=True)
            if snapshot != preview.auth_snapshot_id:
                return ToolOutput("REVIEW: authentication snapshot changed", is_error=True)
            headers = _replay_headers(preview, auth_store, transport)
            if headers is None:
                return ToolOutput(
                    "REVIEW: prepared GET differs from browser preview", is_error=True
                )
            if reviewer is None:
                return ToolOutput("REVIEW: exact operator HTTP approval required", is_error=True)
            try:
                grant = reviewer(preview, context.call_id)
            except Exception:
                grant = None
            if not _matches(grant, preview, context.call_id):
                return ToolOutput(
                    "REVIEW: exact GET approval or read semantics missing", is_error=True
                )
            # The common handler owns network budget, sender capture and timeout.
            try:
                store.register_normal_preview_attempt(
                    context.run_id, context.call_id, preview.request_sha256
                )
            except ValueError:
                return ToolOutput("REVIEW: duplicate preview transaction", is_error=True)
            attempted = True
            result = common_get.handler(
                {
                    "method": "GET",
                    "url": preview.url,
                    "headers": headers,
                    "auth_context_id": preview.auth_context_id,
                },
                context,
            )
            record = store.get(context.run_id, context.call_id)
            if isinstance(record, dict) and (
                (record.get("execution") or {}).get("error")
                in {"XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED", "AuthContextError"}
            ):
                # This error is set before client.send. The failed transaction
                # remains ineligible, but a new call ID may retry the preview.
                attempted = False
            if not isinstance(record, dict):
                # A normal return without a transaction comes only from the
                # common sender's pre-dispatch duplicate/busy checks. An
                # exception remains uncertain and keeps the preview consumed.
                attempted = False
                return ToolOutput(
                    "REVIEW: common sender did not store a transaction", is_error=True
                )
            response = record.get("response")
            execution = record.get("execution") or {}
            prepared_hash = execution.get("prepared_request_sha256")
            if (
                result.is_error
                or not isinstance(response, dict)
                or response.get("status") != 200
                or response.get("body", {}).get("state") != "captured"
                or response.get("body", {}).get("truncated")
                or execution.get("error") is not None
                or execution.get("timeout")
                or record.get("request", {}).get("method") != "GET"
                or record.get("request", {}).get("url") != preview.url
                or record.get("request", {}).get("auth_context_id") != preview.auth_context_id
                or execution.get("auth_snapshot_id") != preview.auth_snapshot_id
                or prepared_hash != preview.request_sha256
            ):
                return ToolOutput(
                    json.dumps(
                        {
                            "transaction_id": context.call_id,
                            "source_eligible": False,
                            "assessment": "REVIEW",
                            "reason": "sent GET lacks a complete matching normal response",
                        },
                        sort_keys=True,
                    ),
                    is_error=True,
                )
            if require_proxy_receipt and not attested_capture(
                store,
                auth_store,
                context.run_id,
                record,
                allow_pending_preview=True,
            ):
                return ToolOutput(
                    json.dumps(
                        {
                            "transaction_id": context.call_id,
                            "source_eligible": False,
                            "assessment": "REVIEW",
                            "reason": "proxy receipt is missing",
                        },
                        sort_keys=True,
                    ),
                    is_error=True,
                )
            try:
                store.promote_normal_preview_source(
                    context.run_id, context.call_id, preview.request_sha256
                )
            except ValueError:
                return ToolOutput(
                    json.dumps(
                        {
                            "transaction_id": context.call_id,
                            "source_eligible": False,
                            "assessment": "REVIEW",
                            "reason": "source promotion binding failed",
                        },
                        sort_keys=True,
                    ),
                    is_error=True,
                )
            return ToolOutput(
                json.dumps(
                    {
                        "transaction_id": context.call_id,
                        "source_kind": "observed_normal_request",
                        "source_eligible": True,
                        "request_sha256": prepared_hash,
                        "status": 200,
                    },
                    sort_keys=True,
                )
            )
        finally:
            previews.finish(preview_id, sent_or_uncertain=attempted)

    return ToolSpec(
        name="bola_send_normal_preview",
        description=(
            "Send an operator-reviewed private browser GET preview once through http_request. "
            "An aborted POST preview remains REVIEW until source and restore grants exist."
        ),
        parameters={
            "type": "object",
            "properties": {"preview_id": {"type": "string", "minLength": 1}},
            "required": ["preview_id"],
            "additionalProperties": False,
        },
        handler=handler,
    )


def bola_send_normal_post_preview_tool(
    store: TransactionStore,
    auth_store: AuthContextStore,
    previews: NormalRequestPreviewRegistry,
    policy: PolicyConfig,
    limits: ToolLimits,
    *,
    bola_post_gate: BolaPostGate,
    post_review_book: OperatorPostReviewBook,
    post_bundle_provider: PostBundleProvider,
    trusted_principal_binder: TrustedPrincipalBinder,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
    network_budget: NetworkRequestBudget | None = None,
) -> ToolSpec:
    """State-changing POST source bridge, with its own outer policy approval."""
    common_get = http_tools(
        store,
        limits,
        auth_store=auth_store,
        transport=transport,
        proxy=proxy,
        network_budget=network_budget,
    )[0]

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        preview_id = args.get("preview_id")
        exact_url = args.get("url")
        if (
            not isinstance(preview_id, str)
            or not preview_id
            or not isinstance(exact_url, str)
            or not exact_url
            or args.get("method") != "POST"
        ):
            return ToolOutput("REVIEW: exact POST preview and URL required", is_error=True)
        preview = previews.reserve(context.run_id, preview_id)
        if preview is None:
            return ToolOutput("REVIEW: private POST preview unavailable", is_error=True)
        attempted = False
        try:
            if (
                preview.method != "POST"
                or preview.url != exact_url
                or store.get_worker_binding(context.run_id) != (preview.run_id, preview.intent_id)
                or preview.worker_run_id != context.run_id
                or policy.url_scope_error("url", exact_url) is not None
                or not _post_call_ids_available(store, context.run_id, context.call_id)
            ):
                return _post_result(context.call_id, "POST preview scope mismatch")
            try:
                if auth_store.snapshot_id(preview.auth_context_id, exact_url) != (
                    preview.auth_snapshot_id
                ):
                    return _post_result(context.call_id, "B auth snapshot changed")
            except AuthContextError:
                return _post_result(context.call_id, "B auth unavailable")
            attempted = True  # an exception after entry may hide dispatch
            output, attempted = _run_post_preview(
                preview=preview,
                context=context,
                store=store,
                auth=auth_store,
                policy=policy,
                limits=limits,
                transport=transport,
                proxy=proxy,
                budget=network_budget,
                gate=bola_post_gate,
                book=post_review_book,
                provider=post_bundle_provider,
                binder=trusted_principal_binder,
                common_get=common_get,
            )
            return output
        finally:
            previews.finish(preview_id, sent_or_uncertain=attempted)

    return ToolSpec(
        name="bola_send_normal_post_preview",
        description=(
            "Send one operator-reviewed POST source and exact B restore. Requires a "
            "separate method/URL policy approval and verified B baseline/inverse."
        ),
        parameters={
            "type": "object",
            "properties": {
                "preview_id": {"type": "string", "minLength": 1},
                "url": {"type": "string", "minLength": 1},
                "method": {"type": "string", "const": "POST"},
            },
            "required": ["preview_id", "url", "method"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("url",),
    )
