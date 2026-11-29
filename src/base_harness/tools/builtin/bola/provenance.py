"""Private correlation of prepared HTTP requests, auth snapshots and proxy ingress."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import TransactionStore


def attested_capture(
    store: TransactionStore,
    auth: AuthContextStore,
    run_id: str,
    record: dict[str, Any],
    *,
    fresh_before: datetime | None = None,
    max_age: timedelta = timedelta(minutes=5),
    allow_pending_preview: bool = False,
) -> bool:
    """Require the same actual request hash at sender and proxy, and live auth snapshot."""
    request = record.get("request") or {}
    execution = record.get("execution") or {}
    tx_id = record.get("transaction_id")
    context_id = request.get("auth_context_id")
    url = request.get("url")
    prepared = execution.get("prepared_request_sha256")
    snapshot = execution.get("auth_snapshot_id")
    if (
        record.get("run_id") != run_id
        or (
            not allow_pending_preview and store.normal_preview_source_status(run_id, tx_id) is False
        )
        or not all(isinstance(v, str) and v for v in (tx_id, context_id, url, prepared, snapshot))
        or execution.get("error") is not None
        or execution.get("timeout") is not False
        or execution.get("redirects") != []
    ):
        return False
    try:
        if auth.snapshot_id(context_id, url) != snapshot:
            return False
        sent = datetime.fromisoformat(execution["sent_at"])
        before = fresh_before or datetime.now(UTC)
        if sent.tzinfo is None or not timedelta(0) <= before - sent <= max_age:
            return False
    except (AuthContextError, KeyError, TypeError, ValueError):
        return False
    sink = store.traffic_store
    if sink is None:
        return False
    binding = store.get_worker_binding(run_id)
    durable_run = binding[0] if binding else run_id
    try:
        ingress = sink.get(run_id=durable_run, worker_run_id=run_id, transaction_id=tx_id)
    except (AttributeError, TypeError, ValueError):
        return False
    return bool(
        ingress is not None
        and ingress.source == "proxy"
        and ingress.method == request.get("method")
        and ingress.url == url
        and (ingress.record.get("execution") or {}).get("upstream_dispatched") is True
        and (ingress.record.get("execution") or {}).get("proxy_request_sha256") == prepared
    )
