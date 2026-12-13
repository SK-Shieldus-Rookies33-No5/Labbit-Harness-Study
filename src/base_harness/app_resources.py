"""Run-local resource lifetimes and cleanup registration."""

from __future__ import annotations

from _thread import LockType
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from base_harness.app_worker import _LoopIntentWorker
from base_harness.contracts import ContractRunner
from base_harness.core_compat_wiring import CoreCompatState
from base_harness.discovery_release import DiscoveryReleasePolicy
from base_harness.engine import ExplorationEngine
from base_harness.engine.permissions import GrantFence
from base_harness.engine.runtime import _ReviewedPermission
from base_harness.intent_context import ExclusionEpoch, ExclusionState
from base_harness.model.exchanges import ExchangeCapture
from base_harness.planner import Planner
from base_harness.protocols import (
    IntentWorker,
    LineageBundle,
    RunExporter,
    ToolExecutor,
    VulnerabilityRevalidator,
)
from base_harness.tools.auth import (
    OPERATOR_PHP_AUTH_CONTEXT_ID,
    AuthContextError,
    AuthContextStore,
    canonical_http_origin,
    validate_php_session_value,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import HttpForwardProxy, TrafficStore
from base_harness.types import AssurancePolicy, EngineRunResult, ObjectiveSpec


class _RunCleanups:
    def __init__(self) -> None:
        self._lock = Lock()
        self._pending: dict[Path, Callable[[], None]] = {}

    def register(self, run_dir: Path, cleanup: Callable[[], None]) -> None:
        with self._lock:
            self._pending[run_dir] = cleanup

    def close(self, run_dir: Path) -> None:
        with self._lock:
            cleanup = self._pending.pop(run_dir, None)
        if cleanup is not None:
            cleanup()


def _register_run_resources(
    *,
    lock: LockType,
    run_dir: Path,
    release_policy: DiscoveryReleasePolicy,
    deactivate: Callable[[], None],
    contract_traffic: dict[str, TrafficStore],
    run_store: TransactionStore,
    run_auth_store: AuthContextStore,
    close_ledger: Callable[[], None],
    proxy_server: HttpForwardProxy | None,
    traffic_store: TrafficStore,
    register_cleanup: Callable[[Path, Callable[[], None]], None] | None,
    pop_cleanup: Callable[[Path], None] | None,
) -> Callable[[], None]:
    closed = False

    def close_resources() -> None:
        nonlocal closed
        release_policy.close()
        with lock:
            if closed:
                return
            closed = True
        deactivate()
        contract_traffic.pop("store", None)
        run_store.set_durable_sink(None)
        run_store.cookie_sessions.discard(run_dir.name)
        run_store.clear_run_secret_index(run_dir.name)
        run_auth_store.clear()
        close_ledger()
        try:
            if proxy_server is not None:
                proxy_server.close()
        finally:
            traffic_store.close()

    if register_cleanup is not None:
        register_cleanup(run_dir, close_resources)

    def release_and_close() -> None:
        if pop_cleanup is not None:
            pop_cleanup(run_dir)
        else:
            close_resources()

    return release_and_close


class _RunLineageHost:
    """The `LineageHost` of one run (RFC v6, section 3.4): exclusion inputs read from the run's
    `AuthContextStore` (every context ID ever registered, released ones included) and its
    `TransactionStore` (run-secret index epoch and probe). Returns no credential value."""

    def __init__(
        self, auth_store: AuthContextStore | None, transaction_store: TransactionStore,
        run_id: str,
    ) -> None:
        self._auth_store = auth_store
        self._transaction_store = transaction_store
        self._run_id = run_id

    def exclusion_state(self, run_id: str) -> ExclusionState:
        context_ids = (
            self._auth_store.ever_registered_context_ids()
            if self._auth_store is not None else frozenset()
        )
        secrets, complete = self._transaction_store.run_secret_epoch(run_id)
        store = self._transaction_store
        return ExclusionState(
            run_id, ExclusionEpoch(len(context_ids), secrets, complete), context_ids,
            lambda text: store.run_text_contains_secret(run_id, text),
        )

    def account_lease_states(
        self, run_id: str, origins: Sequence[str],
    ) -> tuple[tuple[str, str, str], ...] | None:
        if self._auth_store is None or run_id != self._run_id:
            return None
        return self._auth_store.account_lease_states(run_id, origins)



class _ResourceScopedEngine(ExplorationEngine):
    """ExplorationEngine subclass that opens and closes run-local traffic/proxy resources."""

    def __init__(
        self,
        *,
        planner: Planner,
        worker: IntentWorker,
        planner_executor: ToolExecutor | None,
        revalidator: VulnerabilityRevalidator | None,
        exporter: RunExporter | None,
        default_planner_tools: tuple[str, ...] = (),
        permission_gate: Callable[[tuple[dict[str, Any], ...]], bool | _ReviewedPermission] | None,
        permission_recovery_gate: Callable[
            [tuple[dict[str, Any], ...], Callable[[Callable[[], None]], bool], Mapping[str, Any]],
            bool,
        ]
        | None = None,
        on_open_resources: Callable[[], Callable[[], None]],
        operator_auth_store: AuthContextStore | None = None,
        operator_auth_origins: frozenset[str] = frozenset(),
        document_reader: Callable[[str, str], str] | None = None,
        permission_approval_mode: str = "interactive",
        model_capture: ExchangeCapture | None = None,
        event_secrets: Callable[[], tuple[str, ...]],
        contract_runner: ContractRunner | None = None,
        assurance_policy: AssurancePolicy,
        checklist: Mapping[str, Any] | None = None,
        lineage_host: _RunLineageHost | None = None,
        grant_fence: GrantFence | None = None,
        discovery_release: DiscoveryReleasePolicy | None = None,
        lineage_bundle: LineageBundle | None = None,
        core_compat_state: CoreCompatState | None = None,
    ) -> None:
        if not isinstance(assurance_policy, AssurancePolicy):
            # Every engine the application assembles is tier-aware; there is no legacy default.
            raise TypeError("an application engine requires its frozen assurance policy")
        super().__init__(
            planner,
            worker,
            capability_digest=planner.snapshot.digest,
            planner_executor=planner_executor,
            revalidator=revalidator,
            exporter=exporter,
            permission_gate=permission_gate,
            permission_recovery_gate=permission_recovery_gate,
            document_reader=document_reader,
            permission_approval_mode=permission_approval_mode,
            model_capture=model_capture,
            event_secrets=event_secrets,
            contract_runner=contract_runner,
            assurance_policy=assurance_policy,
            checklist=checklist,
            lineage_host=lineage_host,
            grant_fence=grant_fence,
            discovery_release=discovery_release,
            # Iter51: the run's assembled lineage seams (`lineage_assembly.lineage_bundle_for`);
            # None keeps the engine default (`LINEAGE_OPS`, the same object a bundle holds).
            lineage_ops=lineage_bundle.ops if lineage_bundle is not None else None,
            core_compat_state=core_compat_state,
        )
        self.lineage_bundle = lineage_bundle
        self._on_open_resources = on_open_resources
        self._default_planner_tools = default_planner_tools
        self._operator_auth_store = operator_auth_store
        self._operator_auth_origins = operator_auth_origins

    def register_operator_php_session(self, *, origin: str, value: str) -> str:
        """Install one origin-bound PHP session in this run's memory-only auth store."""
        parts = urlsplit(origin)
        if parts.path not in {"", "/"} or parts.query or parts.fragment:
            raise AuthContextError("Operator PHP session requires a bare origin")
        canonical_origin = canonical_http_origin(origin)
        if (
            self._operator_auth_store is None
            or canonical_origin not in self._operator_auth_origins
            or not isinstance(self._worker, _LoopIntentWorker)
        ):
            raise AuthContextError("Operator PHP session is unavailable for this run and origin")
        session_value = validate_php_session_value(value)
        self._operator_auth_store.register(
            OPERATOR_PHP_AUTH_CONTEXT_ID,
            origin=canonical_origin,
            headers={"Cookie": f"PHPSESSID={session_value}"},
            operator_static=True,
        )
        self._worker.enable_operator_php_session(canonical_origin)
        return OPERATOR_PHP_AUTH_CONTEXT_ID

    def run(self, spec: ObjectiveSpec | str, **kwargs: Any) -> EngineRunResult:
        objective_spec = ObjectiveSpec(spec) if isinstance(spec, str) else spec
        if not objective_spec.constraints.planner_tools and self._default_planner_tools:
            objective_spec = replace(
                objective_spec,
                constraints=replace(objective_spec.constraints,
                                    planner_tools=self._default_planner_tools),
            )
        try:
            close_resources = self._on_open_resources()
            try:
                return super().run(objective_spec, **kwargs)
            finally:
                close_resources()
        finally:
            if self._operator_auth_store is not None:
                self._operator_auth_store.clear()
