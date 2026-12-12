"""Run-local cleanup registration shared by manager callbacks."""

from _thread import LockType
from collections.abc import Callable
from pathlib import Path
from threading import Lock

from base_harness.discovery_release import DiscoveryReleasePolicy
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import HttpForwardProxy, TrafficStore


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
