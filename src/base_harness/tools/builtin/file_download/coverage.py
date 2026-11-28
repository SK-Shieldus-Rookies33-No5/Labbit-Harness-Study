"""Conservative, run-scoped coverage for observed download surfaces."""

from __future__ import annotations

import hashlib
import json
import re
from threading import Lock
from urllib.parse import parse_qsl, urlsplit

from base_harness.tools.transactions import TransactionStore

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", re.I)
_FILENAME = re.compile(r"[^/\\]+\.[A-Za-z0-9]{1,10}")


def _shape(value: str) -> str:
    if _UUID.fullmatch(value):
        return "<uuid>"
    if value.isdecimal():
        return "<number>"
    if _FILENAME.fullmatch(value):
        return "<filename>"
    return value


def surface_keys(record: dict, location: str, parameter: str) -> tuple[str, str]:
    """Identify a route shape and one selector without exposing file or auth values."""
    request = record["request"]
    parsed = urlsplit(request["url"])
    path = [_shape(part) for part in parsed.path.split("/")]
    query = sorted(
        (name, _shape(value)) for name, value in parse_qsl(parsed.query, keep_blank_values=True)
    )
    route = [
        parsed.scheme.lower(), parsed.netloc.lower(), path, query,
        request.get("auth_context_id"),
    ]
    route_key = hashlib.sha256(json.dumps(route, ensure_ascii=False).encode()).hexdigest()
    selector = [route_key, location, parameter if location == "query" else _shape(parameter)]
    selector_key = hashlib.sha256(json.dumps(selector, ensure_ascii=False).encode()).hexdigest()
    return route_key, selector_key


class VerifiedDownloadSurfaces:
    """Share conclusive coverage across workers of one planner run only."""

    def __init__(self) -> None:
        self._verified: dict[str, dict[str, set[str]]] = {}
        self._lock = Lock()

    @staticmethod
    def _run_id(store: TransactionStore, worker_run_id: str) -> str:
        binding = store.get_worker_binding(worker_run_id)
        return binding[0] if binding is not None else worker_run_id

    def covered(
        self, store: TransactionStore, worker_run_id: str, route_key: str, selector_key: str
    ) -> bool:
        run_id = self._run_id(store, worker_run_id)
        with self._lock:
            covered = self._verified.get(run_id, {})
            return route_key in covered.get("fail_routes", set()) or selector_key in covered.get(
                "selectors", set()
            )

    def mark(
        self, store: TransactionStore, worker_run_id: str, route_key: str,
        selector_key: str, verdict: str,
    ) -> None:
        if verdict not in {"FAIL", "PASS"}:
            return
        run_id = self._run_id(store, worker_run_id)
        with self._lock:
            covered = self._verified.setdefault(run_id, {})
            category, key = (
                ("fail_routes", route_key) if verdict == "FAIL" else ("selectors", selector_key)
            )
            covered.setdefault(category, set()).add(key)
