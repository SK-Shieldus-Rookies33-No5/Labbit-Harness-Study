"""Thread-safe accounting for outbound HTTP requests in one bounded run.

An accepted reservation represents one attempt to send a request. Policy-blocked
browser requests do not consume budget; attempted requests that fail after the
reservation still do. The same object can be shared by Harness HTTP tools and
Playwright route callbacks without relying on post-hoc log estimates.
"""

from __future__ import annotations

import re
from threading import Lock


class NetworkRequestBudget:
    """Atomically reserve a bounded number of outbound network requests."""

    def __init__(self, limit: int, *, parent: NetworkRequestBudget | None = None) -> None:
        if type(limit) is not int or limit < 0:
            raise ValueError("network request limit must be a non-negative integer")
        if parent is not None and (
            not isinstance(parent, NetworkRequestBudget) or parent._parent is not None
        ):
            raise ValueError("network request budget parent must be a root budget")
        self.limit = limit
        self._parent = parent
        self._used = 0
        self._denied = 0
        self._by_source: dict[str, int] = {}
        self._lock = Lock()

    def reserve(self, source: str) -> bool:
        """Return false before send when the shared limit has been reached."""
        if not isinstance(source, str) or re.fullmatch(r"[a-z][a-z0-9_]{0,31}", source) is None:
            raise ValueError("invalid network request budget source")
        with self._lock:
            if self._used >= self.limit:
                self._denied += 1
                return False
            if self._parent is not None:
                # Every child takes its own lock before the shared parent's
                # lock. Check and charge both while holding both locks, so a
                # concurrent worker cannot overspend the run-wide ceiling.
                with self._parent._lock:
                    if self._parent._used >= self._parent.limit:
                        self._denied += 1
                        self._parent._denied += 1
                        return False
                    self._parent._used += 1
                    self._parent._by_source[source] = (
                        self._parent._by_source.get(source, 0) + 1
                    )
            self._used += 1
            self._by_source[source] = self._by_source.get(source, 0) + 1
            return True

    def snapshot(self) -> dict[str, int | bool | dict[str, int]]:
        """Return counters only; no URL, headers, or response content."""
        with self._lock:
            return {
                "limit": self.limit,
                "used": self._used,
                "remaining": self.limit - self._used,
                "exhausted": self._used >= self.limit,
                "denied": self._denied,
                "by_source": dict(self._by_source),
            }

    def exhaustion_snapshot(self) -> dict[str, int | bool | dict[str, int]]:
        """Report the ceiling that actually blocked this child budget."""
        own = self.snapshot()
        if not own["exhausted"] and self._parent is not None:
            parent = self._parent.snapshot()
            if parent["exhausted"]:
                return parent
        return own

    @property
    def used(self) -> int:
        with self._lock:
            return self._used

    @property
    def denied(self) -> int:
        with self._lock:
            return self._denied

    @property
    def remaining(self) -> int:
        with self._lock:
            return self.limit - self._used

    @property
    def exhausted(self) -> bool:
        with self._lock:
            return self._used >= self.limit
