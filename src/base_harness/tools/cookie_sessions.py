"""Run-scoped, in-memory cookie jars for explicitly selected HTTP sessions."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from threading import Lock, RLock

import httpx


@dataclass
class CookieSession:
    cookies: httpx.Cookies = field(default_factory=httpx.Cookies)
    lock: RLock = field(default_factory=RLock)


class CookieSessionStore:
    def __init__(self) -> None:
        self._sessions: dict[tuple[str, str], CookieSession] = {}
        self._lock = Lock()

    @contextmanager
    def use(self, run_id: str, session_id: str) -> Iterator[CookieSession]:
        with self._lock:
            session = self._sessions.setdefault((run_id, session_id), CookieSession())
        # A jar must not be read and replaced by two concurrent requests at once.
        with session.lock:
            yield session

    def discard(self, run_id: str) -> None:
        with self._lock:
            for key in tuple(self._sessions):
                if key[0] == run_id:
                    del self._sessions[key]
