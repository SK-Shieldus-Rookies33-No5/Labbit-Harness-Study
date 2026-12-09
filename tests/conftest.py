"""Make tests/support importable (shared fixtures and maintainer tools, not a package)."""

import sys
from pathlib import Path

import pytest

SUPPORT = str(Path(__file__).resolve().parent / "support")
if SUPPORT not in sys.path:
    sys.path.insert(0, SUPPORT)


@pytest.fixture(autouse=True)
def _no_planner_in_round_retry_sleep(monkeypatch):
    """Planner in-round retries back off with real sleeps (2-8 s); tests never wait for them.

    A test that checks the waits replaces `iterative._in_round_retry_sleep` itself."""
    from base_harness.planner import iterative

    monkeypatch.setattr(iterative, "_in_round_retry_sleep", lambda _seconds: None)
