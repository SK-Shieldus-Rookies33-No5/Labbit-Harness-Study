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


@pytest.fixture
def gate_only_permission_urls(monkeypatch):
    """Let a scripted planner's malformed permission URL reach the run's approval gate.

    The planner validator rejects the gate's `invalid_url` cases early (Iter53b,
    `iterative._permission_url_errors`). Tests of the gate's own invalid_url denial and the
    permission revision/recovery it triggers opt out of that mirror with this fixture."""
    from base_harness.planner import iterative

    monkeypatch.setattr(iterative, "_permission_url_errors", lambda _index, _request: [])
