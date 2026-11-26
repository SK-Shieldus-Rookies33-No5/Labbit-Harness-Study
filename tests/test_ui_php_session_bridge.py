"""Offline run-scoped operator PHP session handoff contracts."""

from __future__ import annotations

import json

import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.tools.auth import (
    OPERATOR_PHP_AUTH_CONTEXT_ID,
    AuthContextError,
)
from base_harness.types import ObjectiveSpec, RunLifecycleStatus, ScopeSpec


def test_operator_php_session_is_origin_bound_and_cleared_if_resources_fail(tmp_path):
    secret = "abcDEF0123456789"
    spec = ObjectiveSpec(
        "Inspect scoped page",
        scope=ScopeSpec(target_urls=("https://EXAMPLE.test:443/path?q=1",)),
    )
    harness = Harness(
        HarnessConfig(
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=("example.test",)),
        ),
        model=ScriptedClient([]),
    )
    manager = harness.create_manager(out_dir=tmp_path)
    seen = []

    def setup(engine):
        seen.append(engine)
        with pytest.raises(AuthContextError):
            engine.register_operator_php_session(
                origin="https://other.test", value=secret
            )
        assert engine.register_operator_php_session(
            origin="https://EXAMPLE.test:443", value=secret
        ) == OPERATOR_PHP_AUTH_CONTEXT_ID
        store = engine._operator_auth_store
        assert store.inject(
            OPERATOR_PHP_AUTH_CONTEXT_ID, "https://example.test/path", {}
        )["Cookie"] == f"PHPSESSID={secret}"
        with pytest.raises(AuthContextError, match="origin"):
            store.inject(OPERATOR_PHP_AUTH_CONTEXT_ID, "https://other.test/path", {})
        assert OPERATOR_PHP_AUTH_CONTEXT_ID in engine._worker._system_prompt
        assert secret not in engine._worker._system_prompt

        def fail_open():
            raise RuntimeError("local resources unavailable")

        engine._on_open_resources = fail_open

    try:
        snapshot = manager.start_run(spec, run_id="one", engine_setup=setup)
        assert snapshot.status is RunLifecycleStatus.FAILED
        assert len(seen) == 1
        assert not seen[0]._operator_auth_store.exists(OPERATOR_PHP_AUTH_CONTEXT_ID)
        assert secret not in json.dumps(manager.get_snapshot("one"), default=str)
        assert secret.encode() not in (tmp_path / "one" / "run.sqlite3").read_bytes()
    finally:
        manager.shutdown()
