"""Integrated backend acceptance tests (proxy, traffic, report, revalidation, server, exports)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import threading
import zipfile
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from base_harness.app import Harness
from base_harness.config import LEGACY_MODEL_ENV, HarnessConfig, ModelConfig, PolicyConfig
from base_harness.model import OpenAICompatClient
from base_harness.report.exporter import DefaultRunExporter
from base_harness.server import LocalRunServer, ServerConfig
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RevalidationStatus,
    RunLifecycleStatus,
    ScopeSpec,
    ToolCall,
)


@pytest.fixture(autouse=True)
def _isolate_model_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never read a real .env or inherit provider selection / legacy model variables."""
    monkeypatch.setattr("base_harness.config.load_dotenv", lambda *a, **k: False)
    for name in ("LLM_PROVIDER_FILE", *LEGACY_MODEL_ENV):
        monkeypatch.delenv(name, raising=False)


def _load_backend_module() -> Any:
    root = Path(__file__).resolve().parent.parent
    module_path = root / "tests" / "support" / "backend_acceptance.py"
    spec = importlib.util.spec_from_file_location("backend_acceptance_support", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _disable_capture_for_in_process_model(monkeypatch: pytest.MonkeyPatch, mod: Any) -> None:
    harness = mod.Harness

    def build(config: HarnessConfig, *, model, **kwargs):
        return harness(replace(config, capture_model_exchanges=False), model=model, **kwargs)

    monkeypatch.setattr(mod, "Harness", build)


def test_offline_backend_cli_and_full_e2e_pipeline(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parent.parent
    out_dir = tmp_path / "offline-cli"

    completed = subprocess.run(
        [sys.executable, "tests/support/backend_acceptance.py", "--out-dir", str(out_dir)],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    summary = json.loads(completed.stdout)

    assert summary["mode"] == "offline"
    assert summary["status"] == "completed"
    assert summary["stop_reason"] == "planner_completed"
    assert summary["completed"] is True
    assert summary["rounds"] == 3
    assert summary["intents_executed"] == 2

    assert summary["traffic"]["entries_count"] == 3
    assert summary["traffic"]["sources"] == ["proxy"]
    assert summary["traffic"]["correlation_valid"] is True
    assert summary["traffic"]["secrets_masked"] is True
    assert summary["traffic"]["upstream_stripped_internal_headers"] is True

    assert summary["snapshots"]["initial_count"] == 2
    assert summary["snapshots"]["revised_count"] == 3
    assert summary["snapshots"]["revalidated_count"] == 4
    assert summary["snapshots"]["originals_preserved"] is True

    by_check = {item["check"]: item for item in summary["vulnerabilities"]}
    assert by_check["security-headers"]["verdict"] == "FAIL"
    assert by_check["security-headers"]["revalidation_status"] == "refuted"
    assert by_check["security-headers"]["snapshot_count"] == 2
    assert by_check["custom-workflow"]["verdict"] == "REVIEW"
    assert by_check["custom-workflow"]["revalidation_status"] == "inconclusive"
    assert by_check["custom-workflow"]["snapshot_count"] == 1

    assert summary["artifacts"] == {
        "traffic_db_exists": True,
        "report_history_exists": True,
        "revalidation_history_exists": True,
    }

    srv = summary["server"]
    assert srv["traffic_total"] == 3
    assert srv["event_seqs_monotonic"] is True
    assert srv["has_report_updated_event"] is True
    assert srv["has_revalidation_completed_event"] is True
    assert srv["sse_ends_cleanly"] is True
    assert srv["csv_row_count"] == 2
    assert "manifest.json" in srv["zip_members"]
    assert "vulnerabilities.csv" in srv["zip_members"]
    assert "vulnerabilities.json" in srv["zip_members"]
    assert len([m for m in srv["zip_members"] if m.startswith("evidence/")]) == 4
    assert srv["markdown_bytes"] > 0
    assert srv["json_bytes"] > 0
    assert srv["secrets_masked"] is True


def test_revalidation_error_inconclusive_cross_run_isolation_and_cancel(tmp_path: Path) -> None:
    mod = _load_backend_module()
    assert not hasattr(mod, "ensure_manager_callbacks")
    assert not hasattr(mod, "_narrow_policy_for_objective")
    with mod.SyntheticBackendServer() as fixture:
        config = HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path,
            policy=PolicyConfig(allowed_hosts=(fixture.authority,)),
        )
        harness = Harness(
            config,
            model=mod.BackendAcceptanceOfflineModel(fixture.base_url),
            use_http_proxy=True,
        )
        exporter = DefaultRunExporter()
        manager = harness.create_manager(
            out_dir=tmp_path,
            max_concurrent_runs=2,
            exporter=exporter,
            use_http_proxy=True,
        )

        try:
            with (
                LocalRunServer(
                    manager, ServerConfig(host="127.0.0.1", port=0), exporter=exporter
                ) as server,
                httpx.Client(base_url=server.url, trust_env=False, timeout=15.0) as client,
            ):
                for run_id in ("iso_run_a", "iso_run_b"):
                    resp = client.post(
                        "/runs",
                        json={
                            "run_id": run_id,
                            "objective": f"Inspect {fixture.base_url}/",
                            "scope": {
                                "allowed_hosts": [fixture.authority],
                                "target_urls": [f"{fixture.base_url}/"],
                            },
                            "constraints": {
                                "max_rounds": 4,
                                "max_intents_per_round": 2,
                                "max_total_intents": 4,
                                "max_total_steps": 16,
                                "max_total_tool_calls": 12,
                                "max_concurrency": 1,
                            },
                            "background": True,
                        },
                    )
                    assert resp.status_code == 201
                    snap = manager.wait(run_id, timeout_s=30.0)
                    assert snap.status is RunLifecycleStatus.COMPLETED

                # 1. Verify native Harness.create_manager callbacks directly (no private patches)
                # and verify upstream 503 error during revalidation yields INCONCLUSIVE
                assert len(manager.search_traffic("iso_run_a", limit=10)) == 3
                assert manager.update_report("iso_run_a", note="native callback check") is not None
                fixture.set_service_unavailable(True)
                reval_a = manager.revalidate_run("iso_run_a")
                by_check_a = {
                    v.finding.check: v.revalidation_status for v in reval_a.vulnerabilities
                }
                assert by_check_a["security-headers"] is RevalidationStatus.INCONCLUSIVE
                assert by_check_a["custom-workflow"] is RevalidationStatus.INCONCLUSIVE

                # 2. Cross-run isolation: run_a has its fresh revalidation entry (4 total),
                # while run_b retains untouched traffic (3 total) & NOT_RUN revalidation
                traffic_a = client.get("/runs/iso_run_a/traffic").json()["entries"]
                traffic_b = client.get("/runs/iso_run_b/traffic").json()["entries"]
                assert len(traffic_a) == 4
                assert len(traffic_b) == 3
                assert all(item["run_id"] == "iso_run_a" for item in traffic_a)
                assert all(item["run_id"] == "iso_run_b" for item in traffic_b)
                result_b = manager.get_result("iso_run_b")
                assert result_b is not None
                assert all(
                    v.revalidation_status is RevalidationStatus.NOT_RUN
                    for v in result_b.vulnerabilities
                )

                # 3. Cooperative mid-run cancel via HTTP /runs/{id}/cancel
                entered = threading.Event()
                release = threading.Event()

                class _SlowModel:
                    def complete(
                        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
                    ) -> ModelResponse:
                        _ = messages, tools
                        entered.set()
                        release.wait(timeout=5.0)
                        return ModelResponse(
                            Message(
                                "assistant",
                                json.dumps(
                                    {"action": "complete", "proposed_outcome": "achieved",
                                        "summary": "late", "intents": []}
                                ),
                            ),
                            FinishReason.STOP,
                        )

                cancel_harness = Harness(
                    config,
                    model=_SlowModel(),
                    use_http_proxy=True,
                )
                cancel_mgr = cancel_harness.create_manager(
                    out_dir=tmp_path / "cancel_runs",
                    exporter=exporter,
                    use_http_proxy=True,
                )
                try:
                    with (
                        LocalRunServer(
                            cancel_mgr, ServerConfig(host="127.0.0.1", port=0), exporter=exporter
                        ) as cancel_srv,
                        httpx.Client(
                            base_url=cancel_srv.url, trust_env=False, timeout=10.0
                        ) as cancel_client,
                    ):
                        c_start = cancel_client.post(
                            "/runs",
                            json={
                                "run_id": "cancel_run_1",
                                "objective": "Cancel test",
                                "scope": {
                                    "allowed_hosts": [fixture.authority],
                                    "target_urls": [f"{fixture.base_url}/"],
                                },
                                "background": True,
                            },
                        )
                        assert c_start.status_code == 201
                        assert entered.wait(timeout=5.0)
                        c_resp = cancel_client.post(
                            "/runs/cancel_run_1/cancel",
                            json={"reason": "operator requested stop"},
                        )
                        assert c_resp.status_code == 200
                        assert c_resp.json()["status"] in {"cancel_requested", "cancelled"}
                        release.set()
                        settled = cancel_mgr.wait("cancel_run_1", timeout_s=5.0)
                        assert settled.status is RunLifecycleStatus.CANCELLED
                        # Terminal status preserved on subsequent cancel
                        c_again = cancel_client.post("/runs/cancel_run_1/cancel")
                        assert c_again.status_code == 200
                        assert c_again.json()["status"] == "cancelled"
                finally:
                    release.set()
                    cancel_mgr.shutdown()
        finally:
            manager.shutdown()


def test_provider_inspection_masks_secrets_and_blocks_external_tool_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_backend_module()
    secret_val = "sk-live-do-not-leak-in-output"
    monkeypatch.setenv("BACKEND_TEST_API_KEY", secret_val)
    provider_json = tmp_path / "provider.json"
    provider_json.write_text(
        json.dumps(
            {
                "schema_version": "provider-1",
                "base_url": "https://remote-inference.invalid/v1",
                "model": "test-model",
                "api_key_env": "BACKEND_TEST_API_KEY",
            }
        ),
        encoding="utf-8",
    )

    probe, model_cfg = mod.inspect_live_provider(provider_file=provider_json, probe=False)
    assert probe.available is True
    assert probe.api_key_present is True
    assert probe.api_key_env == "BACKEND_TEST_API_KEY"
    assert model_cfg is not None and model_cfg.api_key == secret_val
    assert secret_val not in json.dumps(probe.to_safe_dict())

    # Even with a remote inference URL, tool scope remains strictly restricted to loopback
    with mod.SyntheticBackendServer() as fixture:

        class _ExternalAttemptModel:
            def complete(
                self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
            ) -> ModelResponse:
                _ = tools
                if "iterative exploration planner" in messages[0].content:
                    state = json.loads(messages[-1].content)
                    if state["round_index"] == 1:
                        return ModelResponse(
                            Message(
                                "assistant",
                                json.dumps(
                                    {
                                        "action": "continue",
                                        "summary": "Attempt external tool call",
                                        "intents": [
                                            {
                                                "id": "ext_probe",
                                                "intent": "External check",
                                                "target": "https://external.example.invalid/",
                                                "task": "Attempt external fetch",
                                                "instructions": "Call http_request.",
                                                "profile_id": "general",
                                                "max_steps": 2,
                                                "max_tool_calls": 1,
                                            }
                                        ],
                                    }
                                ),
                            ),
                            FinishReason.STOP,
                        )
                    return ModelResponse(
                        Message(
                            "assistant",
                            json.dumps({"action": "complete", "proposed_outcome": "achieved",
                                "summary": "Done", "intents": []}),
                        ),
                        FinishReason.STOP,
                    )

                last = messages[-1]
                if last.role == "user":
                    return ModelResponse(
                        Message(
                            "assistant",
                            tool_calls=(
                                ToolCall(
                                    "ext_1",
                                    "http_request",
                                    {
                                        "url": "https://external.example.invalid/api",
                                        "method": "GET",
                                    },
                                ),
                            ),
                        ),
                        FinishReason.TOOL_CALLS,
                    )
                return ModelResponse(
                    Message("assistant", f"Blocked: {last.content}"), FinishReason.STOP
                )

        config = HarnessConfig(
            capture_model_exchanges=False,
            log_dir=tmp_path / "ext_guard",
            policy=PolicyConfig(allowed_hosts=(fixture.authority,)),
        )
        harness = Harness(config, model=_ExternalAttemptModel(), use_http_proxy=True)
        res = harness.run_iterative(
            ObjectiveSpec(
                objective="Verify external scope stays blocked",
                scope=ScopeSpec(
                    allowed_hosts=(fixture.authority,),
                    target_urls=(f"{fixture.base_url}/",),
                ),
            )
        )
        assert res.status.value == "completed" and not res.completed
        activities = res.state.summaries[0].tool_activities
        assert activities[0].status.value == "blocked"
        assert "url_scope" in activities[0].preview


def test_inspect_live_provider_applies_bounded_overrides_for_provider_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_backend_module()
    secret_val = "sk-live-override-secret-value"
    monkeypatch.setenv("BACKEND_OVERRIDE_API_KEY", secret_val)
    provider_json = tmp_path / "provider.json"
    provider_json.write_text(
        json.dumps(
            {
                "schema_version": "provider-1",
                "base_url": "http://127.0.0.1:11434/v1",
                "model": "test-qwen-27b",
                "api_key_env": "BACKEND_OVERRIDE_API_KEY",
                "timeout_s": 600,
                "temperature": 0,
                "max_output_tokens": 8192,
                "reasoning": {"effort": "medium"},
                "max_retries": 2,
            }
        ),
        encoding="utf-8",
    )

    probe, model_cfg = mod.inspect_live_provider(provider_file=provider_json, probe=False)
    assert probe.available is True
    assert model_cfg is not None
    assert model_cfg.timeout_s == 45.0
    assert model_cfg.temperature == 0.0
    assert model_cfg.max_output_tokens == 2048
    assert model_cfg.reasoning_effort == "none"
    assert model_cfg.max_retries == 0
    assert probe.file_config == {
        "timeout_s": 600.0,
        "temperature": 0.0,
        "max_output_tokens": 8192,
        "reasoning": {"effort": "medium"},
        "max_retries": 2,
    }
    assert probe.effective_config == {
        "timeout_s": 45.0,
        "temperature": 0.0,
        "max_output_tokens": 2048,
        "reasoning": {"effort": "none"},
        "max_retries": 0,
    }
    assert secret_val not in json.dumps(probe.to_safe_dict())


def _provider_doc(**overrides: Any) -> str:
    doc: dict[str, Any] = {
        "schema_version": "provider-1",
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "file-model",
        "api_key_env": "SEL_TEST_API_KEY",
        "timeout_s": 600,
        "temperature": 0,
        "max_output_tokens": 8192,
        "reasoning": {"effort": "medium"},
        "max_retries": 2,
    }
    doc.update(overrides)
    return json.dumps(doc)


def _no_network(monkeypatch: pytest.MonkeyPatch, mod: Any) -> list[str]:
    calls: list[str] = []

    def _fail(*args: Any, **kwargs: Any) -> tuple[bool, str]:
        calls.append("probe")
        raise AssertionError("network probe must not run")

    monkeypatch.setattr(mod, "_probe_openai_endpoint", _fail)
    return calls


def test_explicit_provider_file_wins_over_env_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_backend_module()
    calls = _no_network(monkeypatch, mod)
    secret = "sk-selection-secret-value"
    monkeypatch.setenv("SEL_TEST_API_KEY", secret)
    explicit = tmp_path / "explicit.json"
    explicit.write_text(_provider_doc(model="explicit-model"), encoding="utf-8")
    other = tmp_path / "other.json"
    other.write_text(_provider_doc(model="env-model"), encoding="utf-8")
    monkeypatch.setenv("LLM_PROVIDER_FILE", str(other))

    probe, cfg = mod.inspect_live_provider(provider_file=explicit, probe=False)
    assert probe.available is True and cfg is not None
    assert cfg.model == "explicit-model"
    assert probe.model == "explicit-model"
    assert probe.source == str(explicit)
    assert secret not in json.dumps(probe.to_safe_dict())

    # Without the argument, the environment selector is used.
    probe2, cfg2 = mod.inspect_live_provider(probe=False)
    assert cfg2 is not None and cfg2.model == "env-model"
    assert calls == []


def test_no_selection_is_unavailable_and_consults_no_other_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_backend_module()
    calls = _no_network(monkeypatch, mod)
    monkeypatch.setenv("SEL_TEST_API_KEY", "sk-decoy-key-value")
    # Decoys that the old implicit discovery would have picked up.
    for rel in ("providers/spark-vllm-27b.json", "examples/providers/spark-vllm-27b.json"):
        decoy = tmp_path / rel
        decoy.parent.mkdir(parents=True, exist_ok=True)
        decoy.write_text(_provider_doc(model="decoy-model"), encoding="utf-8")
    (tmp_path / ".env").write_text(
        "LLM_BASE_URL=http://decoy.invalid/v1\nLLM_API_KEY=decoy-key\n", encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)

    probe, cfg = mod.inspect_live_provider(probe=True)
    assert cfg is None
    assert probe.available is False
    assert "no model provider file selected" in probe.reason
    assert "decoy" not in json.dumps(probe.to_safe_dict())
    assert calls == []

    summary = mod.run_live_smoke(tmp_path / "out")
    assert summary["live_status"] == "unavailable"
    assert "no model provider file selected" in summary["provider"]["reason"]


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("{not json", "not valid strict JSON"),
        (
            '{"schema_version": "provider-1", "schema_version": "provider-1"}',
            "duplicate field",
        ),
        (
            '{"schema_version":"provider-1","base_url":"http://127.0.0.1:1/v1","model":"m",'
            '"api_key_env":"SEL_TEST_API_KEY","api_key":"sk-literal-in-file-value"}',
            "'api_key' is forbidden",
        ),
    ],
)
def test_invalid_provider_file_is_unavailable_without_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, expected: str
) -> None:
    mod = _load_backend_module()
    calls = _no_network(monkeypatch, mod)
    monkeypatch.setenv("SEL_TEST_API_KEY", "sk-env-key-value")
    good = tmp_path / "good.json"
    good.write_text(_provider_doc(), encoding="utf-8")
    monkeypatch.setenv("LLM_PROVIDER_FILE", str(good))  # must not be used as a fallback
    bad = tmp_path / "bad.json"
    bad.write_text(content, encoding="utf-8")

    probe, cfg = mod.inspect_live_provider(provider_file=bad, probe=True)
    assert cfg is None
    assert probe.available is False
    assert expected in probe.reason
    assert "sk-literal-in-file-value" not in json.dumps(probe.to_safe_dict())
    assert calls == []


def test_legacy_model_env_makes_provider_unavailable_and_never_changes_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_backend_module()
    calls = _no_network(monkeypatch, mod)
    monkeypatch.setenv("SEL_TEST_API_KEY", "sk-env-key-value")
    provider = tmp_path / "provider.json"
    provider.write_text(_provider_doc(model="json-model"), encoding="utf-8")
    monkeypatch.setenv("LLM_MODEL", "legacy-override-model")

    probe, cfg = mod.inspect_live_provider(provider_file=provider, probe=True)
    assert cfg is None
    assert probe.available is False
    assert "LLM_MODEL" in probe.reason
    assert "legacy-override-model" not in json.dumps(probe.to_safe_dict())
    assert calls == []

    monkeypatch.setenv("LLM_MODEL", "")  # empty values are ignored
    probe2, cfg2 = mod.inspect_live_provider(provider_file=provider, probe=False)
    assert cfg2 is not None and cfg2.model == "json-model"


def test_caps_are_applied_reported_and_probe_false_stays_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_backend_module()
    calls = _no_network(monkeypatch, mod)
    secret = "sk-caps-secret-value"
    monkeypatch.setenv("SEL_TEST_API_KEY", secret)
    provider = tmp_path / "provider.json"
    provider.write_text(_provider_doc(), encoding="utf-8")

    probe, cfg = mod.inspect_live_provider(provider_file=provider, probe=False)
    assert probe.available is True and cfg is not None
    assert (cfg.timeout_s, cfg.max_output_tokens, cfg.reasoning_effort, cfg.max_retries) == (
        45.0,
        2048,
        "none",
        0,
    )
    assert cfg.model == "file-model" and cfg.base_url == "http://127.0.0.1:11434/v1"
    assert probe.file_config == {
        "timeout_s": 600.0,
        "temperature": 0.0,
        "max_output_tokens": 8192,
        "reasoning": {"effort": "medium"},
        "max_retries": 2,
    }
    assert probe.effective_config["timeout_s"] == 45.0
    assert probe.reason == "probe skipped"
    assert secret not in json.dumps(probe.to_safe_dict())
    assert calls == []

    # Values already below the caps are kept.
    provider.write_text(_provider_doc(timeout_s=10, max_output_tokens=512), encoding="utf-8")
    _, small = mod.inspect_live_provider(provider_file=provider, probe=False)
    assert small is not None and small.timeout_s == 10.0 and small.max_output_tokens == 512


def test_live_smoke_caps_provider_with_omitted_output_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_backend_module()
    monkeypatch.setenv("SEL_TEST_API_KEY", "test-only")
    provider = tmp_path / "provider.json"
    document = json.loads(_provider_doc())
    del document["max_output_tokens"]
    provider.write_text(json.dumps(document), encoding="utf-8")

    probe, cfg = mod.inspect_live_provider(provider_file=provider, probe=False)
    assert probe.available is True and cfg is not None
    assert probe.file_config["max_output_tokens"] is None
    assert cfg.max_output_tokens == 2048
    assert probe.effective_config["max_output_tokens"] == 2048


def test_metadata_capturing_wrapper_sanitizes_completion_and_excludes_raw_text() -> None:
    mod = _load_backend_module()
    planner_resp = SimpleNamespace(
        status="completed",
        model="fake-qwen",
        output=[
            SimpleNamespace(
                type="reasoning",
                summary=[SimpleNamespace(text="SECRET_REASONING_TRACE")],
                content=[],
                encrypted_content="encrypted-secret",
                id="reasoning-1",
            ),
            SimpleNamespace(
                type="message",
                content=[
                    SimpleNamespace(
                        type="output_text",
                        text='```json\n{"action":"complete","proposed_outcome":"achieved","summary":"done","intents":[]}\n```',
                    )
                ],
            ),
        ],
        usage=SimpleNamespace(
            input_tokens=100,
            output_tokens=50,
            total_tokens=150,
            output_tokens_details=SimpleNamespace(reasoning_tokens=20),
        ),
        incomplete_details=None,
        error=None,
    )
    worker_resp = SimpleNamespace(
        status="completed",
        model="fake-qwen",
        output=[
            SimpleNamespace(
                type="function_call",
                call_id="call_1",
                name="http_request",
                arguments='{"url":"http://127.0.0.1/SECRET_ARG"}',
            )
        ],
        usage=SimpleNamespace(input_tokens=200, output_tokens=2048, total_tokens=2248),
        incomplete_details=None,
        error=None,
    )
    responses = iter([planner_resp, worker_resp])
    fake_sdk = SimpleNamespace(responses=SimpleNamespace(create=lambda **_kw: next(responses)))
    cfg = ModelConfig(
        model="fake-qwen",
        max_output_tokens=2048,
        reasoning_effort="none",
        max_retries=0,
    )
    wrapper = mod._MetadataCapturingOpenAI(fake_sdk, cfg)

    planner_client = OpenAICompatClient(
        cfg, client=wrapper, response_format={"type": "json_object"}
    )
    worker_client = OpenAICompatClient(cfg, client=wrapper)

    planner_client.complete(
        [
            Message("system", "You are an iterative exploration planner."),
            Message(
                "user",
                json.dumps({"round_index": 2, "prior_summaries": [{"intent_id": "i1"}]}),
            ),
        ],
        [],
    )
    worker_client.complete(
        [Message("system", "worker"), Message("user", "fetch")],
        [{"type": "function", "function": {"name": "http_request"}}],
    )

    records = wrapper.records()
    serialized = json.dumps(records)
    assert "SECRET_REASONING_TRACE" not in serialized
    assert "SECRET_ARG" not in serialized
    assert "```json" not in serialized

    p_rec, w_rec = records
    assert p_rec["role_hint"] == "planner"
    assert p_rec["request"]["has_response_format"] is True
    assert p_rec["request"]["response_format_type"] == "json_object"
    assert p_rec["request"]["planner_round_index"] == 2
    assert p_rec["request"]["prior_summaries_count"] == 1
    assert p_rec["response"]["finish_reason"] == "completed"
    assert p_rec["response"]["content_starts_with_fence"] is True
    assert p_rec["response"]["content_json_valid"] is False
    assert p_rec["response"]["content_json_error"].startswith("JSONDecodeError")
    assert p_rec["response"]["reasoning_present"] is True
    assert p_rec["response"]["reasoning_source"] == "output.reasoning"
    assert p_rec["response"]["reasoning_length"] == len("SECRET_REASONING_TRACE")
    assert p_rec["response"]["usage"]["reasoning_tokens"] == 20
    assert p_rec["response"]["token_truncated"] is False

    assert w_rec["role_hint"] == "worker"
    assert w_rec["request"]["has_response_format"] is False
    assert w_rec["response"]["tool_calls_count"] == 1
    assert w_rec["response"]["tool_call_names"] == ["http_request"]
    assert w_rec["response"]["token_truncated"] is True


def test_run_live_smoke_rejects_budget_stop_and_requires_multi_round_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_backend_module()
    _disable_capture_for_in_process_model(monkeypatch, mod)
    monkeypatch.setenv("LIVE_TEST_KEY", "sk-live-offline-mock")
    provider_json = tmp_path / "provider.json"
    provider_json.write_text(
        json.dumps(
            {
                "schema_version": "provider-1",
                "base_url": "http://127.0.0.1:11434/v1",
                "model": "test-qwen-27b",
                "api_key_env": "LIVE_TEST_KEY",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(mod, "_probe_openai_endpoint", lambda *_a, **_kw: (True, "mock ok"))

    def _base_url_from_messages(messages: Sequence[Message]) -> str:
        state = json.loads(messages[-1].content)
        target_urls = state.get("scope", {}).get("target_urls") or []
        return str(target_urls[0]).rstrip("/")

    class _AlwaysContinueModel:
        def __init__(self) -> None:
            self._seq = 0

        def complete(
            self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
        ) -> ModelResponse:
            _ = tools
            if "iterative exploration planner" in messages[0].content:
                state = json.loads(messages[-1].content)
                r = state["round_index"]
                base = _base_url_from_messages(messages)
                return ModelResponse(
                    Message(
                        "assistant",
                        json.dumps(
                            {
                                "action": "continue",
                                "summary": f"Round {r}",
                                "intents": [
                                    {
                                        "id": f"probe_{r}",
                                        "intent": "Probe root",
                                        "target": f"{base}/",
                                        "task": f"Fetch {base}/",
                                        "instructions": "Call http_request.",
                                        "profile_id": "general",
                                        "max_steps": 3,
                                        "max_tool_calls": 2,
                                    }
                                ],
                            }
                        ),
                    ),
                    FinishReason.STOP,
                )
            if not any(m.role == "tool" for m in messages):
                self._seq += 1
                url = messages[0].content.split("Assigned target: ")[1].splitlines()[0].strip()
                return ModelResponse(
                    Message(
                        "assistant",
                        tool_calls=(ToolCall(f"c_{self._seq}", "http_request", {"url": url}),),
                    ),
                    FinishReason.TOOL_CALLS,
                )
            return ModelResponse(Message("assistant", "done"), FinishReason.STOP)

    budget_stop = mod.run_live_smoke(
        tmp_path / "budget_stop",
        provider_file=provider_json,
        run_id="live_budget_stop",
        model=_AlwaysContinueModel(),
    )
    assert budget_stop["status"] == "completed"
    assert budget_stop["stop_reason"] == "max_total_intents"
    assert budget_stop["planner_completed"] is False
    assert budget_stop["multi_round_feedback_verified"] is False
    assert budget_stop["live_status"] == "incomplete:max_total_intents"

    class _RootOnlyThreeRoundModel(_AlwaysContinueModel):
        def complete(
            self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
        ) -> ModelResponse:
            if "iterative exploration planner" in messages[0].content:
                state = json.loads(messages[-1].content)
                if state["round_index"] >= 3:
                    return ModelResponse(
                        Message(
                            "assistant",
                            json.dumps({"action": "complete", "proposed_outcome": "achieved",
                                "summary": "done", "intents": []}),
                        ),
                        FinishReason.STOP,
                    )
            return super().complete(messages, tools)

    root_only = mod.run_live_smoke(
        tmp_path / "root_only",
        provider_file=provider_json,
        run_id="live_root_only",
        model=_RootOnlyThreeRoundModel(),
    )
    assert root_only["planner_completed"] is True
    assert root_only["second_endpoint_observed"] is False
    assert root_only["multi_round_feedback_verified"] is False
    assert root_only["live_status"] == "incomplete:planner_completed"

    class _ThreeRoundSuccessModel(_AlwaysContinueModel):
        def complete(
            self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
        ) -> ModelResponse:
            if "iterative exploration planner" in messages[0].content:
                state = json.loads(messages[-1].content)
                base = _base_url_from_messages(messages)
                r = state["round_index"]
                if r == 1:
                    return ModelResponse(
                        Message(
                            "assistant",
                            json.dumps(
                                {
                                    "action": "continue",
                                    "summary": "Round 1 root discovery",
                                    "intents": [
                                        {
                                            "id": "r1_root",
                                            "intent": "Discover endpoints",
                                            "target": f"{base}/",
                                            "task": f"Fetch {base}/",
                                            "instructions": "Call http_request on /.",
                                            "profile_id": "general",
                                            "max_steps": 3,
                                            "max_tool_calls": 2,
                                        }
                                    ],
                                }
                            ),
                        ),
                        FinishReason.STOP,
                    )
                if r == 2:
                    assert state["prior_summaries"]
                    return ModelResponse(
                        Message(
                            "assistant",
                            json.dumps(
                                {
                                    "action": "continue",
                                    "summary": "Round 2 items inspection",
                                    "intents": [
                                        {
                                            "id": "r2_items",
                                            "intent": "Inspect items endpoint",
                                            "target": f"{base}/api/items?id=1",
                                            "task": f"Fetch {base}/api/items?id=1",
                                            "instructions": "Call http_request on /api/items?id=1.",
                                            "profile_id": "general",
                                            "max_steps": 3,
                                            "max_tool_calls": 2,
                                        }
                                    ],
                                }
                            ),
                        ),
                        FinishReason.STOP,
                    )
                return ModelResponse(
                    Message(
                        "assistant",
                        json.dumps({"action": "complete", "proposed_outcome": "achieved",
                            "summary": "Completed", "intents": []}),
                    ),
                    FinishReason.STOP,
                )
            return super().complete(messages, tools)

    success = mod.run_live_smoke(
        tmp_path / "success",
        provider_file=provider_json,
        run_id="live_three_round_ok",
        model=_ThreeRoundSuccessModel(),
    )
    assert success["status"] == "completed"
    assert success["stop_reason"] == "planner_completed"
    assert success["planner_completed"] is True
    assert success["round2_feedback_with_prior_summaries"] is True
    assert success["second_endpoint_observed"] is True
    assert success["multi_round_feedback_verified"] is True
    assert success["live_status"] == "ok"


def _write_mock_provider(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mod: Any) -> Path:
    monkeypatch.setenv("LIVE_TEST_KEY", "sk-live-offline-mock")
    provider_json = tmp_path / "provider.json"
    provider_json.write_text(
        json.dumps(
            {
                "schema_version": "provider-1",
                "base_url": "http://127.0.0.1:11434/v1",
                "model": "test-qwen-27b",
                "api_key_env": "LIVE_TEST_KEY",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(mod, "_probe_openai_endpoint", lambda *_a, **_kw: (True, "mock ok"))
    return provider_json


def test_in_process_live_shape_opt_out_preserves_provider_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_backend_module()
    provider_file = _write_mock_provider(tmp_path, monkeypatch, mod)
    calls = _no_network(monkeypatch, mod)
    monkeypatch.delenv("HARNESS_CAPTURE_MODEL_EXCHANGES", raising=False)
    monkeypatch.setattr(mod, "Harness", lambda config, *, model: (config, model))
    _disable_capture_for_in_process_model(monkeypatch, mod)

    probe, model_config = mod.inspect_live_provider(provider_file=provider_file, probe=False)
    assert probe.available and model_config is not None
    assert calls == []
    config = mod.HarnessConfig.from_env(provider_file=provider_file)
    assert config.capture_model_exchanges is True
    model = SimpleNamespace(complete=lambda *_: pytest.fail("unexpected model call"))
    local_config, local_model = mod.Harness(config, model=model)
    assert local_model is model
    assert local_config == replace(config, capture_model_exchanges=False)
    assert mod.HarnessConfig is HarnessConfig
    assert HarnessConfig().capture_model_exchanges is True


def test_live_shape_cookie_echo_in_finding_is_masked_in_every_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Offline recreation of live run backend_live_324d833b.

    There the worker read `Set-Cookie: sid=<fixture cookie>` in http_request/http_extract
    output and repeated the value in its finding rationale/limitations and final text, which
    the name-based masks cannot recognise in plain prose. This model echoes the same shapes.
    """
    mod = _load_backend_module()
    _disable_capture_for_in_process_model(monkeypatch, mod)
    provider_json = _write_mock_provider(tmp_path, monkeypatch, mod)
    secret = mod.FIXTURE_COOKIE_SECRET
    tool_outputs_seen: list[str] = []

    def _intent(intent_id: str, url: str, tools: list[str]) -> dict[str, Any]:
        return {
            "id": intent_id,
            "intent": f"Inspect {url}",
            "target": url,
            "task": f"Fetch {url}",
            "instructions": "Inspect the endpoint.",
            "profile_id": "general",
            "max_steps": 5,
            "max_tool_calls": 4,
        }

    class _CookieEchoModel:
        def complete(
            self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
        ) -> ModelResponse:
            _ = tools
            if "iterative exploration planner" in messages[0].content:
                state = json.loads(messages[-1].content)
                base = str(state["scope"]["target_urls"][0]).rstrip("/")
                r = state["round_index"]
                if r == 1:
                    decision = {
                        "action": "continue",
                        "summary": "Round 1 root discovery",
                        "intents": [_intent("r1-root-inspect", f"{base}/", ["http_request"])],
                    }
                elif r == 2:
                    decision = {
                        "action": "continue",
                        "summary": "Round 2 items inspection",
                        "intents": [
                            _intent(
                                "r2-items-inspect",
                                f"{base}/api/items?id=1",
                                ["http_request", "http_extract", "report_finding"],
                            )
                        ],
                    }
                else:
                    decision = {"action": "complete", "proposed_outcome": "achieved",
                        "summary": "Completed", "intents": []}
                return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)

            url = messages[0].content.split("Assigned target: ")[1].splitlines()[0].strip()
            tool_msgs = [m for m in messages if m.role == "tool"]
            tool_outputs_seen.extend(m.content for m in tool_msgs)
            prefix = "items" if "/api/items" in url else "root"

            def call(name: str, arguments: dict[str, Any]) -> ModelResponse:
                return ModelResponse(
                    Message(
                        "assistant",
                        tool_calls=(ToolCall(f"{prefix}_{len(tool_msgs)}", name, arguments),),
                    ),
                    FinishReason.TOOL_CALLS,
                )

            if not tool_msgs:
                return call("http_request", {"url": url})
            if prefix == "root":
                return ModelResponse(Message("assistant", "done"), FinishReason.STOP)
            if len(tool_msgs) == 1:
                return call("http_extract", {"transaction_id": "items_0", "part": "headers"})
            if len(tool_msgs) == 2:
                return call(
                    "report_finding",
                    {
                        "check": "endpoint-inspection",
                        "verdict": "PASS",
                        "title": "Items endpoint inspected",
                        "target": url,
                        "rationale": (
                            "Server is BaseHTTP. A session cookie "
                            f"sid={secret} is set with HttpOnly and Path=/."
                        ),
                        "evidence": [
                            {
                                "call_id": "items_0",
                                "quote": '"name": "alpha"',
                                "note": f"`set-cookie: sid={secret}; HttpOnly; Path=/`",
                            }
                        ],
                        "limitations": [
                            "No injection or auth checks performed.",
                            f"Session cookie value '{secret}' is exposed in the "
                            "Set-Cookie header (HttpOnly).",
                        ],
                    },
                )
            return ModelResponse(
                Message(
                    "assistant",
                    f"Headers: `server: BaseHTTP`, `set-cookie: sid={secret}; HttpOnly; "
                    f"Path=/`. Session cookie value '{secret}' observed.",
                ),
                FinishReason.STOP,
            )

    out_dir = tmp_path / "cookie_echo"
    summary = mod.run_live_smoke(
        out_dir,
        provider_file=provider_json,
        run_id="live_cookie_echo",
        model=_CookieEchoModel(),
    )

    # Root cause: the model-facing tool output no longer carries the cookie value at all.
    assert any("set-cookie: sid=[masked]; HttpOnly; Path=/" in text for text in tool_outputs_seen)
    assert all(secret not in text for text in tool_outputs_seen)

    # The run itself is unchanged: three rounds, finding recorded, evidence verified and kept.
    assert summary["stop_reason"] == "planner_completed"
    assert summary["multi_round_feedback_verified"] is True
    assert [v["check"] for v in summary["vulnerabilities"]] == ["endpoint-inspection"]
    assert summary["snapshots"]["initial_count"] >= 1
    assert summary["snapshots"]["originals_preserved"] is True
    # `server.secrets_masked` covers results, artifacts, traffic, report, revalidation, events,
    # the SSE stream, the Markdown/JSON/CSV exports and every decoded evidence-ZIP member.
    assert summary["traffic"]["secrets_masked"] is True
    assert summary["server"]["secrets_masked"] is True
    assert summary["server"]["csv_row_count"] == 1
    assert len(summary["server"]["zip_members"]) >= 3
    assert summary["live_status"] == "ok"
    assert secret not in json.dumps(summary)

    # Nothing written for the run (reports, revisions, CSV, events, worker logs, traffic DB)
    # holds the value, while the model-authored sentences survive with the value masked.
    run_dir = out_dir / "live_cookie_echo"
    from base_harness.run_db import NAME, RunDB
    archive = RunDB(run_dir / NAME)
    # Include the two exact public export documents in the same byte-level inspection.
    for fmt, name in (("json","reviewed.json"),("markdown","reviewed.md")):
        (run_dir / name).write_bytes(archive.report(archive.run_id(),fmt))
    files = [path for path in run_dir.rglob("*") if path.is_file()]
    assert len(files) > 5
    for path in files:
        assert secret.encode() not in path.read_bytes(), path.relative_to(run_dir)
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                for name in zf.namelist():
                    assert secret.encode() not in zf.read(name), f"{path.name}:{name}"
    report = json.loads(archive.report(archive.run_id(), "json"))
    finding = report["vulnerabilities"][0]["finding"]
    assert finding["rationale"].endswith("sid=[masked] is set with HttpOnly and Path=/.")
    assert finding["limitations"][1].startswith("Session cookie value '[masked]' is exposed")
    assert finding["evidence"][0]["quote"] == '"name": "alpha"'


def test_run_live_smoke_rejects_unmasked_secrets_even_when_traversal_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_backend_module()
    provider_json = _write_mock_provider(tmp_path, monkeypatch, mod)

    def _summary(traffic_masked: bool, server_masked: bool) -> dict[str, Any]:
        return {
            "status": "completed",
            "stop_reason": "planner_completed",
            "planner_completed": True,
            "round2_feedback_with_prior_summaries": True,
            "second_endpoint_observed": True,
            "multi_round_feedback_verified": True,
            "traffic": {"secrets_masked": traffic_masked},
            "server": {"secrets_masked": server_masked},
        }

    for traffic_masked, server_masked, expected in (
        (True, False, "failed:secrets_not_masked"),
        (False, True, "failed:secrets_not_masked"),
        (True, True, "ok"),
    ):
        monkeypatch.setattr(
            mod,
            "_execute_acceptance_run",
            lambda *, t=traffic_masked, s=server_masked, **_kw: _summary(t, s),
        )
        result = mod.run_live_smoke(
            tmp_path / "predicate",
            provider_file=provider_json,
            model=SimpleNamespace(complete=None),
        )
        assert result["live_status"] == expected
