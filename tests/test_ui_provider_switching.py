"""The local API chooses only server-configured model clients for each run."""

from __future__ import annotations

import importlib.util
import json
import threading
import time
from pathlib import Path

import httpx
import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.server import LocalRunServer, ProviderChoice, ServerConfig
from base_harness.types import FinishReason, Message, ModelResponse


class _RecordingModel:
    def __init__(self, name: str) -> None:
        self.name = name
        self.calls = 0
        self.planner_calls = 0
        self.worker_calls = 0

    def complete(self, messages, _tools) -> ModelResponse:
        self.calls += 1
        if "iterative exploration planner" in messages[0].content:
            self.planner_calls += 1
            if self.planner_calls % 2:
                content = json.dumps({
                    "action": "continue", "summary": f"{self.name} assigns a worker",
                    "intents": [{
                        "id": "local-check", "intent": "Review local objective",
                        "task": "Summarize the requested check",
                        "instructions": "Finish without network requests",
                        "tools": ["capture_graph"],
                        "max_steps": 4, "max_tool_calls": 1,
                    }],
                })
            else:
                content = json.dumps({
                    "action": "complete", "summary": f"{self.name} reviewed worker output",
                    "intents": [],
                })
        elif "writing the FINAL synthesis" in messages[0].content:
            content = json.dumps({
                "summary": f"{self.name} has no execution evidence",
                "objective_outcome": "incomplete",
            })
        else:
            self.worker_calls += 1
            content = f"{self.name} worker finished without a tool call"
        return ModelResponse(Message("assistant", content), FinishReason.STOP)


def _wait_terminal(client: httpx.Client, run_id: str) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        response = client.get(f"/runs/{run_id}")
        assert response.status_code == 200
        if response.json()["is_terminal"]:
            return
        time.sleep(0.02)
    raise AssertionError("local run did not finish")


def test_provider_choices_are_secret_free_and_run_models_are_isolated(tmp_path):
    first = _RecordingModel("first")
    second = _RecordingModel("second")
    models = {"first": first, "second": second}
    harness = Harness(HarnessConfig(log_dir=tmp_path, capture_model_exchanges=False), model=first)
    manager = harness.create_manager(
        out_dir=tmp_path,
        max_concurrent_runs=1,
        model_resolver=lambda spec: models[spec.metadata["_ui_provider_id"]],
    )
    choices = (
        ProviderChoice("first", "First API", "Configured model", model="model-a"),
        ProviderChoice("second", "Second API", "Configured model", model="model-b"),
        ProviderChoice("offline", "Offline API", "No key", available=False),
    )
    try:
        with (
            LocalRunServer(
                manager, ServerConfig(), providers=choices, default_provider_id="first"
            ) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=5) as client,
        ):
            listing = client.get("/providers")
            assert listing.status_code == 200
            assert listing.json()["default_provider"] == "first"
            assert [row["id"] for row in listing.json()["providers"]] == [
                "first", "second", "offline"
            ]
            assert "api_key" not in listing.text
            assert "base_url" not in listing.text
            assert "SUPERSECRET" not in listing.text
            for provider_id, expected in ((None, first), ("second", second), ("first", first)):
                before = {key: model.calls for key, model in models.items()}
                before_workers = expected.worker_calls
                body = {"objective": f"Inspect with {expected.name}", "background": True}
                if provider_id is not None:
                    body["provider_id"] = provider_id
                started = client.post("/runs", json=body)
                assert started.status_code == 201, started.text
                _wait_terminal(client, started.json()["run_id"])
                assert expected.calls > before[provider_id or "first"]
                assert expected.worker_calls == before_workers + 1
                other = second if expected is first else first
                assert other.calls == before[other.name]

            before_runs = len(client.get("/runs").json()["runs"])
            for body, status in (
                ({"objective": "unknown", "provider_id": "unknown"}, 400),
                ({"objective": "offline", "provider_id": "offline"}, 409),
                ({"objective": "injected", "metadata": {"_ui_provider_id": "second"}}, 400),
            ):
                denied = client.post("/runs", json=body)
                assert denied.status_code == status
                assert "SUPERSECRET" not in denied.text
            assert len(client.get("/runs").json()["runs"]) == before_runs
    finally:
        manager.shutdown(wait=True)


def test_ui_provider_loader_marks_missing_keys_unavailable(tmp_path):
    script = Path(__file__).resolve().parent.parent / "examples/05_local_ui/run_ui.py"
    spec = importlib.util.spec_from_file_location("labbit_ui_provider_test", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    choices, configs, default_id = module._configured_providers(None, [], {})
    assert default_id == "local"
    assert set(configs) == {"local"}
    assert next(item for item in choices if item.id == "openai").available is False
    assert next(item for item in choices if item.id == "local").available is True
    assert configs["local"].model.api_key == "local"

    choices, configs, default_id = module._configured_providers(
        str(module._ROOT / "providers/openai-gpt-6-luna.json"),
        [],
        {"OPENAI_API_KEY": "SUPERSECRET"},
    )
    assert default_id == "openai"
    assert configs["openai"].model.api_key == "SUPERSECRET"
    assert configs["openai"].model.model == "gpt-6-luna"
    assert module._model_client(configs["openai"]).can_capture_exchanges
    exposed = json.dumps([choice.public() for choice in choices])
    assert "SUPERSECRET" not in exposed
    assert "https://api.openai.com" not in exposed

    custom_file = tmp_path / "third.json"
    custom_file.write_text(json.dumps({
        "schema_version": "provider-1",
        "base_url": "http://127.0.0.1:4321/v1",
        "model": "local-third",
        "api_key_env": "THIRD_API_KEY",
    }), encoding="utf-8")
    choices, configs, _ = module._configured_providers(
        None, [("third", custom_file)], {"THIRD_API_KEY": "THIRDSECRET"}
    )
    assert configs["third"].model.model == "local-third"
    assert configs["third"].model.api_key == "THIRDSECRET"
    assert next(item for item in choices if item.id == "third").available
    assert "THIRDSECRET" not in json.dumps([choice.public() for choice in choices])


def test_openai_key_is_memory_only_and_switches_model(tmp_path):
    local = _RecordingModel("local")
    entered = threading.Event()
    release = threading.Event()

    class _BlockingModel(_RecordingModel):
        def complete(self, messages, tools):
            if not entered.is_set():
                entered.set()
                assert release.wait(timeout=5)
            return super().complete(messages, tools)

    cloud = _BlockingModel("cloud")
    models = {"local": local}
    observed_keys: list[str | None] = []
    marker = "TEST_SECRET_KEY_9b5c1d"

    def configure_key(key: str | None) -> None:
        observed_keys.append(key)
        if key is None:
            models.pop("openai", None)
        else:
            models["openai"] = cloud

    harness = Harness(
        HarnessConfig(log_dir=tmp_path, capture_model_exchanges=False), model=local
    )
    manager = harness.create_manager(
        out_dir=tmp_path,
        max_concurrent_runs=1,
        model_resolver=lambda spec: models[spec.metadata["_ui_provider_id"]],
    )
    try:
        with (
            LocalRunServer(
                manager, ServerConfig(),
                providers=(
                    ProviderChoice("openai", "OpenAI", available=False, model="gpt-6-luna"),
                    ProviderChoice("local", "Local", model="local-test"),
                ),
                default_provider_id="local",
                provider_key_configurer=configure_key,
            ) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=5) as client,
        ):
            origin = server.url
            denied = client.put("/providers/openai/key", json={"api_key": marker})
            assert denied.status_code == 403
            denied = client.put(
                "/providers/openai/key", headers={"Origin": "https://attacker.test"},
                json={"api_key": marker},
            )
            assert denied.status_code == 403
            assert observed_keys == []
            added = client.put(
                "/providers/openai/key", headers={"Origin": origin},
                json={"api_key": marker},
            )
            assert added.status_code == 200, added.text
            assert added.json()["available"] is True
            assert marker not in added.text
            listing = client.get("/providers")
            assert listing.json()["default_provider"] == "openai"
            openai = next(
                row for row in listing.json()["providers"] if row["id"] == "openai"
            )
            assert openai["available"]
            assert marker not in listing.text
            started = client.post(
                "/runs", json={
                    "objective": "Inspect local task", "provider_id": "openai",
                    "background": True,
                }
            )
            assert started.status_code == 201, started.text
            assert entered.wait(timeout=5)
            blocked = client.delete("/providers/openai/key", headers={"Origin": origin})
            assert blocked.status_code == 409
            assert observed_keys == [marker]
            release.set()
            _wait_terminal(client, started.json()["run_id"])
            assert cloud.planner_calls == 2
            assert local.calls == 0
            snapshot = manager.get_snapshot(started.json()["run_id"])
            assert marker not in json.dumps(snapshot, default=str)
            assert not any(
                marker.encode() in path.read_bytes()
                for path in tmp_path.rglob("*") if path.is_file()
            )
            cleared = client.delete("/providers/openai/key", headers={"Origin": origin})
            assert cleared.status_code == 200
            assert cleared.json()["available"] is False
            assert cleared.json()["default_provider"] == "local"
            assert client.post(
                "/runs", json={"objective": "Denied", "provider_id": "openai"}
            ).status_code == 409
            assert observed_keys == [marker, None]
    finally:
        release.set()
        manager.shutdown(wait=True)


def test_browser_provider_selection_reaches_planner_and_worker(tmp_path):
    sync_api = pytest.importorskip("playwright.sync_api")
    first = _RecordingModel("first")
    second = _RecordingModel("second")
    manager = Harness(
        HarnessConfig(
            log_dir=tmp_path,
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("127.0.0.1",)),
        ),
        model=first,
    ).create_manager(
        out_dir=tmp_path,
        max_concurrent_runs=1,
        model_resolver=lambda spec: {
            "first": first, "second": second,
        }[spec.metadata["_ui_provider_id"]],
    )
    try:
        with (
            LocalRunServer(
                manager,
                ServerConfig(),
                providers=(
                    ProviderChoice("first", "First API"),
                    ProviderChoice("second", "Second API"),
                ),
                default_provider_id="first",
            ) as server,
            sync_api.sync_playwright() as playwright,
        ):
            try:
                browser = playwright.chromium.launch(headless=True)
            except sync_api.Error as exc:
                if "Executable doesn't exist" in str(exc):
                    pytest.skip("local Chromium is not installed")
                raise
            try:
                page = browser.new_page()
                page.goto(f"{server.url}/ui")
                page.wait_for_function(
                    "document.querySelector('#provider').options.length === 3"
                )
                page.select_option("#provider", "second")
                page.fill("#objective", "Inspect the local test objective")
                page.fill("#targets", "http://127.0.0.1/")
                page.click("#start")
                page.locator("#result-panel").wait_for(state="visible", timeout=15000)
                assert first.calls == 0
                assert second.planner_calls == 2
                assert second.worker_calls == 1
                assert page.locator("#badge").inner_text() == "미완료"
                assert page.locator("#provider").is_enabled()

                page.select_option("#provider", "first")
                page.fill("#objective", "Inspect a second local test objective")
                page.click("#start")
                page.locator("#result-panel").wait_for(state="visible", timeout=15000)
                assert first.planner_calls == 2
                assert first.worker_calls == 1
                assert second.planner_calls == 2
                assert second.worker_calls == 1
            finally:
                browser.close()
    finally:
        manager.shutdown(wait=True)


def test_browser_can_register_and_remove_openai_key(tmp_path):
    sync_api = pytest.importorskip("playwright.sync_api")
    local = _RecordingModel("local")
    models = {"local": local}
    harness = Harness(
        HarnessConfig(log_dir=tmp_path, capture_model_exchanges=False), model=local
    )
    manager = harness.create_manager(
        out_dir=tmp_path,
        model_resolver=lambda spec: models[spec.metadata["_ui_provider_id"]],
    )

    def configure_key(key: str | None) -> None:
        if key is None:
            models.pop("openai", None)
        else:
            models["openai"] = _RecordingModel("openai")

    try:
        with (
            LocalRunServer(
                manager, ServerConfig(),
                providers=(
                    ProviderChoice("openai", "OpenAI", available=False, model="gpt-6-luna"),
                    ProviderChoice("local", "Local"),
                ),
                default_provider_id="local",
                provider_key_configurer=configure_key,
            ) as server,
            sync_api.sync_playwright() as playwright,
        ):
            try:
                browser = playwright.chromium.launch(headless=True)
            except sync_api.Error as exc:
                if "Executable doesn't exist" in str(exc):
                    pytest.skip("local Chromium is not installed")
                raise
            try:
                page = browser.new_page()
                page.goto(f"{server.url}/ui")
                page.locator('#provider option[value="openai"]').wait_for(state="attached")
                assert page.locator('#provider option[value="openai"]').is_disabled()
                page.locator("#key-settings summary").click()
                page.fill("#openai-key", "TEST_BROWSER_SECRET_1234")
                page.click("#save-openai-key")
                page.get_by_text("OpenAI API를 사용할 수 있습니다.").wait_for()
                assert page.locator("#openai-key").input_value() == ""
                assert page.locator("#provider").input_value() == "openai"
                assert page.locator('#provider option[value="openai"]').is_enabled()
                page.click("#clear-openai-key")
                page.get_by_text("OpenAI 키가 제거됐습니다.").wait_for()
                assert page.locator('#provider option[value="openai"]').is_disabled()
                assert page.locator("#provider").input_value() == "local"
            finally:
                browser.close()
    finally:
        manager.shutdown(wait=True)
