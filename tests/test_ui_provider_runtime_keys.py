"""Provider keys entered in the UI stay in server memory and remain scoped."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from base_harness.ui_jobs import UiJobServer, UiJobService


def _request(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict, bytes]:
    data = json.dumps(body).encode() if body is not None else None
    request = Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"} if data is not None else {},
    )
    try:
        with urlopen(request, timeout=5) as response:
            raw = response.read()
            return response.status, json.loads(raw), raw
    except HTTPError as exc:
        raw = exc.read()
        return exc.code, json.loads(raw), raw


def test_runtime_provider_key_is_private_scoped_and_clearable(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("UI_PROVIDER_TEST_KEY", raising=False)
    providers = tmp_path / "providers"
    service = UiJobService(
        experiments_dir=tmp_path / "experiments",
        providers_dir=providers,
        out_dir=tmp_path / "runs",
    )
    key = "synthetic-provider-secret-001"
    try:
        with UiJobServer(service, port=0) as server:
            collection = f"{server.url}/providers"
            detail = f"{collection}/sample"
            status, created, _ = _request(collection, "POST", {
                "provider_id": "sample",
                "base_url": "http://127.0.0.1:18080/v1",
                "model": "sample-model",
                "api_key_env": "UI_PROVIDER_TEST_KEY",
            })
            assert status == 201
            assert created["runtime_key_configured"] is False
            assert created["env_configured"] is False

            status, applied, raw = _request(f"{detail}/key", "PUT", {"api_key": key})
            assert status == 200
            assert applied["runtime_key_configured"] is True
            assert key.encode() not in raw
            assert key not in (providers / "sample.json").read_text()
            assert service._runtime_key_for(providers / "sample.json") == key
            assert service._runtime_key_for(tmp_path / "elsewhere" / "sample.json") is None

            status, listed, raw = _request(collection)
            assert status == 200
            assert listed["providers"][0]["runtime_key_configured"] is True
            assert key.encode() not in raw
            assert _request(detail)[1]["runtime_key_configured"] is True

            status, rejected, raw = _request(f"{detail}/key", "PUT", {"api_key": "bad\nkey"})
            assert status == 400
            assert rejected["error"]["code"] == "invalid_api_key"
            assert b"bad" not in raw
            assert service._runtime_key_for(providers / "sample.json") == key

            status, cleared, _ = _request(f"{detail}/key", "DELETE")
            assert status == 200
            assert cleared["runtime_key_configured"] is False
            assert service._runtime_key_for(providers / "sample.json") is None

            assert _request(f"{detail}/key", "PUT", {"api_key": key})[0] == 200
            status, updated, _ = _request(detail, "PUT", {
                "base_url": "http://127.0.0.1:18081/v1",
                "model": "sample-model",
                "api_key_env": "UI_PROVIDER_TEST_KEY",
            })
            assert status == 200
            assert updated["runtime_key_configured"] is False
            assert service._runtime_key_for(providers / "sample.json") is None
            assert _request(f"{detail}/key", "PUT", {"api_key": key})[0] == 200
    finally:
        service.close()
    restarted = UiJobService(
        experiments_dir=tmp_path / "experiments",
        providers_dir=providers,
        out_dir=tmp_path / "runs",
    )
    try:
        assert restarted.get_provider("sample")["runtime_key_configured"] is False
    finally:
        restarted.close()
