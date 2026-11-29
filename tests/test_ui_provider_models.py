import json

import httpx
import pytest

from base_harness import ui_jobs


def test_model_probe_only_sends_the_approved_key_to_the_approved_endpoint(monkeypatch):
    base = "https://provider.invalid/v1"
    monkeypatch.setenv("HARNESS_PROVIDER_PROBES", json.dumps({base: "TEST_PROVIDER_KEY"}))
    monkeypatch.setenv("TEST_PROVIDER_KEY", "probe-secret-sentinel")
    calls = []

    def respond(request):
        calls.append(request)
        return httpx.Response(
            200, json={"data": [{"id": "b"}, {"id": "a"}, {"id": "a"}, {"id": "probe-secret-sentinel"}]},
        )

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        monkeypatch.setattr(
            ui_jobs.httpx, "stream",
            lambda *args, trust_env, **kwargs: client.stream(*args, **kwargs),
        )
        for url, env in ((base, "OTHER_KEY"), ("https://other.invalid/v1", "TEST_PROVIDER_KEY")):
            with pytest.raises(ui_jobs.UiJobApiError) as denied:
                ui_jobs._provider_models({"base_url": url, "api_key_env": env})
            assert denied.value.status == 403
        assert calls == []
        result = ui_jobs._provider_models({"base_url": f"{base}/", "api_key_env": "TEST_PROVIDER_KEY"})

    assert result == {"models": ["a", "b"]}
    assert len(calls) == 1
    assert calls[0].method == "GET"
    assert str(calls[0].url) == f"{base}/models"
    assert calls[0].headers["Authorization"] == "Bearer probe-secret-sentinel"


def test_model_probe_does_not_follow_redirects(monkeypatch):
    base = "https://provider.invalid/v1"
    monkeypatch.setenv("HARNESS_PROVIDER_PROBES", json.dumps({base: "TEST_PROVIDER_KEY"}))
    monkeypatch.setenv("TEST_PROVIDER_KEY", "probe-secret-sentinel")
    urls = []

    def respond(request):
        urls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://other.invalid/v1/models"})

    with httpx.Client(transport=httpx.MockTransport(respond), follow_redirects=True) as client:
        monkeypatch.setattr(
            ui_jobs.httpx, "stream",
            lambda *args, trust_env, **kwargs: client.stream(*args, **kwargs),
        )
        with pytest.raises(ui_jobs.UiJobApiError) as failure:
            ui_jobs._provider_models({"base_url": base, "api_key_env": "TEST_PROVIDER_KEY"})
    assert failure.value.status == 502
    assert urls == [f"{base}/models"]
