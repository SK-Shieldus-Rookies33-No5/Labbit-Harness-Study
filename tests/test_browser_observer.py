import json

import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import BrowserObservationError, BrowserObservationStore
from base_harness.tools.browser_observer import _sanitize_har, browser_observer_tool
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore


def test_browser_tool_is_opt_in_and_declares_policy_scopes(tmp_path):
    without_browser = default_tools(TransactionStore(), ToolLimits())
    store = BrowserObservationStore()
    with_browser = default_tools(
        TransactionStore(), ToolLimits(), browser_store=store
    )

    assert "browser_observe_http" not in {tool.name for tool in without_browser}
    tool = next(tool for tool in with_browser if tool.name == "browser_observe_http")
    assert tool.url_params == ("origin", "start_url")
    assert tool.path_params == ("output_path",)
    assert "chrome_path" not in tool.parameters["properties"]
    assert tool.parameters["properties"]["allow_local_network"]["default"] is False

    guard = DefaultPolicyGuard(
        PolicyConfig(
            allowed_hosts=("bank.example",),
            allowed_paths=(str(tmp_path),),
        )
    )
    assert guard.check(
        tool,
        {
            "origin": "https://bank.example",
            "output_path": str(tmp_path / "owner.har"),
            "label": "owner",
            "duration_s": 30,
        },
    ).allowed


def test_browser_tool_policy_blocks_external_host_and_output_path(tmp_path):
    tool = browser_observer_tool(BrowserObservationStore())
    guard = DefaultPolicyGuard(
        PolicyConfig(
            allowed_hosts=("bank.example",),
            allowed_paths=(str(tmp_path),),
        )
    )
    base = {
        "origin": "https://bank.example",
        "output_path": str(tmp_path / "capture.har"),
        "label": "owner",
    }

    outside_host = guard.check(tool, {**base, "origin": "https://outside.example"})
    outside_path = guard.check(tool, {**base, "output_path": "/tmp/outside.har"})
    assert (outside_host.allowed, outside_host.rule) == (False, "url_scope")
    assert (outside_path.allowed, outside_path.rule) == (False, "path_scope")


def test_sanitize_har_keeps_object_ids_but_masks_secrets(tmp_path):
    raw = tmp_path / "raw.har"
    safe = tmp_path / "safe.har"
    raw.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "url": "https://bank.example/api/accounts/42?token=x&id=42",
                                "headers": [
                                    {"name": "Authorization", "value": "Bearer abc"},
                                    {"name": "Accept", "value": "application/json"},
                                ],
                                "cookies": [{"name": "sid", "value": "abc"}],
                                "postData": {
                                    "mimeType": "application/json",
                                    "text": '{"objectId":"42","password":"hidden"}',
                                },
                            },
                            "response": {
                                "headers": [{"name": "Set-Cookie", "value": "sid=abc"}],
                                "cookies": [{"name": "sid", "value": "abc"}],
                                "content": {
                                    "mimeType": "application/json",
                                    "text": '{"objectId":"42","sessionToken":"abc"}',
                                },
                            },
                        },
                        {
                            "request": {"url": "https://outside.example/private"},
                            "response": {},
                        },
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    _sanitize_har(raw, safe, "https://bank.example")

    entries = json.loads(safe.read_text(encoding="utf-8"))["log"]["entries"]
    assert len(entries) == 1
    entry = entries[0]
    assert "token=%2A%2A%2A" in entry["request"]["url"]
    assert "id=42" in entry["request"]["url"]
    assert entry["request"]["headers"][0]["value"] == "***"
    assert json.loads(entry["request"]["postData"]["text"])["password"] == "***"
    assert json.loads(entry["response"]["content"]["text"])["sessionToken"] == "***"


def test_observation_store_unknown_id_is_explicit():
    with pytest.raises(BrowserObservationError, match="unknown observation id"):
        BrowserObservationStore().get("missing")
