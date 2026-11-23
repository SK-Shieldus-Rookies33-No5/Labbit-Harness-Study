"""Stored XSS needs an HTTP chain and a linked browser observation."""

import json
from datetime import UTC, datetime, timedelta

import httpx

from base_harness.config import ToolLimits
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.fixture import xss_browser_fixture_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict

BASE = "https://site.test/lab/accounts"
WRITE = BASE + "/A1/nickname"
PROBE = "offline-observation-__xss_probe"


def _case():
    state = {"nickname": "old"}

    def respond(request):
        if request.method == "POST":
            state.update(json.loads(request.content))
            return httpx.Response(200, json={"account_id": "A1", **state})
        return httpx.Response(200, json={"accounts": [{"account_id": "A1", **state}]})

    store = TransactionStore()
    observations = XssObservationStore()
    tools = {
        tool.name: tool
        for tool in default_tools(
            store,
            ToolLimits(),
            transport=httpx.MockTransport(respond),
            xss_observations=observations,
        )
    }
    headers = {"Authorization": "Bearer fixture-user"}
    calls = (
        ("baseline", "http_request", {"url": BASE, "headers": headers}),
        (
            "write",
            "http_send",
            {
                "url": WRITE,
                "method": "POST",
                "headers": headers,
                "body": json.dumps({"nickname": PROBE}),
            },
        ),
        ("read", "http_request", {"url": BASE, "headers": headers}),
    )
    for call_id, tool_name, args in calls:
        assert not tools[tool_name].handler(args, ToolContext("run", call_id)).is_error
    return store, observations, tools


def _verify(tools, *, observation=False, scan_check="", scan_target=""):
    ids = {"baseline", "write", "read"}
    args = {
        "baseline_call_id": "baseline",
        "write_call_id": "write",
        "read_call_id": "read",
    }
    if observation:
        ids.add("browser")
        args["observation_call_id"] = "browser"
    return tools["xss_verify_stored"].handler(
        args,
        ToolContext(
            "run", "verify", frozenset(ids), scan_check=scan_check, scan_target=scan_target
        ),
    )


def test_no_browser_observation_remains_review():
    _, _, tools = _case()
    result = _verify(tools)
    assert not result.is_error and len(result.findings) == 1
    assert result.findings[0].verdict is Verdict.REVIEW
    assert {ref.call_id for ref in result.findings[0].evidence} == {"baseline", "write", "read"}


def test_runtime_observation_can_bind_scan_finding():
    _, observations, tools = _case()
    observations._record_runtime(
        "run",
        "browser",
        {
            "source_kind": "browser_runtime",
            "write_transaction_id": "write",
            "source_transaction_id": "read",
            "account_id": "A1",
            "observed_value": PROBE,
            "probe_id": "__xss_probe",
            "display_url": "https://site.test/lab/ui/accounts",
            "observed_at": (datetime.now(UTC) + timedelta(seconds=10)).isoformat(),
            "render_mode": "html",
            "literal_value_visible": False,
            "dom_element_created": True,
            "probe_executed": True,
            "reproduced_after_reload": True,
            "probe_before_render": None,
            "probe_after_render": 1,
            "probe_after_reload": 1,
            "response_modified": False,
            "devtools_injected": False,
            "observation_complete": True,
            "observation_window_ms": 1000,
            "blocked_requests": 0,
        },
    )
    result = _verify(
        tools,
        observation=True,
        scan_check="xss",
        scan_target="https://site.test/lab/ui/accounts",
    )
    assert not result.is_error and result.findings[0].verdict is Verdict.FAIL
    assert result.findings[0].reason_code == "XSS_BROWSER_EXECUTION"
    assert result.findings[0].target == "https://site.test/lab/ui/accounts"
    assert PROBE not in result.content
    store_result = _verify(tools, observation=True)
    assert store_result.findings[0].verdict is Verdict.FAIL


def test_scan_scope_mismatch_downgrades_runtime_finding():
    _, observations, tools = _case()
    observations._record_runtime(
        "run",
        "browser",
        {
            "source_kind": "browser_runtime",
            "write_transaction_id": "write",
            "source_transaction_id": "read",
            "account_id": "A1",
            "observed_value": PROBE,
            "probe_id": "__xss_probe",
            "display_url": "https://site.test/lab/ui/accounts",
            "observed_at": (datetime.now(UTC) + timedelta(seconds=10)).isoformat(),
            "render_mode": "html",
            "dom_element_created": True,
            "probe_executed": True,
            "reproduced_after_reload": True,
            "probe_before_render": None,
            "probe_after_render": 1,
            "probe_after_reload": 1,
            "response_modified": False,
            "devtools_injected": False,
            "observation_complete": True,
            "observation_window_ms": 1000,
        },
    )
    result = _verify(
        tools,
        observation=True,
        scan_check="xss",
        scan_target="https://elsewhere.test/ui/accounts",
    )
    assert result.findings[0].verdict is Verdict.REVIEW
    assert result.findings[0].reason_code == "XSS_SCAN_SCOPE_MISMATCH"


def test_synthetic_fixture_links_for_review_without_becoming_evidence():
    store, observations, tools = _case()
    fixture = {
        "source_transaction_id": "read",
        "account_id": "A1",
        "observed_value": PROBE,
        "probe_id": "__xss_probe",
        "display_url": "https://site.test/lab/ui/accounts",
        "observed_at": (datetime.now(UTC) + timedelta(seconds=10)).isoformat(),
        "render_mode": "html",
        "dom_element_created": True,
        "probe_executed": True,
        "reproduced_after_reload": True,
        "response_modified": False,
        "devtools_injected": False,
    }
    fixture_tool = xss_browser_fixture_tool({"case": fixture}, observation_store=observations)
    fixture["observed_value"] = "changed after registration"
    output = fixture_tool.handler({"fixture_id": "case"}, ToolContext("run", "browser"))
    assert output.synthetic
    assert observations.get("run", "browser")["observed_value"] == PROBE
    from base_harness.tools.builtin import xss_verify_stored_tool

    for tool in (
        tools["xss_verify_stored"],
        xss_verify_stored_tool(store, observations, fixture_mode=True),
    ):
        result = tool.handler(
            {
                "write_call_id": "write",
                "read_call_id": "read",
                "baseline_call_id": "baseline",
                "observation_call_id": "browser",
            },
            ToolContext("run", "verify", frozenset({"baseline", "write", "read"})),
        )
        assert result.synthetic and result.findings[0].verdict is Verdict.REVIEW
        assert "browser" not in {ref.call_id for ref in result.findings[0].evidence}


def test_export_excludes_synthetic_and_untrusted_values(tmp_path):
    store = XssObservationStore()
    store.add("r", "fixture", {"source_kind": "synthetic_browser_fixture"})
    store._record_runtime(
        "r",
        "browser",
        {
            "source_kind": "browser_runtime",
            "account_id": "private-value",
            "display_url": "https://name:private-value@site.test/ui?token=private-value",
            "probe_id": "private-value",
            "blocked_requests": ["private-value"],
            "probe_executed": {"private-value": True},
            "observed_value": "private-value",
        },
    )
    path = tmp_path / "observations.jsonl"
    store.export("r", path)
    content = path.read_text()
    assert "private-value" not in content and "fixture" not in content
    assert json.loads(content)["call_id"] == "browser"


def test_partial_evidence_and_mismatched_credentials_are_not_linked():
    from base_harness.tools.builtin.xss.http_chain import inspect_http_chain

    store, _, _ = _case()
    write, read = (store.get("run", key) for key in ("write", "read"))
    write["request"]["body"]["truncated"] = True
    read["response"]["status"] = 206
    read["request"]["headers"] = []
    facts, _ = inspect_http_chain(write, read, store.ids("run"))
    assert not facts["complete_json_bodies"] and not facts["matching_credentials"]


def test_generic_observation_input_cannot_claim_runtime_provenance():
    import pytest

    store = XssObservationStore()
    with pytest.raises(ValueError, match="provenance"):
        store.add("r", "browser", {"source_kind": "browser_runtime"})
    assert store.get("r", "browser") is None


def test_store_validates_the_snapshot_it_will_publish():
    import pytest

    class MisleadingObservation(dict):
        def get(self, key, default=None):
            if key == "source_kind":
                return "synthetic_browser_fixture"
            return super().get(key, default)

    store = XssObservationStore()
    with pytest.raises(ValueError, match="provenance"):
        store.add("run", "call", MisleadingObservation(source_kind="browser_runtime"))
    assert store.get("run", "call") is None
