"""The canary ToolSpec requires a verified XSS chain and returns no secrets."""

from __future__ import annotations

import json
from urllib.parse import parse_qs, quote, urlsplit

import pytest

import base_harness.tools.builtin.xss.canary_tool as canary_module
from base_harness.auth_contract import CapturedCookie
from base_harness.config import PolicyConfig
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.xss.canary_tool import xss_canary_transfer_tool
from base_harness.tools.builtin.xss.canary_transfer import (
    CanaryTransferResult,
    _validate,
    canary_transfer_script,
)
from base_harness.tools.builtin.xss.payload_portfolio import candidate_templates
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

TARGET = "https://example.invalid/noticeview.php"
PROBE_ID = "__xss_probe_abcdef012345"
ORIGINAL = "17';}window." + PROBE_ID + "=1;function __harness_resume_" + PROBE_ID + "(){var _='"
BASELINE_URL = TARGET + "?board_id=17"
PROBE_URL = TARGET + "?board_id=" + quote(ORIGINAL, safe="")
POLICY = PolicyConfig(
    allowed_hosts=("example.invalid:443",),
    allowed_url_paths=("/noticeview.php", "/static/app.js", "/fonts/font.woff2"),
    repeat_safe_get_targets=(TARGET,),
)


def _record(call_id: str, url: str, body: str, second: int, auth_id: str = "") -> dict:
    return {
        "run_id": "run",
        "transaction_id": call_id,
        "request": {
            "method": "GET",
            "url": url,
            "auth_context_id": auth_id,
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "execution": {
            "error": None,
            "timeout": False,
            "redirects": [],
            "sent_at": f"2020-01-01T00:00:{second:02d}+00:00",
        },
    }


def _setup(auth_id: str = "", *, executed: bool = True):
    store, observations = TransactionStore(), XssObservationStore()
    html_prefix = (
        "<html><script>function fnEdit(id){document.location.href='noticeedit.php?board_id='+'"
    )
    html_suffix = "';}</script></html>"
    store.add(
        "run", _record("baseline", BASELINE_URL, html_prefix + "17" + html_suffix, 0, auth_id)
    )
    store.add("run", _record("probe", PROBE_URL, html_prefix + ORIGINAL + html_suffix, 1, auth_id))
    observations._record_runtime(
        "run",
        "browser",
        {
            "source_kind": "browser_runtime",
            "observation_kind": "reflected",
            "input_location": "query",
            "source_transaction_id": "probe",
            "baseline_transaction_id": "baseline",
            "baseline_url": BASELINE_URL,
            "display_url": PROBE_URL,
            "observed_value": ORIGINAL,
            "probe_id": PROBE_ID,
            "observed_at": "2020-01-01T00:00:30+00:00",
            "baseline_probe_executed": False,
            "baseline_dom_element_created": False,
            "baseline_literal_value_visible": False,
            "baseline_reproduced_after_reload": True,
            "baseline_observation_complete": True,
            "baseline_observation_window_ms": 1000,
            "render_mode": "undetermined",
            "literal_value_visible": False,
            "dom_element_created": False,
            "probe_executed": executed,
            "reproduced_after_reload": True,
            "probe_before_render": None,
            "probe_after_render": 1,
            "probe_after_reload": 1,
            "observation_complete": True,
            "observation_window_ms": 1000,
            "blocked_requests": 0,
            "response_modified": False,
            "devtools_injected": False,
        },
    )
    arguments = {
        "baseline_call_id": "baseline",
        "probe_call_id": "probe",
        "observation_call_id": "browser",
        "mode": "reflected",
        "parameter": "board_id",
        "template_id": "script_single_quote_function_breakout_variable_v1",
        "probe_id": PROBE_ID,
    }
    context = ToolContext(
        "run",
        "canary",
        frozenset({"baseline", "probe", "browser"}),
        scan_target=TARGET,
    )
    return store, observations, arguments, context


def test_verified_script_text_fail_runs_canary_without_outputting_secrets() -> None:
    store, observations, arguments, context = _setup("operator-session")
    auth_store = AuthContextStore()
    auth_store.register(
        "operator-session",
        origin="https://example.invalid",
        headers={"Cookie": "PHPSESSID=private_session_value"},
    )
    observed = []

    def observer(request):
        observed.append(request)
        _validate(request)
        assert request.baseline_url == BASELINE_URL
        assert request.input_location == "query"
        assert urlsplit(request.probe_url).path == "/noticeview.php"
        value = parse_qs(urlsplit(request.probe_url).query)["board_id"][0]
        assert value.startswith("17';}")
        assert canary_transfer_script() in value
        assert value.endswith("(){var _='")
        assert request.auth_headers["Cookie"] == "PHPSESSID=private_session_value"
        assert request.versioned_font_paths == ("/fonts/font.woff2?v=4.7.0",)
        assert request.external_static_origins == ("https://fonts.test",)
        return CanaryTransferResult(
            status="OBSERVED",
            observation_complete=True,
            baseline_attempted=False,
            probe_attempted=True,
            reload_attempted=True,
            requests_seen=6,
            blocked_requests=0,
        )

    tool = xss_canary_transfer_tool(
        store,
        observations,
        policy=POLICY,
        auth_store=auth_store,
        external_static_origins=("https://fonts.test",),
        versioned_font_paths=("/fonts/font.woff2?v=4.7.0",),
        observer=observer,
    )
    output = tool.handler(arguments, context)
    data = json.loads(output.content)
    assert len(observed) == 1
    assert data["status"] == "OBSERVED"
    assert data["collector_network_sent"] is False
    assert data["evidence_call_ids"] == ["baseline", "probe", "browser"]
    assert all(
        secret not in output.content
        for secret in ("private_session_value", "PHPSESSID", "document.cookie", "proof=", TARGET)
    )
    assert not ({"url", "payload", "sink", "cookie"} & set(tool.parameters["properties"]))


def test_captured_cookie_is_passed_to_canary_observer_with_its_scope() -> None:
    store, observations, arguments, context = _setup("captured-session")
    auth_store = AuthContextStore()
    auth_store.register(
        "captured-session",
        origin="https://example.invalid",
        browser_cookies=(CapturedCookie(
            name="APPSESSID", value="captured_private_session",
            domain="example.invalid", path="/noticeview.php",
            secure=True, expires=None, http_only=True, same_site="Lax",
        ),),
    )
    observed = []

    def observer(request):
        observed.append(request)
        assert request.auth_headers == {}
        assert len(request.browser_cookies) == 1
        assert request.browser_cookies[0].path == "/noticeview.php"
        return CanaryTransferResult("OBSERVED", True, False, True, True, 6, 0)

    tool = xss_canary_transfer_tool(
        store, observations, policy=POLICY, auth_store=auth_store, observer=observer,
    )
    result = json.loads(tool.handler(arguments, context).content)
    assert len(observed) == 1
    assert result["status"] == "OBSERVED"
    assert "captured_private_session" not in json.dumps(result)


def test_missing_or_unproven_browser_evidence_stops_before_observer() -> None:
    store, observations, arguments, context = _setup()

    def never(_request):
        pytest.fail("canary observer must not run without XSS FAIL evidence")

    tool = xss_canary_transfer_tool(store, observations, policy=POLICY, observer=never)
    missing = ToolContext("run", "canary", frozenset({"baseline", "probe"}), scan_target=TARGET)
    result = json.loads(tool.handler(arguments, missing).content)
    assert result["status"] == "REVIEW"
    store, observations, arguments, context = _setup(executed=False)
    tool = xss_canary_transfer_tool(store, observations, policy=POLICY, observer=never)
    result = json.loads(tool.handler(arguments, context).content)
    assert result["status"] == "REVIEW"


def test_authenticated_probe_requires_in_memory_auth_context() -> None:
    store, observations, arguments, context = _setup("operator-session")
    tool = xss_canary_transfer_tool(
        store,
        observations,
        policy=POLICY,
        observer=lambda _request: pytest.fail("missing auth must stop before browser"),
    )
    result = json.loads(tool.handler(arguments, context).content)
    assert result["reason_code"] == "XSS_CANARY_AUTH_CONTEXT_MISSING"


def test_browser_error_stays_generic_and_does_not_leak_payload() -> None:
    store, observations, arguments, context = _setup()

    def failed(_request):
        raise RuntimeError("secret payload URL and cookie must not be emitted")

    tool = xss_canary_transfer_tool(store, observations, policy=POLICY, observer=failed)
    result = tool.handler(arguments, context)
    assert json.loads(result.content)["reason_code"] == "XSS_CANARY_BROWSER_INCOMPLETE"
    assert "secret payload" not in result.content


def test_contradictory_browser_result_cannot_claim_observed_transfer() -> None:
    store, observations, arguments, context = _setup()
    tool = xss_canary_transfer_tool(
        store,
        observations,
        policy=POLICY,
        observer=lambda _request: CanaryTransferResult(
            status="OBSERVED",
            observation_complete=True,
            baseline_attempted=True,
            probe_attempted=True,
            reload_attempted=True,
            requests_seen=6,
            blocked_requests=0,
            limitation="PHPSESSID=do_not_log_this",
        ),
    )
    result = tool.handler(arguments, context)
    assert json.loads(result.content)["status"] == "REVIEW"
    assert "do_not_log_this" not in result.content


@pytest.mark.parametrize(
    ("template_id", "mode", "location", "kind", "original_value"),
    [
        (
            "html_text_script_variable_v1",
            "reflected",
            "query",
            "html_text",
            f"<script>window.{PROBE_ID}=1</script>",
        ),
        (
            "input_value_double_img_onerror_variable_v1",
            "reflected",
            "query",
            "quoted_attr",
            f'"><img src="data:image/png;base64,AA" onerror="window.{PROBE_ID}=1">',
        ),
        (
            "query_img_onerror_variable_v1",
            "dom",
            "query",
            "dom_query",
            f'<img src="data:image/png;base64,AA" onerror="window.{PROBE_ID}=1">',
        ),
        (
            "fragment_svg_variable_v1",
            "dom",
            "fragment_query",
            "dom_fragment",
            f"<svg onload=window.{PROBE_ID}=1>",
        ),
        (
            "script_type_v1",
            "reflected",
            "query",
            "html_text",
            f'<script type="text/javascript">window.{PROBE_ID}=1</script>',
        ),
        (
            "audio_data_onerror_v1",
            "reflected",
            "query",
            "quoted_attr",
            f'\"><audio src="data:audio/wav;base64,AA" onerror="window.{PROBE_ID}=1"></audio>',
        ),
        (
            "img_single_quote_v1",
            "dom",
            "fragment_query",
            "dom_fragment",
            f"<img src='data:image/png;base64,AA' onerror='window.{PROBE_ID}=1'>",
        ),
    ],
)
def test_canary_wrapper_reuses_confirmed_context_family(
    monkeypatch: pytest.MonkeyPatch,
    template_id: str,
    mode: str,
    location: str,
    kind: str,
    original_value: str,
) -> None:
    target = "https://example.invalid/search"
    baseline_url = target + ("#/view?q=hello" if location == "fragment_query" else "?q=hello")
    probe_url = (
        target
        + ("#/view?q=" if location == "fragment_query" else "?q=")
        + quote(original_value, safe="")
    )
    policy = PolicyConfig(
        allowed_hosts=("example.invalid:443",),
        allowed_url_paths=("/search",),
        repeat_safe_get_targets=(target,),
    )
    store = TransactionStore()
    store.add("run", _record("baseline", baseline_url, "<html>baseline</html>", 0))
    store.add("run", _record("probe", probe_url, "<html>probe</html>", 1))
    monkeypatch.setattr(
        canary_module,
        "_validated_original",
        lambda *_args: (kind, mode, location, probe_url, "baseline", original_value, ""),
    )

    def observer(request):
        _validate(request)
        assert request.input_location == location
        outer = urlsplit(request.probe_url)
        value = (
            parse_qs(outer.fragment.partition("?")[2])["q"][0]
            if location == "fragment_query"
            else parse_qs(outer.query)["q"][0]
        )
        assert canary_transfer_script() in value
        if template_id in {"script_type_v1", "audio_data_onerror_v1", "img_single_quote_v1"}:
            template = next(
                item for item in candidate_templates(kind) if item.template_id == template_id
            )
            prefix = ('\">' if kind == "quoted_attr" else "") + template.markup.split(
                "__HARNESS_SIGNAL__"
            )[0]
            assert value.startswith(prefix)
        return CanaryTransferResult(
            status="NOT_OBSERVED",
            observation_complete=True,
            baseline_attempted=False,
            probe_attempted=False,
            reload_attempted=False,
            requests_seen=3,
            blocked_requests=0,
        )

    tool = xss_canary_transfer_tool(store, XssObservationStore(), policy=policy, observer=observer)
    arguments = {
        "baseline_call_id": "baseline",
        "probe_call_id": "probe",
        "observation_call_id": "browser",
        "mode": mode,
        "input_location": location,
        "parameter": "q",
        "template_id": template_id,
        "probe_id": PROBE_ID,
    }
    context = ToolContext("run", "canary", frozenset({"baseline", "probe", "browser"}))
    output = json.loads(tool.handler(arguments, context).content)
    assert output["status"] == "NOT_OBSERVED"
    assert "document.cookie" not in json.dumps(output)
