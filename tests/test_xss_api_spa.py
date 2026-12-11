"""A JSON GET is evidence only when an observed SPA control causes its natural fetch."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs, quote, quote_plus, urlsplit

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.xss.api_spa import (
    _probe_value,
    xss_api_spa_plan_tool,
    xss_api_spa_verify_tool,
    xss_spa_inspect_tool,
)
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    XssSpaAuthRequired,
    _safe_visible_hash_link,
    _spa_auth_redirect,
    playwright_browser_observer,
)
from base_harness.tools.builtin.xss.document_links import (
    DocumentLink,
    correlate_input_link_changes,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict

ORIGIN = "https://example.test"
DISPLAY = ORIGIN + "/#/help/search"
PARAMETER = "keyword"
MARKER = "Marker123456"


def record(call_id: str, url: str, media: str, body: str, seconds_ago: int) -> dict:
    return {
        "run_id": "worker", "transaction_id": call_id,
        "request": {"method": "GET", "url": url, "auth_context_id": ""},
        "response": {
            "status": 200, "headers": [{"name": "Content-Type", "value": media}],
            "body": {"state": "captured", "truncated": False, "text": body},
        },
        "execution": {
            "error": None, "timeout": False, "redirects": [],
            "sent_at": (datetime.now(UTC) - timedelta(seconds=seconds_ago)).isoformat(),
        },
    }


def browser_result(*, controls: bool = False, executed: bool = False,
                   api_count: int = 1, blocked: int = 0,
                   api_body: str = "{}", early_execution: bool = False) -> BrowserObservationResult:
    digest = hashlib.sha256(api_body.encode()).hexdigest()
    return BrowserObservationResult(
        observation_complete=True,
        render_mode="html" if executed else "text",
        literal_value_visible=True,
        dom_element_created=executed,
        probe_executed=executed,
        reproduced_after_reload=True,
        probe_before_render=None,
        probe_after_render=1 if executed else None,
        probe_after_reload=1 if executed else None,
        requests_seen=4,
        observation_window_ms=1500,
        blocked_requests=blocked,
        visible_inputs=(("a" * 64, "text", "Search"),) if controls else (),
        visible_buttons=(("b" * 64, "button", "Search"),) if controls else (),
        api_get_count=api_count,
        api_status=200,
        api_body_sha256=digest,
        api_reload_get_count=1,
        api_reload_status=200,
        api_reload_body_sha256=digest,
        api_execution_before_click=early_execution,
        api_reload_execution_before_click=early_execution,
        api_execution_after_response=executed and not early_execution,
        api_reload_execution_after_response=executed and not early_execution,
    )


@pytest.mark.parametrize(
    ("reviewed_get", "display_url", "allowed"),
    [
        (ORIGIN + ":443/", DISPLAY, True),
        (ORIGIN + "/", ORIGIN + ":443/#/help/search", True),
        (ORIGIN + "/", ORIGIN + ":444/#/help/search", False),
        (ORIGIN + "/other", DISPLAY, False),
        ("https://other.test/", DISPLAY, False),
    ],
)
def test_spa_inspect_matches_reviewed_get_with_normalized_default_port(
    reviewed_get: str, display_url: str, allowed: bool,
) -> None:
    store, observations = TransactionStore(), XssObservationStore()
    store.add("worker", record(
        "js", ORIGIN + "/assets/app.js", "application/javascript",
        'const route="/help/search";', 10,
    ))
    seen: list[BrowserObservationRequest] = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return browser_result(controls=True)

    result = xss_spa_inspect_tool(
        store, observations, observer,
        policy=PolicyConfig(
            allowed_hosts=("example.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=(reviewed_get,),
        ),
    ).handler(
        {"source_call_id": "js", "display_url": display_url},
        ToolContext("worker", "surface", frozenset({"js"})),
    )
    assert result.is_error is not allowed
    assert len(seen) == int(allowed)
    if allowed:
        assert json.loads(result.content)["status"] == "OBSERVED"


def test_spa_auth_redirect_is_typed_review_without_redirect_parameter() -> None:
    login = ORIGIN + "/#/login?redirect=%2Fsupport%2Finquiry%2Fnew"
    assert _spa_auth_redirect(ORIGIN + "/#/support/inquiry/new", login) == (
        ORIGIN + "/#/login"
    )
    assert _spa_auth_redirect(
        ORIGIN + "/#/support/inquiry/new", "https://other.test/#/login"
    ) is None
    assert _spa_auth_redirect(ORIGIN + "/#/support/inquiry/new", ORIGIN + "/#/other") is None
    store, observations = TransactionStore(), XssObservationStore()
    store.add("worker", record(
        "js", ORIGIN + "/assets/app.js", "application/javascript",
        'const route="/support/inquiry/new";', 10,
    ))

    def observer(_request: BrowserObservationRequest) -> BrowserObservationResult:
        raise XssSpaAuthRequired(ORIGIN + "/#/login")

    output = xss_spa_inspect_tool(
        store, observations, observer,
        policy=PolicyConfig(
            allowed_hosts=("example.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=(ORIGIN + "/",),
        ),
    ).handler(
        {"source_call_id": "js", "display_url": ORIGIN + "/#/support/inquiry/new"},
        ToolContext("worker", "surface", frozenset({"js"})),
    )
    assert not output.is_error
    result = json.loads(output.content)
    assert result == {
        "status": "REVIEW", "reason_code": "XSS_SPA_AUTH_REQUIRED",
        "login_route": ORIGIN + "/#/login",
    }
    assert "redirect=" not in output.content


def test_spa_inspect_follows_only_exact_prior_visible_link_without_a_finding() -> None:
    store, observations = TransactionStore(), XssObservationStore()
    detail = ORIGIN + "/#/help/detail/lab-sqli-02-public"
    policy = PolicyConfig(
        allowed_hosts=("example.test",), allowed_url_paths=("/",),
        repeat_safe_get_targets=(ORIGIN + "/",),
    )
    store.add("worker", record(
        "js", ORIGIN + "/assets/app.js", "application/javascript",
        'const route="/help/search";', 10,
    ))
    seen: list[str] = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request.display_url)
        return replace(
            browser_result(controls=request.display_url == DISPLAY),
            visible_links=(detail,) if request.display_url == DISPLAY else (),
        )

    inspect = xss_spa_inspect_tool(store, observations, observer, policy=policy)
    first = inspect.handler(
        {"source_call_id": "js", "display_url": DISPLAY},
        ToolContext("worker", "surface", frozenset({"js"})),
    )
    assert not first.is_error and not first.findings
    assert json.loads(first.content)["links"] == [detail]
    assert observations.get("worker", "surface")["links"] == (detail,)
    second = inspect.handler(
        {"prior_surface_call_id": "surface", "display_url": detail},
        ToolContext("worker", "detail", frozenset({"js", "surface"})),
    )
    assert not second.is_error and not second.findings
    assert json.loads(second.content)["status"] == "REVIEW"
    assert json.loads(second.content)["surface_status"] == "OBSERVED"
    assert json.loads(second.content)["input_status"] == "NO_VISIBLE_INPUTS"
    assert json.loads(second.content)["inputs"] == []
    assert observations.get("worker", "detail")["source_surface_call_id"] == "surface"
    assert seen == [DISPLAY, detail]

    for call_id, url in (
        ("surface", ORIGIN + "/#/help/detail/absent"),
        ("surface", "https://other.test/#/help/detail/lab-sqli-02-public"),
        ("surface", detail + "?token=secret"),
        ("surface", ORIGIN + "/other#/help/detail/lab-sqli-02-public"),
        ("detail", DISPLAY),
    ):
        output = inspect.handler(
            {"prior_surface_call_id": call_id, "display_url": url},
            ToolContext("worker", "rejected", frozenset({"js", "surface", "detail"})),
        )
        assert output.is_error
    assert len(seen) == 2
    denied = inspect.handler(
        {"prior_surface_call_id": "surface", "display_url": detail},
        ToolContext("other-worker", "rejected", frozenset({"surface"})),
    )
    assert denied.is_error
    assert len(seen) == 2

    unscoped = xss_spa_inspect_tool(
        store, observations, observer,
        policy=PolicyConfig(
            allowed_hosts=("example.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=(ORIGIN + "/other",),
        ),
    ).handler(
        {"prior_surface_call_id": "surface", "display_url": detail},
        ToolContext("worker", "rejected", frozenset({"surface"})),
    )
    assert unscoped.is_error and len(seen) == 2


def test_spa_inspect_reports_a_visible_document_path_without_query_values(tmp_path) -> None:
    store, observations = TransactionStore(), XssObservationStore()
    store.add("worker", record(
        "js", ORIGIN + "/assets/app.js", "application/javascript",
        'const route="/help/search";', 10,
    ))
    href = ORIGIN + "/api/help/public-1/print?caption=%EA%B3%B5%EC%A7%80&accent=%232f5f9e"
    document = DocumentLink(
        anchor_index=2,
        document_url=ORIGIN + "/api/help/public-1/print",
        query_keys=("caption", "accent"),
        href_sha256=hashlib.sha256(href.encode()).hexdigest(),
        href=href,
    )
    marker = "XSSLINK_aaaaaaaaaaaa"
    after_href = ORIGIN + f"/api/help/public-1/print?caption={marker}&accent=%232f5f9e"
    after_document = DocumentLink(
        anchor_index=2,
        document_url=document.document_url,
        query_keys=document.query_keys,
        href_sha256=hashlib.sha256(after_href.encode()).hexdigest(),
        href=after_href,
    )
    change = correlate_input_link_changes(
        (document,), (after_document,),
        input_index=0, input_signature="a" * 64, marker=marker,
        network_requests_during_change=0, display_url_unchanged=True,
    )
    assert len(change) == 1
    inspect = xss_spa_inspect_tool(
        store, observations,
        lambda _request: replace(
            browser_result(controls=True), visible_document_links=(document,),
            visible_document_input_changes=change,
        ),
        policy=PolicyConfig(
            allowed_hosts=("example.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=(ORIGIN + "/",),
        ),
    )
    output = inspect.handler(
        {"source_call_id": "js", "display_url": DISPLAY},
        ToolContext("worker", "surface", frozenset({"js"})),
    )
    assert not output.is_error
    projected = json.loads(output.content)["document_links"]
    assert projected == [document.public()]
    assert json.loads(output.content)["document_link_input_changes"] == [
        change[0].public()
    ]
    assert "EA%B3%B5" not in output.content
    assert marker not in output.content
    assert observations.get("worker", "surface")["document_links"] == (document.public(),)
    assert observations.get("worker", "surface")["document_link_input_changes"] == (
        change[0].public(),
    )
    exported = tmp_path / "worker.browser-observations.jsonl"
    observations.export("worker", exported)
    row = json.loads(exported.read_text(encoding="utf-8"))
    assert row["document_link_count"] == 1
    assert row["document_link_href_sha256"] == [document.href_sha256]
    assert row["document_link_input_change_count"] == 1
    assert row["document_link_changed_query_keys"] == ["caption"]
    assert row["document_link_before_href_sha256"] == [change[0].before_href_sha256]
    assert row["document_link_after_href_sha256"] == [change[0].after_href_sha256]
    assert "EA%B3%B5" not in exported.read_text(encoding="utf-8")

    tampered = xss_spa_inspect_tool(
        store, observations,
        lambda _request: replace(
            browser_result(controls=True), visible_document_links=(document,),
            visible_document_input_changes=(replace(change[0], changed_query_key="token"),),
        ),
        policy=PolicyConfig(
            allowed_hosts=("example.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=(ORIGIN + "/",),
        ),
    ).handler(
        {"source_call_id": "js", "display_url": DISPLAY},
        ToolContext("worker", "tampered", frozenset({"js"})),
    )
    assert json.loads(tampered.content)["reason_code"] == "XSS_SPA_INSPECTION_INCOMPLETE"


def test_spa_inspect_reviews_transport_path_and_suggests_observed_navigation() -> None:
    store, observations = TransactionStore(), XssObservationStore()
    script = '''const current=location.hash;
      const menu=[{label:"Notices",path:"/support/notices"}];
      const api=keyword=>fetch("/notices/search?keyword="+keyword);'''
    store.add("worker", record(
        "js", ORIGIN + "/assets/app.js", "application/javascript", script, 10,
    ))
    wrong = ORIGIN + "/#/notices/search"
    correct = ORIGIN + "/#/support/notices"

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        return browser_result(controls=request.display_url == correct)

    inspect = xss_spa_inspect_tool(
        store, observations, observer,
        policy=PolicyConfig(
            allowed_hosts=("example.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=(ORIGIN + "/",),
        ),
    )
    reviewed = inspect.handler(
        {"source_call_id": "js", "display_url": wrong},
        ToolContext("worker", "wrong", frozenset({"js"})),
    )
    review = json.loads(reviewed.content)
    assert not reviewed.is_error and not reviewed.findings
    assert review["status"] == "REVIEW"
    assert review["reason_code"] == "XSS_SPA_INPUT_SURFACE_MISSING"
    assert review["input_status"] == "NO_VISIBLE_INPUTS"
    assert review["navigation_route_hints"] == [correct]
    assert "Earlier GETs cannot" in review["next_step"]

    observed = inspect.handler(
        {"source_call_id": "js", "display_url": correct},
        ToolContext("worker", "correct", frozenset({"js", "wrong"})),
    )
    assert json.loads(observed.content)["status"] == "OBSERVED"
    assert json.loads(observed.content)["input_status"] == "READY"
    assert "after this surface" in json.loads(observed.content)["next_step"]
    assert not observed.findings


def test_spa_navigation_hints_hide_record_secrets_and_transport_paths() -> None:
    store, observations = TransactionStore(), XssObservationStore()
    script = '''const current=location.hash;
      const menu=[
        {path:"/support/notices"},
        {path:"/help/Private1234"},
        {path:"/notices/archive"},
        {path:"/notices/print"}
      ];
      fetch("/notices/search");
      const send=(method,path,config)=>fetch(path,{method});
      send("GET","/notices/archive",{});
      const transport=(...args)=>fetch(...args);
      function normalize(path){
        const fixed=path.startsWith('/')?path:`/${path}`;
        return fixed==='/api'||fixed.startsWith('/api/')?fixed:`/api${fixed}`;
      }
      function buildUrl(path,query){
        const params=new URLSearchParams;
        Object.entries(query||{}).forEach(([key,value])=>params.set(key,value));
        const suffix=params.toString();
        return `${normalize(path)}${suffix?'?'+suffix:''}`;
      }
      function request(method,path,{query:q}={}){
        const options={method};
        return transport(buildUrl(path,q),options);
      }
      request('GET','/notices/print',{query:{caption:term}});'''
    source = record("js", ORIGIN + "/assets/app.js", "application/javascript", script, 10)
    source["response"]["headers"].append({
        "name": "Set-Cookie", "value": "session=Private1234; Path=/; HttpOnly",
    })
    store.add("worker", source)
    inspect = xss_spa_inspect_tool(
        store, observations,
        lambda _request: browser_result(controls=False),
        policy=PolicyConfig(
            allowed_hosts=("example.test",), allowed_url_paths=("/",),
            repeat_safe_get_targets=(ORIGIN + "/",),
        ),
    )
    result = inspect.handler(
        {"source_call_id": "js", "display_url": ORIGIN + "/#/notices/search"},
        ToolContext("worker", "wrong", frozenset({"js"})),
    )
    assert not result.is_error
    data = json.loads(result.content)
    assert set(data["navigation_route_hints"]) == {
        ORIGIN + "/#/support/notices",
        ORIGIN + "/#/notices/print",
    }
    assert ORIGIN + "/#/notices/archive" not in data["navigation_route_hints"]
    assert "Private1234" not in result.content


@pytest.mark.parametrize("href", [
    "javascript:alert(1)",
    "https://other.test/#/help/detail/1",
    ORIGIN + "/#/help/detail/1?token=secret",
    ORIGIN + "/?token=secret#/help/detail/1",
    ORIGIN + "/#/help/token/secret",
    ORIGIN + "/other#/help/detail/1",
    ORIGIN + "/#/help/../admin",
])
def test_spa_visible_hash_link_rejects_unsafe_targets(href: str) -> None:
    assert not _safe_visible_hash_link(DISPLAY, href)


def test_api_spa_plan_and_verify_require_observed_controls_and_natural_get() -> None:
    store, observations = TransactionStore(), XssObservationStore()
    policy = PolicyConfig(
        allowed_hosts=("example.test",), allowed_url_paths=("/",),
        repeat_safe_get_targets=(ORIGIN + "/",),
    )
    source = record("js", ORIGIN + "/assets/app.js", "application/javascript",
                    'const route="/help/search";', 30)
    marker_url = ORIGIN + "/api/search?keyword=" + MARKER
    store.add("worker", source)
    seen: list[BrowserObservationRequest] = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return browser_result(controls=request.inspect_visible_controls,
                              executed=len(seen) == 3,
                              api_body=json.dumps({"keyword": request.observed_value}))

    def scope(url: str) -> bool:
        return url.startswith(ORIGIN + "/api/search?keyword=")
    inspect = xss_spa_inspect_tool(
        store, observations, observer, policy=policy,
    ).handler(
        {"source_call_id": "js", "display_url": DISPLAY},
        ToolContext("worker", "surface", frozenset({"js"})),
    )
    assert not inspect.is_error
    assert json.loads(inspect.content)["status"] == "OBSERVED"
    assert seen[0].inspect_visible_controls
    time.sleep(0.01)
    store.add("worker", record(
        "baseline", marker_url, "application/json",
        json.dumps({"keyword": MARKER}), 0,
    ))

    planned = xss_api_spa_plan_tool(
        store, repeat_safe_target_check=scope,
    ).handler(
        {"marker_call_id": "baseline", "marker": MARKER, "parameter": PARAMETER},
        ToolContext("worker", "plan", frozenset({"baseline"})),
    )
    assert not planned.is_error
    plan = json.loads(planned.content)
    assert plan["probe_id"] in plan["value"]
    assert 'src="data:,"' in plan["value"]
    assert ";" not in plan["value"]
    assert plan["probe_url"] == (
        ORIGIN + "/api/search?keyword=" + quote_plus(plan["value"], safe="")
    )
    assert "+" in urlsplit(plan["probe_url"]).query
    assert "%20" not in urlsplit(plan["probe_url"]).query
    time.sleep(0.01)
    store.add("worker", record(
        "probe", plan["probe_url"], "application/json",
        json.dumps({"keyword": plan["value"]}), 0,
    ))
    time.sleep(0.02)
    args = {
        "surface_call_id": "surface", "baseline_call_id": "baseline",
        "probe_call_id": "probe", "marker": MARKER, "parameter": PARAMETER,
        "probe_id": plan["probe_id"], "input_index": 0, "button_index": 0,
    }
    verifier = xss_api_spa_verify_tool(
        store, observations, observer, policy=policy,
        repeat_safe_target_check=scope,
    )
    verified = verifier.handler(
        args, ToolContext("worker", "verify", frozenset({"surface", "baseline", "probe"})),
    )
    assert verified.findings, verified.content
    assert verified.findings[0].verdict is Verdict.FAIL, verified.content
    # Only earlier evidence calls; the verifier's own browser run is its observation, never
    # evidence (BUG-24b): settlement requires every cited call to be an evidence ID.
    assert [item.call_id for item in verified.findings[0].evidence] == [
        "surface", "baseline", "probe",
    ]
    assert json.loads(verified.content)["observation_call_id"] == "verify"
    assert observations.get("worker", "verify")["observation_kind"] == "api_spa"
    assert seen[1].expected_api_url == marker_url
    assert seen[2].expected_api_url == plan["probe_url"]
    assert seen[1].interaction_input_signature == "a" * 64
    assert seen[2].interaction_button_signature == "b" * 64

    def missing_api(request: BrowserObservationRequest) -> BrowserObservationResult:
        return browser_result(executed=request.expected_api_url == plan["probe_url"],
                              api_count=0,
                              api_body=json.dumps({"keyword": request.observed_value}))

    inconclusive = xss_api_spa_verify_tool(
        store, observations, missing_api, policy=policy,
        repeat_safe_target_check=scope,
    ).handler(
        args, ToolContext("worker", "verify_missing", frozenset({
            "surface", "baseline", "probe",
        })),
    )
    assert inconclusive.findings[0].verdict is Verdict.REVIEW
    assert inconclusive.findings[0].reason_code == "XSS_API_SPA_EVIDENCE_INCOMPLETE"

    def different_body(request: BrowserObservationRequest) -> BrowserObservationResult:
        return browser_result(executed=request.expected_api_url == plan["probe_url"],
                              api_body="{}")

    mismatched = xss_api_spa_verify_tool(
        store, observations, different_body, policy=policy,
        repeat_safe_target_check=scope,
    ).handler(
        args, ToolContext("worker", "verify_mismatch", frozenset({
            "surface", "baseline", "probe",
        })),
    )
    assert mismatched.findings[0].verdict is Verdict.REVIEW

    def before_api(request: BrowserObservationRequest) -> BrowserObservationResult:
        return browser_result(
            executed=request.expected_api_url == plan["probe_url"],
            api_body=json.dumps({"keyword": request.observed_value}),
            early_execution=request.expected_api_url == plan["probe_url"],
        )

    early = xss_api_spa_verify_tool(
        store, observations, before_api, policy=policy,
        repeat_safe_target_check=scope,
    ).handler(
        args, ToolContext("worker", "verify_early", frozenset({
            "surface", "baseline", "probe",
        })),
    )
    assert early.findings[0].verdict is Verdict.REVIEW

    for failing_call in (1, 2):
        calls = 0

        def interrupted(
            request: BrowserObservationRequest, fail_at: int = failing_call
        ) -> BrowserObservationResult:
            nonlocal calls
            calls += 1
            if calls == fail_at:
                raise RuntimeError("browser unavailable")
            return browser_result(api_body=json.dumps({"keyword": request.observed_value}))

        interrupted_result = xss_api_spa_verify_tool(
            store, observations, interrupted, policy=policy,
            repeat_safe_target_check=scope,
        ).handler(
            args, ToolContext("worker", f"verify_error_{failing_call}", frozenset({
                "surface", "baseline", "probe",
            })),
        )
        assert interrupted_result.findings[0].verdict is Verdict.REVIEW

    # An execution signal without the selected value in the saved API JSON
    # cannot be attributed to that API response.
    store.get("worker", "probe")["response"]["body"]["text"] = "{}"
    before = len(seen)
    missing_value = verifier.handler(
        args, ToolContext("worker", "verify_no_value", frozenset({
            "surface", "baseline", "probe",
        })),
    )
    assert missing_value.findings[0].verdict is Verdict.REVIEW
    assert missing_value.findings[0].reason_code == "XSS_API_SPA_RESPONSE_VALUE_MISSING"
    assert len(seen) == before


def test_api_spa_plan_rejects_unapproved_name_and_does_not_observe() -> None:
    store = TransactionStore()
    marker_url = ORIGIN + "/api/search?keyword=" + MARKER
    store.add("worker", record("baseline", marker_url, "application/json", "{}", 5))
    plan = xss_api_spa_plan_tool(
        store, repeat_safe_target_check=lambda url: "?action=" not in url,
    )
    output = plan.handler(
        {"marker_call_id": "baseline", "marker": MARKER, "parameter": "action"},
        ToolContext("worker", "plan", frozenset({"baseline"})),
    )
    assert output.is_error
    assert store.ids("worker") == ["baseline"]


def test_hash_route_browser_observes_natural_json_get_and_blocks_other_keys() -> None:
    pytest.importorskip("playwright.sync_api")
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.path)
            route = urlsplit(self.path)
            if route.path == "/":
                body = b'''<!doctype html><link rel="icon" href="data:,">
<input type="search" name="keyword" placeholder="Search"><button type="button">Search</button>
<a href="#/help/detail/lab-sqli-02-public">Details</a>
<a hidden href="#/help/detail/hidden">Hidden</a>
<a href="https://other.test/#/help/detail/external">External</a>
<a href="#/help/detail/unsafe?token=secret">Sensitive</a>
<a href="/api/print?caption=%EA%B3%B5%EC%A7%80&accent=%232f5f9e">Print</a>
<div id="result"></div><script>
if(location.hash.includes('/redirect')) location.hash='/login?redirect=%2Fprivate';
if(location.hash.includes('/detail')){
  const caption=document.createElement('input'); caption.type='text';
  caption.name='caption'; caption.placeholder='Print heading';
  const print=document.querySelector('a[href^="/api/print"]');
  print.href='/api/print?accent=%232f5f9e';
  caption.oninput=()=>{
    const prefix=caption.value ? 'caption='+encodeURIComponent(caption.value)+'&' : '';
    print.href='/api/print?'+prefix+'accent=%232f5f9e';
  };
  document.body.appendChild(caption);
}
document.querySelector('input').oninput=()=>{
  if(location.hash.includes('/noisy')) fetch('/api/ping');
  if(location.hash.includes('/change')){
    document.querySelector('#result').innerHTML=document.querySelector('input').value;
    window.__xss_probe_abcdef123456=1;
  }
};
document.querySelector('button').onclick=async()=>{
  const value=document.querySelector('input').value;
  if(location.hash.includes('/move')) location.hash='/other';
  const query=location.hash.includes('/urlsearchparams') ?
    new URLSearchParams({keyword:value}).toString() :
    'keyword='+encodeURIComponent(value);
  const target=location.hash.includes('/bad') ? '/api/search?action=delete' :
    '/api/search?'+query;
  const response=await fetch(target);
  if(!location.hash.includes('/change'))
    document.querySelector('#result').innerHTML=(await response.json()).keyword;
};</script>'''
                media = "text/html"
            elif route.path == "/api/search":
                value = parse_qs(route.query).get("keyword", [""])[0]
                body = json.dumps({"keyword": value}).encode()
                media = "application/json"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", media)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        policy = PolicyConfig(
            allowed_hosts=(f"127.0.0.1:{server.server_port}",),
            allowed_url_paths=("/",), repeat_safe_get_targets=(origin + "/",),
        )
        common = dict(
            display_url=origin + "/#/help/search",
            probe_id="__xss_probe_abcdef123456",
            policy=policy, timeout_s=15, max_requests=20,
            record_blocked_requests=True,
            exact_display_or_queryless_get=True,
            repeat_safe_query_rules=(("/api/search", ("keyword",)),),
        )
        inspection = playwright_browser_observer(BrowserObservationRequest(
            **common, observed_value="__surface__", inspect_visible_controls=True,
        ))
        assert inspection.blocked_requests == 0
        assert len(inspection.visible_inputs) == 1
        assert len(inspection.visible_buttons) == 1
        assert inspection.visible_links == (
            origin + "/#/help/detail/lab-sqli-02-public",
        )
        assert len(inspection.visible_document_links) == 1
        assert inspection.visible_document_links[0].document_url == origin + "/api/print"
        assert inspection.visible_document_links[0].query_keys == ("caption", "accent")
        assert "/api/print" not in seen
        detail = playwright_browser_observer(BrowserObservationRequest(
            **{**common, "display_url": origin + "/#/detail"},
            observed_value="__surface__", inspect_visible_controls=True,
        ))
        assert detail.blocked_requests == 0
        assert detail.visible_document_links[0].query_keys == ("accent",)
        assert len(detail.visible_document_input_changes) == 1
        change = detail.visible_document_input_changes[0]
        assert change.input_index == 1
        assert change.input_signature == detail.visible_inputs[1][0]
        assert change.changed_query_key == "caption"
        assert change.query_keys == ("caption", "accent")
        assert change.document_url == origin + "/api/print"
        assert "XSSLINK_" not in str(change.public())
        assert "/api/print" not in seen
        with pytest.raises(RuntimeError, match="network during local input inspection"):
            playwright_browser_observer(BrowserObservationRequest(
                **{**common, "display_url": origin + "/#/noisy"},
                observed_value="__surface__", inspect_visible_controls=True,
            ))
        assert "/api/ping" not in seen
        with pytest.raises(XssSpaAuthRequired) as redirected:
            playwright_browser_observer(BrowserObservationRequest(
                **{**common, "display_url": origin + "/#/redirect"},
                observed_value="__surface__", inspect_visible_controls=True,
            ))
        assert redirected.value.login_route == origin + "/#/login"
        assert seen.count("/") >= 2  # fragments never leave the browser
        payload = _probe_value("__xss_probe_abcdef123456")
        assert ";" not in payload
        expected_api_url = origin + "/api/search?keyword=" + quote(payload, safe="")
        result = playwright_browser_observer(BrowserObservationRequest(
            **common, observed_value=payload,
            interaction_input_index=0, interaction_button_index=0,
            interaction_input_signature=inspection.visible_inputs[0][0],
            interaction_button_signature=inspection.visible_buttons[0][0],
            expected_api_url=expected_api_url,
        ))
        assert result.blocked_requests == 0
        assert result.api_get_count == result.api_reload_get_count == 1
        assert result.api_status == result.api_reload_status == 200
        assert result.api_body_sha256 and result.api_reload_body_sha256
        assert result.dom_element_created and result.probe_executed
        assert result.reproduced_after_reload
        assert not result.api_execution_before_click
        assert result.api_execution_after_response
        assert result.api_reload_execution_after_response
        plus_api_url = origin + "/api/search?keyword=" + quote_plus(payload, safe="")
        plus_result = playwright_browser_observer(BrowserObservationRequest(
            **{**common, "display_url": origin + "/#/urlsearchparams"},
            observed_value=payload,
            interaction_input_index=0, interaction_button_index=0,
            interaction_input_signature=inspection.visible_inputs[0][0],
            interaction_button_signature=inspection.visible_buttons[0][0],
            expected_api_url=plus_api_url,
        ))
        assert plus_result.blocked_requests == 0
        assert plus_result.api_get_count == plus_result.api_reload_get_count == 1
        assert plus_result.api_body_sha256 == plus_result.api_reload_body_sha256
        assert plus_result.probe_executed and plus_result.reproduced_after_reload
        assert plus_result.api_execution_after_response
        assert plus_result.api_reload_execution_after_response
        assert any("+" in urlsplit(path).query for path in seen if "/api/search" in path)
        assert all(urlsplit(path).path in {"/", "/api/search"} for path in seen)
        assert not any("#" in path for path in seen)
        assert not any("action=" in path for path in seen)
        on_change = playwright_browser_observer(BrowserObservationRequest(
            **{**common, "display_url": origin + "/#/change"}, observed_value=payload,
            interaction_input_index=0, interaction_button_index=0,
            interaction_input_signature=inspection.visible_inputs[0][0],
            interaction_button_signature=inspection.visible_buttons[0][0],
            expected_api_url=expected_api_url,
        ))
        assert on_change.api_execution_before_click
        assert not on_change.api_execution_after_response
        denied = playwright_browser_observer(BrowserObservationRequest(
            **{**common, "display_url": origin + "/#/bad"}, observed_value=payload,
            interaction_input_index=0, interaction_button_index=0,
            interaction_input_signature=inspection.visible_inputs[0][0],
            interaction_button_signature=inspection.visible_buttons[0][0],
            expected_api_url=origin + "/api/search?action=delete",
        ))
        assert denied.blocked_requests > 0
        assert not any("action=" in path for path in seen)
        with pytest.raises(RuntimeError, match="display URL changed"):
            playwright_browser_observer(BrowserObservationRequest(
                **{**common, "display_url": origin + "/#/move"}, observed_value=payload,
                interaction_input_index=0, interaction_button_index=0,
                interaction_input_signature=inspection.visible_inputs[0][0],
                interaction_button_signature=inspection.visible_buttons[0][0],
                expected_api_url=expected_api_url,
            ))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
