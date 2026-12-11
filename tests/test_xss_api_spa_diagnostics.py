"""BUG-17: an origin-scope SPA search proof must see its own approved API GET.

Contract (owner: app._run_xss_browser_configuration and browser_runtime._browser_block_reason):
in xss_scope_mode=origin the HTTP-side repeat-safe check approves a query GET such as
/api/notices/search?keyword=... without a declared query rule, but the bounded browser
observer allowed only queryless subrequests. The SPA's natural search GET was aborted, so
xss_api_spa_verify returned an opaque XSS_API_SPA_EVIDENCE_INCOMPLETE (live run 2837db70).
The capability layer now re-approves exactly expected_api_url with that same check, the
browser lifts only the query-name restriction for that one fetch/xhr GET, and a REVIEW
carries count-only browser diagnostics. A FAIL still needs the unique probe to execute.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from dataclasses import replace
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs, urlsplit

import pytest

from base_harness.app import _run_xss_browser_configuration, _xss_http_get_scope_check
from base_harness.config import PolicyConfig
from base_harness.tools.builtin.xss.api_spa import (
    API_LOAD_QUERY_MISMATCH_REASON,
    API_NON_SCOPE_BLOCK_REASON,
    API_RELOAD_QUERY_MISMATCH_REASON,
    API_SCOPE_BLOCK_REASON,
    API_UNRECOGNIZED_BLOCK_REASON,
    _api_spa_browser_diagnostics,
    _api_spa_network_reasons,
    xss_api_spa_plan_tool,
    xss_api_spa_verify_tool,
    xss_spa_inspect_tool,
)
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    _api_query_mismatch_request,
    _browser_block_reason,
    playwright_browser_observer,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ObjectiveSpec, ScopeSpec, ToolContext, Verdict

ORIGIN = "http://127.0.0.1:9"
API = ORIGIN + "/api/notices/search?keyword=%3Cimg+src%3D%22data%3A%2C%22%3E"
SIGNATURE = "a" * 64
ORIGINAL_REASONS = (
    "브라우저 관찰 또는 네트워크 범위가 불완전함",
    "브라우저의 자연 JSON GET 응답이 저장 HTTP 응답과 일치하지 않음",
    "표시 화면의 고유 실행 신호가 재현되지 않음",
    "고유 실행이 버튼 클릭 후 API 응답 뒤에 일어났다는 근거가 없음",
)
BLOCKED_API_REASON = "브라우저 범위 정책이 검증 대상 API GET을 차단함"
assert API_SCOPE_BLOCK_REASON == BLOCKED_API_REASON  # unchanged since 927fe51


def _metadata(scope_mode: str, query_rules: list[dict[str, object]] | None = None) -> dict:
    metadata = {
        "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
        "xss_static_paths": "[]", "xss_external_static_origins": "[]",
        "xss_repeat_safe_query_paths": json.dumps(query_rules or []),
    }
    if scope_mode == "origin":
        metadata["xss_scope_mode"] = "origin"
    return metadata


def _spec(origin: str, scope_mode: str = "origin", query_rules=None) -> ObjectiveSpec:
    host = urlsplit(origin).netloc
    return ObjectiveSpec("x", scope=ScopeSpec(
        allowed_hosts=(host,), target_urls=(origin + "/",),
    ), metadata=_metadata(scope_mode, query_rules))


def _interactive(**overrides: object) -> BrowserObservationRequest:
    values: dict[str, object] = dict(
        display_url=ORIGIN + "/#/support/notices", probe_id="__xss_probe_abcdef123456",
        observed_value="value", policy=PolicyConfig(allowed_hosts=("127.0.0.1:9",)),
        exact_display_or_queryless_get=True, record_blocked_requests=True,
        interaction_input_index=0, interaction_button_index=0,
        interaction_input_signature=SIGNATURE, interaction_button_signature=SIGNATURE,
        expected_api_url=API, approved_api_get_url=API,
    )
    values.update(overrides)
    return BrowserObservationRequest(**values)  # type: ignore[arg-type]


DISPLAY_ORIGIN = ("http", "127.0.0.1", 9)


def test_only_the_exact_approved_api_fetch_lifts_the_query_restriction() -> None:
    request = _interactive()
    assert _browser_block_reason(request, API, "GET", DISPLAY_ORIGIN, "fetch") is None
    assert _browser_block_reason(request, API, "GET", DISPLAY_ORIGIN, "xhr") is None
    # Pre-fix bounded request: the same natural GET is aborted by scope.
    ungranted = replace(request, approved_api_get_url="")
    assert _browser_block_reason(
        ungranted, API, "GET", DISPLAY_ORIGIN, "fetch"
    ) == "query_not_allowed"
    for target, method, kind in (
        (API + "&page=0", "GET", "fetch"),             # SPA-added field: not the approved URL
        (API.replace("+", "%20"), "GET", "fetch"),     # re-encoded value
        (ORIGIN + "/api/notices/search?action=delete", "GET", "fetch"),
        (API, "GET", "document"),                      # never a navigation
        (API, "GET", "script"),
        (API, "HEAD", "fetch"),
        (API, "POST", "fetch"),
    ):
        assert _browser_block_reason(request, target, method, DISPLAY_ORIGIN, kind) in {
            "query_not_allowed", "non_read_method",
        }, (target, method, kind)
    # A grant without a live interaction, or one naming another URL, is inert.
    passive = replace(request, interaction_input_index=None)
    assert _browser_block_reason(
        passive, API, "GET", DISPLAY_ORIGIN, "fetch"
    ) == "query_not_allowed"
    mismatched = replace(request, approved_api_get_url=API + "&x=1")
    assert _browser_block_reason(
        mismatched, API, "GET", DISPLAY_ORIGIN, "fetch"
    ) == "query_not_allowed"


def test_the_grant_never_widens_host_or_path_scope() -> None:
    exact_paths = _interactive(policy=PolicyConfig(
        allowed_hosts=("127.0.0.1:9",), allowed_url_paths=("/",),
    ))
    assert _browser_block_reason(
        exact_paths, API, "GET", DISPLAY_ORIGIN, "fetch"
    ) == "path_not_allowed"
    other = "http://127.0.0.1:10/api/notices/search?keyword=x"
    elsewhere = _interactive(expected_api_url=other, approved_api_get_url=other)
    assert _browser_block_reason(
        elsewhere, other, "GET", DISPLAY_ORIGIN, "fetch"
    ) == "other_origin"


def test_observer_rejects_a_grant_outside_one_live_interaction() -> None:
    with pytest.raises(ValueError, match="control pair"):
        playwright_browser_observer(_interactive(approved_api_get_url=API + "&x=1"))
    with pytest.raises(ValueError, match="incomplete"):
        playwright_browser_observer(_interactive(
            interaction_input_index=None, interaction_button_index=None,
            interaction_input_signature="", interaction_button_signature="",
            expected_api_url="",
        ))


def _bounded(spec: ObjectiveSpec, policy: PolicyConfig):
    seen: list[BrowserObservationRequest] = []

    def inner(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return BrowserObservationResult(False, "undetermined", False, False, False,
                                        False, None, None, None)

    configured = _run_xss_browser_configuration(spec, policy, inner)
    assert configured is not None
    return configured[1], seen


def test_capability_layer_grants_only_its_own_repeat_safe_api_decision() -> None:
    policy = PolicyConfig(allowed_hosts=("127.0.0.1:9",))
    origin_observer, seen = _bounded(_spec(ORIGIN), policy)
    origin_observer(_interactive(approved_api_get_url=""))
    assert seen[-1].approved_api_get_url == API
    assert seen[-1].exact_display_or_queryless_get is True
    assert seen[-1].repeat_safe_query_rules == ()
    # An incoming grant is never trusted: it is recomputed from expected_api_url.
    outside = "http://127.0.0.1:10/api/notices/search?keyword=x"
    origin_observer(_interactive(expected_api_url=outside, approved_api_get_url=outside))
    assert seen[-1].approved_api_get_url == ""
    origin_observer(_interactive(
        interaction_input_index=None, approved_api_get_url=API,
    ))
    assert seen[-1].approved_api_get_url == ""

    # Exact scope keeps requiring an operator query rule for the API path.
    exact_observer, exact_seen = _bounded(_spec(ORIGIN, "exact"), policy)
    exact_observer(_interactive())
    assert exact_seen[-1].approved_api_get_url == ""
    ruled_observer, ruled_seen = _bounded(_spec(ORIGIN, "exact", [
        {"path": "/api/notices/search", "parameter_names": ["keyword"]},
    ]), policy)
    ruled_observer(_interactive())
    assert ruled_seen[-1].approved_api_get_url == API


# A minimal stand-in for the live bank notices screen: a hash route rendered on
# load with a queryless list GET, a form whose submit builds the search query with
# URLSearchParams, and a summary that writes the JSON keyword with innerHTML after
# stripping <script> (as the live bundle's dangerouslySetInnerHTML does). The /safe
# route renders the same keyword as text.
_PAGE = b"""<!doctype html><html><head><link rel="icon" href="data:,"></head><body>
<main id="app"></main><script>
// reload-paged adds page=0 only after a reload of the same tab; moved sends a
// header the server answers with a redirect (scope approves the URL itself).
// image-notices loads a same-path image with another query instead of the API GET.
const routes = ['/support/notices', '/support/safe-notices', '/support/paged-notices',
  '/support/reload-paged-notices', '/support/moved-notices', '/support/image-notices'];
const reloaded = sessionStorage.getItem('seen') === '1';
sessionStorage.setItem('seen', '1');
function render(){
  const app = document.getElementById('app');
  const safe = location.hash === '#/support/safe-notices';
  app.innerHTML = '<form id="f"><input type="search" placeholder="search notices">' +
    '<button type="submit">search</button></form><p id="summary"></p><ul id="list"></ul>';
  fetch('/api/notices').then(r => r.json()).then(d => {
    document.getElementById('list').textContent = d.items.length + ' notices';
  });
  document.getElementById('f').onsubmit = async event => {
    event.preventDefault();
    const keyword = document.querySelector('input').value;
    if (location.hash === '#/support/image-notices') {
      const img = document.createElement('img');
      img.src = '/api/notices/search?thumb=1';
      document.getElementById('summary').appendChild(img);
      return;
    }
    const paged = location.hash === '#/support/paged-notices' ||
      (location.hash === '#/support/reload-paged-notices' && reloaded);
    const fields = paged ? {keyword, page: '0'} : {keyword};
    const query = new URLSearchParams(fields).toString();
    const headers = location.hash === '#/support/moved-notices' ? {'X-Moved': '1'} : {};
    const data = await (await fetch('/api/notices/search?' + query, {headers})).json();
    const summary = document.getElementById('summary');
    const clean = data.keyword.replace(/<script\\b[^>]*>[\\s\\S]*?<\\/script\\s*>/gi, '');
    if (safe) summary.textContent = clean; else summary.innerHTML = clean;
  };
}
window.addEventListener('hashchange', render); render();
</script></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib handler name
        route = urlsplit(self.path)
        if route.path == "/":
            body, media = _PAGE, "text/html; charset=utf-8"
        elif route.path == "/api/notices" and not route.query:
            body, media = b'{"items":[{"id":"n1","title":"notice"}]}', "application/json"
        elif route.path == "/api/notices/search" and self.headers.get("X-Moved"):
            self.send_response(302)
            self.send_header("Location", "/api/notices/search?moved=1")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif route.path == "/api/notices/search":
            keyword = parse_qs(route.query).get("keyword", [""])[0]
            body = json.dumps({"items": [], "keyword": keyword}).encode()
            media = "application/json"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        pass


def _record(call_id: str, url: str) -> dict:
    with urllib.request.urlopen(url, timeout=5) as response:  # noqa: S310 - local fixture
        body = response.read().decode("utf-8")
        media = response.headers["Content-Type"]
    return {
        "run_id": "worker", "transaction_id": call_id,
        "request": {"method": "GET", "url": url, "auth_context_id": ""},
        "response": {
            "status": 200, "headers": [{"name": "Content-Type", "value": media}],
            "body": {"state": "captured", "truncated": False, "text": body},
        },
        "execution": {
            "error": None, "timeout": False, "redirects": [],
            "sent_at": datetime.now(UTC).isoformat(),
        },
    }


@pytest.fixture
def notices_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _verify_chain(origin: str, route: str, observer_for_verify=None):
    """Run inspect -> marker GET -> plan -> probe GET -> verify as a worker would."""
    spec = _spec(origin)
    configured = _run_xss_browser_configuration(
        spec, PolicyConfig(allowed_hosts=(urlsplit(origin).netloc,)),
        playwright_browser_observer,
    )
    assert configured is not None
    policy, observer = configured
    check = _xss_http_get_scope_check(spec, policy)
    store, observations = TransactionStore(), XssObservationStore()
    store.add("worker", _record("html", origin + "/"))
    display = origin + "/#" + route
    surface = xss_spa_inspect_tool(store, observations, observer, policy=policy).handler(
        {"source_call_id": "html", "display_url": display},
        ToolContext("worker", "surface", frozenset({"html"}), timeout_s=10),
    )
    assert not surface.is_error, surface.content
    surface_data = json.loads(surface.content)
    assert surface_data["status"] == "OBSERVED", surface_data
    input_index = next(i["index"] for i in surface_data["inputs"])
    button_index = next(b["index"] for b in surface_data["buttons"] if b["label"] == "search")
    time.sleep(0.01)
    marker = "Marker123456"
    store.add("worker", _record("baseline", origin + "/api/notices/search?keyword=" + marker))
    planned = xss_api_spa_plan_tool(store, repeat_safe_target_check=check).handler(
        {"marker_call_id": "baseline", "marker": marker, "parameter": "keyword"},
        ToolContext("worker", "plan", frozenset({"baseline"})),
    )
    assert not planned.is_error, planned.content
    plan = json.loads(planned.content)
    time.sleep(0.01)
    store.add("worker", _record("probe", plan["probe_url"]))
    time.sleep(0.01)
    verified = xss_api_spa_verify_tool(
        store, observations, observer_for_verify(policy) if observer_for_verify else observer,
        policy=policy, repeat_safe_target_check=check,
    ).handler({
        "surface_call_id": "surface", "baseline_call_id": "baseline",
        "probe_call_id": "probe", "marker": marker, "parameter": "keyword",
        "probe_id": plan["probe_id"], "input_index": input_index,
        "button_index": button_index,
    }, ToolContext("worker", "verify", frozenset({"surface", "baseline", "probe"}),
                   timeout_s=10))
    assert verified.findings, verified.content
    return verified.findings[0], json.loads(verified.content)


def test_origin_scope_spa_search_proof_reaches_fail_with_clean_diagnostics(notices_site) -> None:
    pytest.importorskip("playwright.sync_api")
    finding, output = _verify_chain(notices_site, "/support/notices")
    assert finding.verdict is Verdict.FAIL, output
    assert finding.reason_code == "XSS_BROWSER_EXECUTION"
    assert [row["observation"] for row in output["browser_diagnostics"]] == [
        "baseline", "probe",
    ]
    for row in output["browser_diagnostics"]:
        assert row["result_valid"] and row["network_complete"], row
        assert row["blocked_requests"] == row["api_blocked_count"] == 0
        assert row["api_get_count"] == row["api_reload_get_count"] == 1
        assert row["api_body_matches"] and row["api_reload_body_matches"]
        assert row["requests_seen"] <= row["max_requests"]
    probe = output["browser_diagnostics"][1]
    assert probe["probe_executed"] and probe["reproduced_after_reload"]
    assert probe["execution_after_response"] and not probe["execution_before_click"]
    assert not output["browser_diagnostics"][0]["probe_executed"]


def test_text_rendered_search_stays_review_without_execution(notices_site) -> None:
    pytest.importorskip("playwright.sync_api")
    finding, output = _verify_chain(notices_site, "/support/safe-notices")
    assert finding.verdict is Verdict.REVIEW, output
    assert finding.reason_code == "XSS_API_SPA_EVIDENCE_INCOMPLETE"
    assert "표시 화면의 고유 실행 신호가 재현되지 않음" in finding.missing_evidence
    # The network was complete: the REVIEW is about execution, not scope.
    assert ORIGINAL_REASONS[0] not in finding.missing_evidence
    for row in output["browser_diagnostics"]:
        assert row["network_complete"] and row["api_get_count"] == 1
        assert not row["probe_executed"] and not row["dom_element_created"]


def test_pre_fix_bounded_observer_reproduces_the_live_review(notices_site) -> None:
    """Without the grant the live symptom returns, now with a precise cause."""
    pytest.importorskip("playwright.sync_api")

    def pre_fix(policy: PolicyConfig):
        def observe(request: BrowserObservationRequest) -> BrowserObservationResult:
            return playwright_browser_observer(replace(
                request, policy=policy, exact_display_or_queryless_get=True,
                record_blocked_requests=True, approved_api_get_url="",
            ))
        return observe

    finding, output = _verify_chain(notices_site, "/support/notices", pre_fix)
    assert finding.verdict is Verdict.REVIEW
    assert finding.reason_code == "XSS_API_SPA_EVIDENCE_INCOMPLETE"
    assert set(ORIGINAL_REASONS) <= set(finding.missing_evidence)
    assert BLOCKED_API_REASON in finding.missing_evidence
    for row in output["browser_diagnostics"]:
        assert not row["result_valid"] and not row["network_complete"]
        assert row["api_blocked_count"] == 2  # click on load and on reload
        assert row["blocked_reason_counts"] == {"query_not_allowed": 2}
        assert row["api_blocked_reason_counts"] == {"query_not_allowed": 2}
        assert row["blocked_resource_types"] == {"fetch": 2}
        assert "blocked_request_paths" not in row
        assert row["api_get_count"] == 0 and not row["probe_executed"]
    # A scope refusal is reported as one, and only as one.
    assert API_NON_SCOPE_BLOCK_REASON not in finding.missing_evidence
    serialized = json.dumps(output["browser_diagnostics"])
    assert "keyword" not in serialized and "/api" not in serialized


def test_spa_added_query_fields_stay_review_with_a_precise_reason(notices_site) -> None:
    """Matching stays exact: an SPA that sends page=0 is not the approved probe GET."""
    pytest.importorskip("playwright.sync_api")
    finding, output = _verify_chain(notices_site, "/support/paged-notices")
    assert finding.verdict is Verdict.REVIEW, output
    assert API_LOAD_QUERY_MISMATCH_REASON in finding.missing_evidence
    assert API_RELOAD_QUERY_MISMATCH_REASON in finding.missing_evidence
    assert BLOCKED_API_REASON not in finding.missing_evidence
    assert API_NON_SCOPE_BLOCK_REASON not in finding.missing_evidence
    for row in output["browser_diagnostics"]:
        assert row["api_get_count"] == row["api_reload_get_count"] == 0
        assert row["api_query_mismatch_count"] == row["api_reload_query_mismatch_count"] == 1
        assert row["api_blocked_count"] == 0 and row["api_blocked_reason_counts"] == {}
        assert row["blocked_reason_counts"] == {"query_not_allowed": 2}
        assert not row["probe_executed"]


def test_reload_only_query_mismatch_is_explained_as_reload_only(notices_site) -> None:
    """The first load matched; only the reload's click sent another query.

    On 927fe51 the mismatch reason was gated on the first load's count and the two
    phases shared one counter, so this case carried no mismatch explanation.
    """
    pytest.importorskip("playwright.sync_api")
    finding, output = _verify_chain(notices_site, "/support/reload-paged-notices")
    assert finding.verdict is Verdict.REVIEW, output
    assert API_RELOAD_QUERY_MISMATCH_REASON in finding.missing_evidence
    assert API_LOAD_QUERY_MISMATCH_REASON not in finding.missing_evidence
    assert BLOCKED_API_REASON not in finding.missing_evidence
    for row in output["browser_diagnostics"]:
        # The reload's page=0 GET is not the approved URL, so scope aborts it; that
        # is not counted as a block of the expected API GET.
        assert row["blocked_reason_counts"] == {"query_not_allowed": 1}
        assert row["api_blocked_count"] == 0 and row["api_blocked_reason_counts"] == {}
        assert row["api_get_count"] == 1 and row["api_body_matches"]
        assert row["api_query_mismatch_count"] == 0
        assert row["api_reload_get_count"] == 0
        assert row["api_reload_query_mismatch_count"] == 1
    probe = output["browser_diagnostics"][1]
    assert probe["probe_executed"] and probe["execution_after_response"]
    assert not probe["reproduced_after_reload"]


def test_approved_api_get_that_redirects_is_not_called_a_scope_block(notices_site) -> None:
    """Scope allowed the exact expected URL; the server's redirect aborted it.

    On 927fe51 this abort was counted as a scope block and explained as one.
    """
    pytest.importorskip("playwright.sync_api")
    finding, output = _verify_chain(notices_site, "/support/moved-notices")
    assert finding.verdict is Verdict.REVIEW, output
    assert API_NON_SCOPE_BLOCK_REASON in finding.missing_evidence
    assert BLOCKED_API_REASON not in finding.missing_evidence
    for row in output["browser_diagnostics"]:
        assert row["blocked_reason_counts"] == {"browser_get_redirect": 2}
        assert row["api_blocked_reason_counts"] == {"browser_get_redirect": 2}
        assert row["api_blocked_count"] == 2
        assert row["api_get_count"] == 0 and not row["probe_executed"]


def test_same_path_image_get_is_not_an_api_query_mismatch(notices_site) -> None:
    """Only a fetch/xhr GET is the SPA's API request, as for api_blocked_reason_counts.

    On f8a4fa7 a same-path <img> GET with another query counted as an API query
    mismatch, and with no API GET the REVIEW claimed the SPA had sent another query.
    """
    pytest.importorskip("playwright.sync_api")
    finding, output = _verify_chain(notices_site, "/support/image-notices")
    assert finding.verdict is Verdict.REVIEW, output
    assert API_LOAD_QUERY_MISMATCH_REASON not in finding.missing_evidence
    assert API_RELOAD_QUERY_MISMATCH_REASON not in finding.missing_evidence
    assert BLOCKED_API_REASON not in finding.missing_evidence
    for row in output["browser_diagnostics"]:
        # Paired check: the image request really happened and was seen by the
        # observer (scope aborted it), so a zero below is not a missed request.
        assert row["blocked_resource_types"] == {"image": 2}
        assert row["blocked_reason_counts"] == {"query_not_allowed": 2}
        assert row["api_blocked_count"] == 0 and row["api_blocked_reason_counts"] == {}
        assert row["api_get_count"] == row["api_reload_get_count"] == 0
        assert row["api_query_mismatch_count"] == row["api_reload_query_mismatch_count"] == 0


@pytest.mark.parametrize(("url", "method", "resource_type", "expected"), [
    (ORIGIN + "/api/notices/search?keyword=x&page=0", "GET", "fetch", True),
    (ORIGIN + "/api/notices/search?page=0", "GET", "xhr", True),
    (ORIGIN + "/api/notices/search?thumb=1", "GET", "image", False),
    (ORIGIN + "/api/notices/search?v=2", "GET", "script", False),
    (ORIGIN + "/api/notices/search?v=2", "GET", "stylesheet", False),
    (ORIGIN + "/api/notices/search?page=0", "GET", "document", False),
    (ORIGIN + "/api/notices/search?page=0", "POST", "fetch", False),
    # The exact expected URL is the API GET itself, not a mismatch.
    (API, "GET", "fetch", False),
    (ORIGIN + "/api/notices?page=0", "GET", "fetch", False),
    ("http://127.0.0.1:10/api/notices/search?page=0", "GET", "fetch", False),
    ("http://[::1/api/notices/search?page=0", "GET", "fetch", False),
])
def test_query_mismatch_counts_only_same_path_fetch_or_xhr_gets(
    url, method, resource_type, expected,
) -> None:
    assert _api_query_mismatch_request(API, url, method, resource_type) is expected


def _result(**overrides: object) -> BrowserObservationResult:
    values: dict[str, object] = dict(
        observation_complete=True, render_mode="text", literal_value_visible=False,
        dom_element_created=False, probe_executed=False, reproduced_after_reload=True,
        probe_before_render=None, probe_after_render=None, probe_after_reload=None,
        requests_seen=7, observation_window_ms=1000,
        api_get_count=1, api_reload_get_count=1, api_status=200, api_reload_status=200,
    )
    values.update(overrides)
    return BrowserObservationResult(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(("overrides", "expected"), [
    ({}, []),
    ({"api_blocked_count": 1, "api_blocked_reason_counts": (("query_not_allowed", 1),)},
     [API_SCOPE_BLOCK_REASON]),
    ({"api_blocked_count": 1, "api_blocked_reason_counts": (("path_not_allowed", 1),)},
     [API_SCOPE_BLOCK_REASON]),
    ({"api_blocked_count": 1, "api_blocked_reason_counts": (("browser_get_redirect", 1),)},
     [API_NON_SCOPE_BLOCK_REASON]),
    ({"api_blocked_count": 1,
      "api_blocked_reason_counts": (("browser_get_network_error", 1),)},
     [API_NON_SCOPE_BLOCK_REASON]),
    ({"api_blocked_count": 1, "api_blocked_reason_counts": (("request_limit", 1),)},
     [API_NON_SCOPE_BLOCK_REASON]),
    ({"api_blocked_count": 2, "api_blocked_reason_counts": (
        ("browser_get_redirect", 1), ("other_origin", 1),
    )}, [API_SCOPE_BLOCK_REASON, API_NON_SCOPE_BLOCK_REASON]),
    # A code outside the fixed set is folded to `unrecognized`; it is neither a
    # scope block nor a known redirect/network/limit failure.
    ({"api_blocked_count": 1, "api_blocked_reason_counts": (("tenant_acme", 1),)},
     [API_UNRECOGNIZED_BLOCK_REASON]),
    ({"api_blocked_count": 1, "api_blocked_reason_counts": (("unrecognized", 1),)},
     [API_UNRECOGNIZED_BLOCK_REASON]),
    ({"api_blocked_count": 2, "api_blocked_reason_counts": (
        ("browser_get_redirect", 1), ("Bad Key", 1),
    )}, [API_NON_SCOPE_BLOCK_REASON, API_UNRECOGNIZED_BLOCK_REASON]),
    ({"api_blocked_count": 2, "api_blocked_reason_counts": (
        ("query_not_allowed", 1), ("future_code", 1),
    )}, [API_SCOPE_BLOCK_REASON, API_UNRECOGNIZED_BLOCK_REASON]),
    # A dropped (invalid) count is no evidence of any cause.
    ({"api_blocked_count": 1, "api_blocked_reason_counts": (("future_code", -1),)}, []),
    # A total without reason codes makes no causal claim either way.
    ({"api_blocked_count": 3}, []),
    ({"api_get_count": 0, "api_query_mismatch_count": 1}, [API_LOAD_QUERY_MISMATCH_REASON]),
    ({"api_reload_get_count": 0, "api_reload_query_mismatch_count": 1},
     [API_RELOAD_QUERY_MISMATCH_REASON]),
    ({"api_get_count": 0, "api_query_mismatch_count": 1,
      "api_reload_get_count": 0, "api_reload_query_mismatch_count": 1},
     [API_LOAD_QUERY_MISMATCH_REASON, API_RELOAD_QUERY_MISMATCH_REASON]),
    # Extra same-path GETs beside the one exact match are not the failure.
    ({"api_query_mismatch_count": 2, "api_reload_query_mismatch_count": 2}, []),
    # A reload-phase mismatch never explains a first-load count failure.
    ({"api_get_count": 0, "api_reload_query_mismatch_count": 1}, []),
])
def test_network_reasons_follow_the_recorded_codes_and_phases(overrides, expected) -> None:
    assert _api_spa_network_reasons(_result(**overrides)) == expected


def test_diagnostics_are_counts_booleans_and_fixed_codes_without_paths() -> None:
    result = _result(
        render_mode="text", blocked_requests=3,
        blocked_request_paths=(
            "/tenant-acme-private/assets/app.js", "[redacted-path]",
            "/api/x?token=secret", "/a#frag",
        ),
        blocked_reason_counts=(
            ("query_not_allowed", 2), ("other_origin", 1), ("tenant_acme", 4),
            ("Bad Key", 9), ("neg", -1),
        ),
        blocked_resource_types=(("fetch", 2), ("font", 1), ("/tenant-acme", 1)),
        api_get_count=0, api_status=0, api_blocked_count=2,
        api_blocked_reason_counts=(("query_not_allowed", 2),),
        api_query_mismatch_count=True,  # type: ignore[arg-type]
        api_reload_query_mismatch_count=1,
    )
    row = _api_spa_browser_diagnostics("probe", result, "0" * 64)
    assert "blocked_request_paths" not in row
    assert row["result_valid"] is False and row["network_complete"] is False
    # Unknown keys are folded, never echoed; negative counts are dropped.
    assert row["blocked_reason_counts"] == {
        "query_not_allowed": 2, "other_origin": 1, "unrecognized": 13,
    }
    assert row["blocked_resource_types"] == {"fetch": 2, "font": 1, "unrecognized": 1}
    assert row["blocked_external_count"] == 1
    assert row["api_blocked_count"] == 2
    assert row["api_blocked_reason_counts"] == {"query_not_allowed": 2}
    assert row["api_query_mismatch_count"] is None  # bool is not a count
    assert row["api_reload_query_mismatch_count"] == 1
    assert row["api_body_matches"] is False

    def leaves(value: object) -> list[object]:
        if isinstance(value, dict):
            return [*value.keys(), *(x for v in value.values() for x in leaves(v))]
        if isinstance(value, list):
            return [x for v in value for x in leaves(v)]
        return [value]

    for leaf in leaves(row):
        assert leaf is None or type(leaf) in {bool, int} or (
            isinstance(leaf, str) and re.fullmatch(r"[a-z_]{1,40}", leaf)
        ), leaf
    serialized = json.dumps(row)
    for secret in ("tenant", "acme", "/", "secret", "frag", "Bad Key"):
        assert secret not in serialized, secret
