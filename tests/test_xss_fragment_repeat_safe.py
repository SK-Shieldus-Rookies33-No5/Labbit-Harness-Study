"""BUG-09: SPA hash-route fragment_query GET URLs under a confirmed repeat-safe origin.

Contract (owner: app._xss_http_get_scope_check, consumed by xss_probe_plan's
linked_repeat_safe_target_check): a "?" inside the URL fragment never reaches the server,
so a DOM fragment_query marker URL such as https://example.test/#/faq?q=MARKER on a
configured target path is admitted once the operator confirmed repeat-safe GETs.
An empty network query ("/?"), another origin, a non-target path with a fragment, a
network query combined with a fragment, and a run without the repeat-safe confirmation
keep failing closed with XSS_GET_SIDE_EFFECT_UNKNOWN.
"""

from __future__ import annotations

import copy
import json
from urllib.parse import parse_qs, urlsplit

import pytest

import base_harness.run_plan as exp
from base_harness.app import _run_xss_browser_configuration, _xss_http_get_scope_check
from base_harness.config import PolicyConfig
from base_harness.planner import PlannerError
from base_harness.tools.builtin.xss.browser_runtime import BrowserObservationResult
from base_harness.tools.builtin.xss.probe_plan import xss_probe_plan_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ObjectiveSpec, ScopeSpec, ToolContext

MARKER = "MARKER_XSS_2468"
ORIGIN = "https://example.test"
FAQ = ORIGIN + "/#/faq?q=" + MARKER
NOTICES = ORIGIN + "/#/notices?q=" + MARKER
BASE = {
    "schema_version": "experiment-1",
    "name": "bug09",
    "objective": "Audit {base_url}/",
    "target": {"base_url": ORIGIN + "/", "allowed_hosts": ["example.test"]},
    "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
    "provider_file": "prov/p.json",
    "output": {"dir": "out"},
    "scan_profiles": ["xss_proof"],
}
BROWSER = {
    "enabled": True,
    "repeat_safe_get_confirmed": True,
    "target_urls": [ORIGIN + "/"],
    "scope_mode": "origin",
}


def _observer(_request):
    return BrowserObservationResult(False, "unknown", False, False, False, False,
                                    None, None, None)


def _load(tmp_path, browser: dict) -> exp.ExperimentConfig:
    path = tmp_path / "exp.json"
    path.write_text(json.dumps({**copy.deepcopy(BASE), "xss_browser": browser}), encoding="utf-8")
    return exp.load_experiment(path)


def _spec(tmp_path, browser: dict = BROWSER) -> ObjectiveSpec:
    cfg = _load(tmp_path, browser)
    assert cfg.xss_browser is not None
    return ObjectiveSpec(
        "x",
        scope=ScopeSpec(allowed_hosts=("example.test",),
                        target_urls=cfg.xss_browser.target_urls),
        metadata=exp.xss_browser_metadata(cfg),
    )


def _check(tmp_path, browser: dict = BROWSER):
    """The same loader -> metadata -> app.py path the run uses to build the XSS GET check."""
    spec = _spec(tmp_path, browser)
    configured = _run_xss_browser_configuration(
        spec, PolicyConfig(allowed_hosts=("example.test",)), _observer,
    )
    assert configured is not None
    return _xss_http_get_scope_check(spec, configured[0])


def _record(url: str, body: str = "<main>FAQ</main>") -> dict:
    return {
        "run_id": "run",
        "transaction_id": "marker_http",
        "request": {"method": "GET", "url": url, "auth_context_id": ""},
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html; charset=utf-8"}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "execution": {"error": None, "timeout": False},
    }


def _plan(record: dict, *, check=None, mode: str = "dom", input_location: str | None = None):
    store = TransactionStore()
    store.add("run", record)
    tool = xss_probe_plan_tool(
        store, linked_repeat_safe_target_check=check, id_factory=lambda: "abcdef0123456789",
    )
    arguments = {"mode": mode, "marker_call_id": "marker_http", "marker": MARKER, "parameter": "q"}
    if input_location is not None:
        arguments["input_location"] = input_location
    output = tool.handler(arguments, ToolContext("run", "plan", frozenset({"marker_http"})))
    assert not output.is_error
    return json.loads(output.content)


@pytest.mark.parametrize("url", [FAQ, NOTICES])
def test_confirmed_origin_admits_hash_route_fragment_query_dom_plan(tmp_path, url):
    """Regression for BUG-09: this planned as XSS_GET_SIDE_EFFECT_UNKNOWN before the fix."""
    check = _check(tmp_path)
    seen: list[str] = []

    def recording(value: str) -> bool:
        seen.append(value)
        return check(value)

    plan = _plan(_record(url), check=recording, input_location="fragment_query")
    assert plan["plan_status"] == "ready", plan
    assert plan["mode"] == "dom"
    assert plan["input"]["location"] == "fragment_query"
    probe = plan["probes"][0]
    planned = probe["request_arguments"]["url"]
    # The network URL is unchanged; only the client-side fragment query carries the probe.
    assert planned.split("#", 1)[0] == url.split("#", 1)[0] == ORIGIN + "/"
    assert parse_qs(urlsplit(planned).fragment.split("?", 1)[1]) == {"q": [probe["value"]]}
    # Both the marker URL and every planned probe URL went through the run's check.
    assert seen[0] == url and planned in seen
    assert all(check(value) for value in seen)


def test_default_dom_location_is_fragment_query_and_is_admitted(tmp_path):
    plan = _plan(_record(FAQ), check=_check(tmp_path))
    assert plan["plan_status"] == "ready"
    assert plan["input"]["location"] == "fragment_query"


SIDE_EFFECT_UNKNOWN = "XSS_GET_SIDE_EFFECT_UNKNOWN"


@pytest.mark.parametrize("url,reason", [
    ("https://other.test/#/faq?q=" + MARKER, SIDE_EFFECT_UNKNOWN),        # another origin
    ("http://example.test/#/faq?q=" + MARKER, SIDE_EFFECT_UNKNOWN),       # another scheme
    ("https://example.test:8443/#/faq?q=" + MARKER, SIDE_EFFECT_UNKNOWN),  # another port
    ("https://example.test/admin#/faq?q=" + MARKER, SIDE_EFFECT_UNKNOWN),  # non-target path
    ("https://example.test/?a=1#/faq?q=" + MARKER, SIDE_EFFECT_UNKNOWN),   # network query too
    ("https://example.test/?#/faq?q=" + MARKER, SIDE_EFFECT_UNKNOWN),      # bare network "?"
    # The planner refuses userinfo before it consults the check.
    ("https://user:pw@example.test/#/faq?q=" + MARKER, "XSS_INVALID_TARGET"),
])
def test_out_of_scope_fragment_query_urls_still_fail_closed(tmp_path, url, reason):
    check = _check(tmp_path)
    assert check(url) is False
    plan = _plan(_record(url), check=check, input_location="fragment_query")
    assert plan["plan_status"] == "REVIEW"
    assert plan["reason_code"] == reason
    assert plan["probes"] == []


def test_empty_network_query_separator_is_still_refused(tmp_path):
    """The fix moves the bare "?" guard to the network part; it does not drop it."""
    check = _check(tmp_path)
    assert check(ORIGIN + "/?") is False
    assert check(ORIGIN + "/") is True
    assert check(ORIGIN + "/#/faq") is True


def test_unconfirmed_repeat_safe_get_cannot_build_the_check_or_plan(tmp_path):
    with pytest.raises(exp.ExperimentError, match=r"repeat_safe_get_confirmed"):
        _load(tmp_path, {**BROWSER, "repeat_safe_get_confirmed": False})

    # Metadata without the confirmation is refused at run configuration time.
    spec = _spec(tmp_path)
    unconfirmed = ObjectiveSpec(
        "x", scope=spec.scope,
        metadata={key: value for key, value in spec.metadata.items()
                  if key != "xss_repeat_safe_get"},
    )
    with pytest.raises(PlannerError, match="repeat-safe"):
        _run_xss_browser_configuration(
            unconfirmed, PolicyConfig(allowed_hosts=("example.test",)), _observer,
        )

    # Without a configured check or operator targets the planner fails closed.
    plan = _plan(_record(FAQ), check=None, input_location="fragment_query")
    assert plan["reason_code"] == "XSS_GET_SIDE_EFFECT_UNKNOWN"
    assert plan["probes"] == []


def test_exact_scope_admits_fragment_query_only_on_a_target_path(tmp_path):
    exact = {key: value for key, value in BROWSER.items() if key != "scope_mode"}
    check = _check(tmp_path, exact)
    assert check(FAQ) is True
    assert check("https://example.test/admin#/faq?q=" + MARKER) is False
    assert check("https://other.test/#/faq?q=" + MARKER) is False
    assert _plan(_record(FAQ), check=check)["plan_status"] == "ready"


@pytest.mark.parametrize("scope_mode", ["exact", "origin"])
@pytest.mark.parametrize("url", [
    "https://example.test:0/",
    "https://example.test:0/#/faq?q=" + MARKER,
])
def test_explicit_port_zero_is_refused_for_a_default_port_target(tmp_path, scope_mode, url):
    """An explicit ":0" is not the omitted default port; both scope modes refuse it."""
    browser = dict(BROWSER, scope_mode=scope_mode)
    if scope_mode == "exact":
        del browser["scope_mode"]
    check = _check(tmp_path, browser)
    # Paired allow case: the same URL with the port omitted or explicit 443 is admitted.
    assert check(url.replace(":0/", "/")) is True
    assert check(url.replace(":0/", ":443/")) is True
    assert check(url) is False
    plan = _plan(_record(url), check=check, input_location="fragment_query")
    assert plan["plan_status"] == "REVIEW"
    assert plan["reason_code"] == SIDE_EFFECT_UNKNOWN
    assert plan["probes"] == []


@pytest.mark.parametrize("scope_mode", ["exact", "origin"])
def test_explicit_port_zero_target_url_is_refused_at_configuration(tmp_path, scope_mode):
    browser = dict(BROWSER, scope_mode=scope_mode)
    if scope_mode == "exact":
        del browser["scope_mode"]
    spec = _spec(tmp_path, browser)
    zero = ObjectiveSpec(
        "x", scope=ScopeSpec(allowed_hosts=("example.test",),
                             target_urls=("https://example.test:0/",)),
        metadata=spec.metadata,
    )
    with pytest.raises(PlannerError, match="invalid target URL"):
        _run_xss_browser_configuration(
            zero, PolicyConfig(allowed_hosts=("example.test",)), _observer,
        )
    # The check built from that spec refuses everything rather than defaulting to 443.
    check = _xss_http_get_scope_check(zero, PolicyConfig(allowed_hosts=("example.test",)))
    assert check(FAQ) is False
    assert check("https://example.test:0/#/faq?q=" + MARKER) is False


def test_query_reflected_and_stored_contracts_are_unchanged(tmp_path):
    check = _check(tmp_path)
    query_url = ORIGIN + "/search?q=" + MARKER
    reflected = _plan(_record(query_url, body="<p>" + MARKER + "</p>"),
                      check=check, mode="reflected")
    assert reflected["plan_status"] == "ready"
    assert reflected["probes"][0]["request_arguments"]["url"].split("?", 1)[0] == (
        ORIGIN + "/search"
    )
    # Reflected mode still refuses a fragment input location.
    assert _plan(_record(FAQ), check=check, mode="reflected",
                 input_location="fragment_query")["reason_code"] == "XSS_INVALID_INPUT_LOCATION"
    # A DOM query plan still refuses a marker URL that also carries a fragment.
    assert _plan(_record(ORIGIN + "/?q=" + MARKER + "#/faq"), check=check,
                 input_location="query")["reason_code"] in {
        "XSS_GET_SIDE_EFFECT_UNKNOWN", "XSS_INPUT_LOCATION_AMBIGUOUS",
    }
    # Stored mode keeps its own exact operator-declared write contract.
    stored = _plan(_record(ORIGIN + "/board"), check=check, mode="stored")
    assert stored["reason_code"] == "XSS_MODE_PLAN_NOT_IMPLEMENTED"
