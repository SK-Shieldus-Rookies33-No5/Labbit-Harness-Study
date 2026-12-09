"""xss_browser.scope_mode: an operator opt-in that run_plan validates and binds to run metadata.

Contract (owner: run_plan loader and xss_browser_metadata): the default is "exact" and leaves
every existing serialization and metadata byte unchanged; only the literal "origin" produces
the xss_scope_mode metadata key that app.py reads; any other value fails loading.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

import base_harness.run_plan as exp
from base_harness.app import _run_xss_browser_configuration, _xss_http_get_scope_check
from base_harness.config import PolicyConfig
from base_harness.tools.builtin.xss.browser_runtime import BrowserObservationResult
from base_harness.types import ObjectiveSpec, ScopeSpec

BROWSER = {
    "enabled": True,
    "repeat_safe_get_confirmed": True,
    "target_urls": ["http://127.0.0.1:9/"],
    "static_paths": ["/assets/app.js"],
    "repeat_safe_query_paths": [{"path": "/api/notices/search", "parameter_names": ["keyword"]}],
    "external_static_origins": [],
}
BASE = {
    "schema_version": "experiment-1",
    "name": "t1",
    "objective": "Audit {base_url}/",
    "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1:9"]},
    "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
    "provider_file": "prov/p.json",
    "output": {"dir": "out"},
    "scan_profiles": ["xss_proof"],
}
EXPERIMENTS = Path(__file__).resolve().parents[1] / "experiments"


def _cfg(tmp_path, browser, name="exp.json"):
    path = tmp_path / name
    path.write_text(json.dumps({**copy.deepcopy(BASE), "xss_browser": browser}), encoding="utf-8")
    return exp.load_experiment(path)


def _observer(_request):
    return BrowserObservationResult(False, "unknown", False, False, False, False,
                                    None, None, None)


def test_default_scope_mode_is_exact_and_is_not_serialized(tmp_path):
    cfg = _cfg(tmp_path, BROWSER)
    assert cfg.xss_browser is not None and cfg.xss_browser.scope_mode == "exact"
    assert cfg.to_dict()["xss_browser"] == BROWSER
    assert "xss_scope_mode" not in exp.xss_browser_metadata(cfg)

    explicit = _cfg(tmp_path, {**BROWSER, "scope_mode": "exact"}, "explicit.json")
    assert explicit.xss_browser == cfg.xss_browser
    assert explicit.to_dict()["xss_browser"] == BROWSER
    assert exp.xss_browser_metadata(explicit) == exp.xss_browser_metadata(cfg)
    assert json.dumps(explicit.to_dict()["xss_browser"]) == json.dumps(
        cfg.to_dict()["xss_browser"]
    )


def test_origin_scope_mode_round_trips_and_adds_exactly_one_metadata_key(tmp_path):
    origin_browser = {**BROWSER, "scope_mode": "origin"}
    cfg = _cfg(tmp_path, origin_browser)
    assert cfg.xss_browser is not None and cfg.xss_browser.scope_mode == "origin"
    assert cfg.to_dict()["xss_browser"] == origin_browser
    reloaded = _cfg(tmp_path, cfg.to_dict()["xss_browser"], "reloaded.json")
    assert reloaded.xss_browser == cfg.xss_browser

    metadata = exp.xss_browser_metadata(cfg)
    assert metadata == {
        **exp.xss_browser_metadata(_cfg(tmp_path, BROWSER, "plain.json")),
        "xss_scope_mode": "origin",
    }


@pytest.mark.parametrize("value", [
    "Origin", "ORIGIN", "host", "site", "*", "", " origin", "origin ", "exact,origin",
    None, True, 1, ["origin"], {"mode": "origin"},
])
def test_invalid_scope_mode_fails_loading(tmp_path, value):
    with pytest.raises(exp.ExperimentError, match=r"\$\.xss_browser\.scope_mode"):
        _cfg(tmp_path, {**BROWSER, "scope_mode": value})


@pytest.mark.parametrize("path", ["/assets/bundle%2fpart", "/assets/..%3Bindex/other"])
def test_origin_mode_rejects_ambiguous_configured_paths(tmp_path, path):
    browser = {**BROWSER, "scope_mode": "origin", "target_urls": ["http://127.0.0.1:9" + path]}
    with pytest.raises(exp.ExperimentError, match=r"xss_browser\.target_urls\[0\]"):
        _cfg(tmp_path, browser)


def test_loaded_scope_mode_reaches_the_run_gates(tmp_path):
    """Loader -> metadata -> app.py: origin widens to the target origin, exact does not."""
    policy = PolicyConfig(allowed_hosts=("127.0.0.1:9",))
    same_origin = ("http://127.0.0.1:9/assets/index-D4f8a1c2.js", "http://127.0.0.1:9/api/accounts")
    outside = (
        "http://127.0.0.1:10/api/accounts", "http://outside.test:9/api/accounts",
        "https://127.0.0.1:9/api/accounts", "http://user:pw@127.0.0.1:9/api/accounts",
        "http://127.0.0.1:9/api/acc\nounts",
    )

    def gates(browser, name):
        cfg = _cfg(tmp_path, browser, name)
        spec = ObjectiveSpec(
            "x", scope=ScopeSpec(allowed_hosts=("127.0.0.1:9",),
                                 target_urls=cfg.xss_browser.target_urls),
            metadata=exp.xss_browser_metadata(cfg),
        )
        configured = _run_xss_browser_configuration(spec, policy, _observer)
        assert configured is not None
        return configured[0], _xss_http_get_scope_check(spec, configured[0])

    browser_policy, check = gates({**BROWSER, "scope_mode": "origin"}, "origin.json")
    assert browser_policy.allowed_hosts == ("127.0.0.1:9",)
    assert browser_policy.allowed_url_paths == ()
    assert all(check(url) for url in same_origin)
    assert not any(check(url) for url in outside)
    assert all(browser_policy.url_scope_error("url", url) is None for url in same_origin)

    exact_policy, exact_check = gates(BROWSER, "exact.json")
    assert exact_policy.allowed_hosts == ("127.0.0.1:9",)
    assert exact_policy.allowed_url_paths == ("/", "/assets/app.js")
    assert not any(exact_check(url) for url in (*same_origin, *outside))
    assert exact_check("http://127.0.0.1:9/assets/app.js")


@pytest.mark.parametrize("name", [
    "bank-full-checklist-basalt-qwen4-intent-lineage.json",
    "bank-full-checklist-gpt-6-2-sol-intent-lineage.json",
])
def test_full_checklist_presets_declare_origin_scope(name):
    """The multi-surface presets share http_request across workers, so they opt in."""
    declared = json.loads((EXPERIMENTS / name).read_text(encoding="utf-8"))["xss_browser"]
    assert declared["scope_mode"] == "origin"
    assert declared["target_urls"] == ["https://bank.ctype.cloud/"]


def test_origin_scope_mode_rejects_a_second_customer_origin(tmp_path):
    """customer_target_urls is a reviewed exception to the single origin; origin mode has none."""
    target = {"base_url": "https://bank.example:8443/",
              "allowed_hosts": ["bank.example:443", "bank.example:8443"]}
    browser = {
        "enabled": True, "repeat_safe_get_confirmed": True,
        "target_urls": ["https://bank.example:8443/console/inquiries"],
        "customer_target_urls": ["https://bank.example/support"],
    }

    def load(block, name):
        path = tmp_path / name
        path.write_text(
            json.dumps({**copy.deepcopy(BASE), "target": target, "xss_browser": block}),
            encoding="utf-8",
        )
        return exp.load_experiment(path)

    exact = load(browser, "exact.json")
    assert exact.xss_browser.customer_target_urls == ("https://bank.example/support",)
    assert "xss_customer_get_targets" in exp.xss_browser_metadata(exact)
    with pytest.raises(exp.ExperimentError, match=r"customer_target_urls.*scope_mode 'origin'"):
        load({**browser, "scope_mode": "origin"}, "origin.json")
    without = {key: value for key, value in browser.items() if key != "customer_target_urls"}
    plain = load({**without, "scope_mode": "origin"}, "plain.json")
    assert plain.xss_browser.scope_mode == "origin"
