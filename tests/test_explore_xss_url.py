"""The XSS campaign continues past a scoped PASS and keeps linked GETs bounded."""

from __future__ import annotations

import argparse
import json
from functools import partial
from html import escape
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

import examples.check_xss_url as check_url
import examples.explore_xss_url as explore
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools as real_default_tools
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
)

SEED = "https://site.test/noticelist.php?pageIndex=1&keyword=test"
HTML = (
    '<html><a href="/noticeview.php?board_id=17&pageIndex=1">notice</a>'
    "</html>"
)


@pytest.fixture
def in_process_model_config(monkeypatch: pytest.MonkeyPatch) -> None:
    config = partial(check_url.HarnessConfig, capture_model_exchanges=False)
    monkeypatch.setattr(check_url, "HarnessConfig", config)


def _surface() -> dict:
    def item(url, parameter, source, identifier):
        return {
            "method": "GET",
            "url": url,
            "parameter": parameter,
            "location": "query",
            "observed_in": [source],
            "requires_approval": False,
            "candidate_id": identifier,
            "evidence_call_ids": ["seed"],
        }

    return {
        "source_kind": "same_run_saved_http",
        "input_call_ids": ["seed"],
        "analysis_status": "completed",
        "candidates": [
            item("https://site.test/noticelist.php", "pageIndex", "request", "p"),
            item("https://site.test/noticelist.php", "keyword", "request", "k"),
            item("https://site.test/noticeview.php", "board_id", "html_link", "b"),
        ],
    }


def test_seed_capture_uses_harness_http_and_surface_map(tmp_path: Path, monkeypatch) -> None:
    seen: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, text=HTML, headers={"Content-Type": "text/html"})

    def offline_tools(*args, **kwargs):
        return real_default_tools(*args, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(explore, "default_tools", offline_tools)
    html, surface, artifacts = explore._seed_capture(
        SEED,
        run_dir=tmp_path / "seed",
        auth_store=None,
        auth_context_id="",
    )
    assert seen == [SEED]
    assert html == HTML
    assert surface["source_kind"] == "same_run_saved_http"
    assert any(
        item["url"] == "https://site.test/noticeview.php"
        and item["parameter"] == "board_id"
        for item in surface["candidates"]
    )
    assert Path(artifacts["transactions"]).exists()


def test_campaign_continues_after_pass_and_review(tmp_path: Path, monkeypatch, capsys) -> None:
    checked = []

    monkeypatch.setattr(
        explore, "_seed_capture",
        lambda *args, **kwargs: (HTML, _surface(), {"events": "seed.jsonl"}),
    )

    def check(args, *, candidate, **kwargs):
        checked.append(candidate["parameter"])
        verdict = {"keyword": "PASS", "pageIndex": "REVIEW", "board_id": "FAIL"}[
            candidate["parameter"]
        ]
        return {
            "target": candidate["url"].split("?", 1)[0],
            "parameter": candidate["parameter"],
            "verdict": verdict,
            "stop_reason": "completed",
        }

    monkeypatch.setattr(explore, "_check_candidate", check)
    status = explore.main(
        [
            "--seed-url", SEED,
            "--parameter", "keyword",
            "--allow-linked-path", "/noticeview.php",
            "--repeat-safe",
            "--out-dir", str(tmp_path),
        ]
    )
    output = json.loads(capsys.readouterr().out)
    assert status == 0
    assert checked == ["keyword", "pageIndex", "board_id"]
    assert output["candidate_verdict"] == output["campaign_verdict"] == "FAIL"
    assert output["service_coverage_complete"] is False


def test_proxy_captured_session_is_shared_by_seed_and_candidate(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    secret = "0123456789abcdef0123456789abcdef"
    seen: list[str] = []

    def capture(target, auth_store, context_id, *, expected_marker, timeout_s, on_ready):
        assert target == SEED
        assert expected_marker == "authenticated page"
        assert timeout_s == 15
        auth_store.register(
            context_id,
            origin="https://site.test",
            headers={"Cookie": f"PHPSESSID={secret}"},
        )

    def seed_capture(url, *, auth_store, auth_context_id, **kwargs):
        seen.append(auth_store.inject(auth_context_id, url, {})["Cookie"])
        return HTML, _surface(), {"events": "seed.jsonl"}

    def check(args, *, candidate, auth_store, auth_context_id, **kwargs):
        seen.append(auth_store.inject(auth_context_id, candidate["url"], {})["Cookie"])
        return {
            "target": candidate["url"].split("?", 1)[0],
            "verdict": "REVIEW",
            "stop_reason": "completed",
        }

    monkeypatch.setattr(explore, "capture_phpsessid_via_proxy", capture)
    monkeypatch.setattr(explore, "_seed_capture", seed_capture)
    monkeypatch.setattr(explore, "_check_candidate", check)
    assert explore.main(
        [
            "--seed-url", SEED, "--parameter", "keyword", "--repeat-safe",
            "--capture-phpsessid-proxy", "--capture-timeout", "15",
            "--capture-auth-marker", "authenticated page",
            "--max-candidates", "1", "--out-dir", str(tmp_path),
        ]
    ) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["auth_mode"] == "proxy_captured_phpsessid"
    assert seen == [f"PHPSESSID={secret}", f"PHPSESSID={secret}"]
    assert secret not in json.dumps(summary)


def test_preloaded_browser_session_reaches_seed_and_candidate(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    secret = "0123456789abcdef0123456789abcdef"
    auth_store = AuthContextStore()
    auth_store.register(
        "operator-session", origin="https://site.test",
        headers={"Cookie": f"PHPSESSID={secret}"},
    )
    seen: list[str] = []

    def seed_capture(url, *, auth_store, auth_context_id, **kwargs):
        seen.append(auth_store.inject(auth_context_id, url, {})["Cookie"])
        return HTML, _surface(), {"events": "seed.jsonl"}

    def check(args, *, candidate, auth_store, auth_context_id, **kwargs):
        seen.append(auth_store.inject(auth_context_id, candidate["url"], {})["Cookie"])
        return {
            "target": candidate["url"].split("?", 1)[0],
            "verdict": "REVIEW",
            "stop_reason": "completed",
        }

    monkeypatch.setattr(explore, "_seed_capture", seed_capture)
    monkeypatch.setattr(explore, "_check_candidate", check)
    assert explore.main(
        [
            "--seed-url", SEED, "--parameter", "keyword", "--repeat-safe",
            "--max-candidates", "1", "--out-dir", str(tmp_path),
        ],
        preloaded_auth_store=auth_store,
        preloaded_auth_context_id="operator-session",
    ) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["auth_mode"] == "browser_proxy_captured_phpsessid"
    assert seen == [f"PHPSESSID={secret}", f"PHPSESSID={secret}"]
    assert secret not in json.dumps(summary)


def test_candidate_budget_reserves_approved_detail_link() -> None:
    selected, limited = explore._campaign_candidates(
        seed_url=SEED,
        seed_html=HTML,
        surface=_surface(),
        preferred="keyword",
        linked_paths=("/noticeview.php",),
        limit=2,
    )
    assert [item["parameter"] for item in selected] == ["keyword", "board_id"]
    assert limited is True


@pytest.mark.parametrize(
    ("parameter", "preserve_seed_parameter", "expected_prefix"),
    [
        ("keyword", None, ""),
        ("keyword", "keyword", "test"),
        ("board_id", None, "17"),
    ],
)
def test_only_linked_record_keys_or_explicit_seed_values_are_preserved(
    tmp_path: Path,
    monkeypatch,
    parameter: str,
    preserve_seed_parameter: str | None,
    expected_prefix: str,
) -> None:
    candidates, _ = explore._campaign_candidates(
        seed_url=SEED,
        seed_html=HTML,
        surface=_surface(),
        preferred="keyword",
        linked_paths=("/noticeview.php",),
        limit=2,
    )
    candidate = next(item for item in candidates if item["parameter"] == parameter)
    prefixes: list[str] = []

    def run_attempt(
        _args, *, marker_prefix: str, browser_query_paths: tuple[str, ...], **_kwargs
    ):
        prefixes.append(marker_prefix)
        assert browser_query_paths == ()
        return {
            "verdict": "REVIEW",
            "reason_code": "XSS_EVIDENCE_INCOMPLETE",
            "missing_evidence": [],
            "stop_reason": "completed",
            "browser_error": None,
            "artifacts": {},
        }

    monkeypatch.setattr(explore, "_run_attempt", run_attempt)
    args = argparse.Namespace(
        browser_asset_paths_file=None,
        browser_asset_path=[],
        browser_repeat_safe_read_path=[],
        browser_versioned_font_path=[],
        browser_external_static_origin=[],
        auto_static_recovery=False,
        characterize_impact=False,
        impact_max_cases=3,
        max_probes=1,
        preserve_seed_parameter=preserve_seed_parameter,
    )
    explore._check_candidate(
        args,
        candidate=candidate,
        campaign_dir=tmp_path,
        index=1,
        auth_store=None,
        auth_context_id="",
    )
    assert prefixes == [expected_prefix]


def test_deep_phase_reuses_screen_assets_without_duplicate_limit_error(
    tmp_path: Path, monkeypatch
) -> None:
    candidate = explore._campaign_candidates(
        seed_url=SEED, seed_html=HTML, surface=_surface(),
        preferred="keyword", linked_paths=(), limit=1,
    )[0][0]
    base_assets = [f"/static/asset-{index}.css" for index in range(40)]
    recovered = "/static/recovered.woff2"
    observed: list[tuple[str, ...]] = []

    def run_attempt(_args, *, browser_asset_paths, **_kwargs):
        observed.append(browser_asset_paths)
        return {
            "verdict": "PASS", "reason_code": "XSS_BROWSER_SAFE_RENDER",
            "missing_evidence": [], "stop_reason": "completed",
            "browser_error": None, "artifacts": {},
        }

    monkeypatch.setattr(explore, "_run_attempt", run_attempt)
    args = argparse.Namespace(
        browser_asset_paths_file=None, browser_asset_path=base_assets,
        browser_repeat_safe_read_path=[], browser_versioned_font_path=[],
        browser_external_static_origin=[], auto_static_recovery=True,
        characterize_impact=False, impact_max_cases=3, max_probes=2,
        preserve_seed_parameter=None,
    )
    result = explore._check_candidate(
        args, candidate=candidate, campaign_dir=tmp_path, index=1,
        auth_store=None, auth_context_id="", phase="deep",
        initial_browser_assets=(*base_assets, recovered),
    )
    assert result["verdict"] == "PASS"
    assert observed == [(*base_assets, recovered)]
    assert result["browser_asset_paths"] == [*base_assets, recovered]


def test_deep_phase_overfull_distinct_asset_scope_returns_review(
    tmp_path: Path, monkeypatch
) -> None:
    candidate = explore._campaign_candidates(
        seed_url=SEED, seed_html=HTML, surface=_surface(),
        preferred="keyword", linked_paths=(), limit=1,
    )[0][0]
    monkeypatch.setattr(
        explore, "_run_attempt",
        lambda *_args, **_kwargs: pytest.fail("overfull scope must not run Harness"),
    )
    base_assets = [f"/static/base-{index}.css" for index in range(40)]
    screen_assets = tuple(f"/static/screen-{index}.css" for index in range(40))
    args = argparse.Namespace(
        browser_asset_paths_file=None, browser_asset_path=base_assets,
        browser_repeat_safe_read_path=[], browser_versioned_font_path=[],
        browser_external_static_origin=[], auto_static_recovery=True,
        characterize_impact=False, impact_max_cases=3, max_probes=2,
        preserve_seed_parameter=None,
    )
    deep = explore._check_candidate(
        args, candidate=candidate, campaign_dir=tmp_path, index=1,
        auth_store=None, auth_context_id="", phase="deep",
        initial_browser_assets=screen_assets,
    )
    assert deep["verdict"] == "REVIEW"
    assert deep["reason_code"] == "XSS_BROWSER_ASSET_SCOPE_LIMIT"
    assert deep["probe_requests_used"] == deep["network_requests_used"] == 0
    screen = {
        "verdict": "PASS", "reason_code": "XSS_BROWSER_SAFE_RENDER",
        "attempted_template_ids": ["first"], "available_template_count": 2,
        "probe_requests_used": 1, "network_requests_used": 6,
        "attempt_history": [], "probe_attempts": [], "artifacts": {"summary": "screen.json"},
    }
    merged = explore._merge_candidate_phases(screen, deep, requested_probes=2)
    assert merged["verdict"] == "REVIEW"
    assert [phase["reason_code"] for phase in merged["phase_history"]] == [
        "XSS_BROWSER_SAFE_RENDER", "XSS_BROWSER_ASSET_SCOPE_LIMIT",
    ]
    assert merged["phase_history"][0]["artifacts"] == [{"summary": "screen.json"}]


def test_confirmed_candidate_keeps_opt_in_impact_results(
    tmp_path: Path, monkeypatch
) -> None:
    candidate = explore._campaign_candidates(
        seed_url=SEED,
        seed_html=HTML,
        surface=_surface(),
        preferred="keyword",
        linked_paths=(),
        limit=1,
    )[0][0]
    observed: list[tuple[bool, int]] = []

    def run_attempt(args, **_kwargs):
        observed.append((args.characterize_impact, args.impact_max_cases))
        return {
            "verdict": "FAIL",
            "reason_code": "XSS_BROWSER_EXECUTION",
            "missing_evidence": [],
            "stop_reason": "completed",
            "browser_error": None,
            "artifacts": {},
            "impact_characterization": {
                "assessment": "bounded_browser_capabilities",
                "cases": [{"case_id": "dom_read", "status": "OBSERVED"}],
            },
        }

    monkeypatch.setattr(explore, "_run_attempt", run_attempt)
    args = argparse.Namespace(
        browser_asset_paths_file=None,
        browser_asset_path=[],
        browser_repeat_safe_read_path=[],
        browser_versioned_font_path=[],
        browser_external_static_origin=[],
        auto_static_recovery=False,
        characterize_impact=True,
        impact_max_cases=4,
        max_probes=3,
        preserve_seed_parameter=None,
    )
    result = explore._check_candidate(
        args, candidate=candidate, campaign_dir=tmp_path, index=1,
        auth_store=None, auth_context_id="",
    )
    assert observed == [(True, 4)]
    assert result["impact_characterization"]["cases"][0]["status"] == "OBSERVED"


@pytest.mark.parametrize(
    ("seed_url", "parameter"),
    [(SEED, "missing"), ("https://site.test/noticelist.php?keyword=", "keyword")],
)
def test_preserved_seed_parameter_must_have_a_simple_nonempty_value(
    tmp_path: Path, seed_url: str, parameter: str
) -> None:
    with pytest.raises(SystemExit) as exc:
        explore.main(
            [
                "--seed-url", seed_url,
                "--preserve-seed-parameter", parameter,
                "--repeat-safe",
                "--out-dir", str(tmp_path),
            ]
        )
    assert exc.value.code == 2


def test_all_candidate_passes_do_not_claim_whole_service_safe(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(
        explore, "_seed_capture",
        lambda *args, **kwargs: (HTML, _surface(), {"events": "seed.jsonl"}),
    )
    monkeypatch.setattr(
        explore,
        "_check_candidate",
        lambda args, *, candidate, **kwargs: {
            "verdict": "PASS",
            "stop_reason": "completed",
            "parameter": candidate["parameter"],
        },
    )
    status = explore.main(
        [
            "--seed-url", SEED,
            "--allow-linked-path", "/noticeview.php",
            "--repeat-safe",
            "--out-dir", str(tmp_path),
        ]
    )
    output = json.loads(capsys.readouterr().out)
    assert status == 0
    assert output["candidate_verdict"] == "PASS"
    assert output["campaign_verdict"] == "REVIEW"


def test_probe_budget_limits_later_candidates_and_reports_unfinished_scope(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(
        explore, "_seed_capture",
        lambda *args, **kwargs: (HTML, _surface(), {"events": "seed.jsonl"}),
    )
    allowed: list[tuple[str, int, int]] = []

    def check(args, *, candidate, probe_request_limit, deadline_monotonic, **kwargs):
        del kwargs
        assert deadline_monotonic > 0
        cap = min(args.max_probes, probe_request_limit)
        allowed.append((candidate["parameter"], probe_request_limit, cap))
        return {
            "verdict": "PASS",
            "reason_code": "XSS_BROWSER_SAFE_RENDER",
            "stop_reason": "completed",
            "probe_requests_used": cap,
            "attempted_template_ids": [candidate["parameter"]],
            "available_template_count": 2,
            "budget_exhausted": False,
            "budget_stop_reason": None,
        }

    monkeypatch.setattr(explore, "_check_candidate", check)
    status = explore.main([
        "--seed-url", SEED, "--parameter", "keyword",
        "--allow-linked-path", "/noticeview.php", "--repeat-safe",
        "--max-probes", "2", "--probe-request-budget", "3",
        "--out-dir", str(tmp_path),
    ])
    summary = json.loads(capsys.readouterr().out)
    assert status == 1
    assert allowed == [
        ("keyword", 1, 1),
        ("pageIndex", 1, 1),
        ("board_id", 1, 1),
    ]
    assert summary["probe_requests_used"] == 3
    assert summary["tested_candidates"] == 3
    assert summary["untested_candidates"] == []
    assert summary["candidate_verdict"] == "REVIEW"
    assert summary["budget_exhausted"] is True
    assert summary["budget_stop_reason"] == "probe_request_budget"


def test_expanded_budget_reserves_one_probe_for_linked_detail(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(
        explore, "_seed_capture",
        lambda *args, **kwargs: (HTML, _surface(), {"events": "seed.jsonl"}),
    )
    allocated: list[tuple[str, int]] = []

    def check(args, *, candidate, probe_request_limit, **kwargs):
        skipped = kwargs.get("skip_template_ids", ())
        count = min(args.max_probes - len(skipped), probe_request_limit)
        allocated.append((candidate["parameter"], count))
        remaining = count < args.max_probes - len(skipped)
        reason = (
            "XSS_BROWSER_EXECUTION" if candidate["parameter"] == "board_id"
            else "XSS_EVIDENCE_INCOMPLETE"
        )
        return {
            "verdict": "FAIL" if candidate["parameter"] == "board_id" else "REVIEW",
            "reason_code": reason,
            "stop_reason": "completed",
            "probe_requests_used": count,
            "attempted_template_ids": (
                [candidate["parameter"]] if not skipped else
                [f"{candidate['parameter']}-{index}" for index in range(count)]
            ),
            "available_template_count": explore.MAX_EXPANDED_PROBES,
            "budget_exhausted": remaining,
            "budget_stop_reason": "probe_request_budget" if remaining else None,
        }

    monkeypatch.setattr(explore, "_check_candidate", check)
    assert explore.main([
        "--seed-url", SEED, "--parameter", "keyword",
        "--allow-linked-path", "/noticeview.php", "--repeat-safe",
        "--payload-portfolio", "expanded", "--max-probes", "all",
        "--probe-request-budget", "64", "--out-dir", str(tmp_path),
    ]) == 1
    summary = json.loads(capsys.readouterr().out)
    assert allocated == [
        ("keyword", 1),
        ("pageIndex", 1),
        ("board_id", 1),
        ("keyword", explore.MAX_EXPANDED_PROBES - 1),
        ("pageIndex", 64 - 3 - (explore.MAX_EXPANDED_PROBES - 1)),
    ]
    assert summary["untested_candidates"] == []
    assert summary["candidate_verdict"] == "FAIL"


def test_expanded_all_uses_catalog_size_without_candidate_product_rejection(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(
        explore, "_seed_capture",
        lambda *args, **kwargs: (HTML, _surface(), {"events": "seed.jsonl"}),
    )
    seen: list[tuple[int, tuple[str, ...]]] = []

    def check(args, **kwargs):
        skipped = kwargs.get("skip_template_ids", ())
        seen.append((args.max_probes, skipped))
        attempted = ["first"] if not skipped else [
            f"deep-{index}" for index in range(explore.MAX_EXPANDED_PROBES - 1)
        ]
        return {
            "verdict": "PASS", "reason_code": "XSS_BROWSER_SAFE_RENDER",
            "stop_reason": "completed", "probe_requests_used": len(attempted),
            "attempted_template_ids": attempted,
            "available_template_count": explore.MAX_EXPANDED_PROBES,
        }

    monkeypatch.setattr(explore, "_check_candidate", check)
    assert explore.main([
        "--seed-url", SEED, "--repeat-safe", "--max-candidates", "1",
        "--payload-portfolio", "expanded", "--max-probes", "all",
        "--out-dir", str(tmp_path),
    ]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert seen == [(1, ()), (explore.MAX_EXPANDED_PROBES, ("first",))]
    assert summary["probe_request_budget"] == 64
    assert summary["probe_requests_used"] == explore.MAX_EXPANDED_PROBES
    assert summary["candidates"][0]["verdict"] == "PASS"
    assert summary["candidates"][0]["coverage_complete"] is True


@pytest.mark.usefixtures("in_process_model_config")
def test_real_harness_breadth_then_depth_skips_first_template(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(
        explore, "_seed_capture",
        lambda *args, **kwargs: (HTML, _surface(), {"events": "seed.jsonl"}),
    )
    sent_probe_values: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        value = parse_qs(urlsplit(str(request.url)).query)["keyword"][0]
        if "__xss_probe_" in value:
            sent_probe_values.append(value)
        return httpx.Response(
            200, text=f"<html><body>{escape(value)}</body></html>",
            headers={"content-type": "text/html"},
        )

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        probe = "__xss_probe_" in request.display_url
        return BrowserObservationResult(
            observation_complete=True,
            render_mode="text" if probe else "undetermined",
            literal_value_visible=probe, dom_element_created=False,
            probe_executed=False, reproduced_after_reload=True,
            probe_before_render=None, probe_after_render=None,
            probe_after_reload=None, requests_seen=2,
            observation_window_ms=1000,
        )

    def offline_tools(store, limits, **kwargs):
        return real_default_tools(
            store, limits, transport=httpx.MockTransport(respond), **kwargs
        )

    monkeypatch.setattr(check_url, "default_tools", offline_tools)
    monkeypatch.setattr(check_url, "_bounded_browser", observer)
    assert explore.main([
        "--seed-url", SEED, "--parameter", "keyword", "--repeat-safe",
        "--max-candidates", "1", "--max-probes", "3",
        "--network-request-budget", "32", "--out-dir", str(tmp_path),
    ]) == 0
    summary = json.loads(capsys.readouterr().out)
    item = summary["candidates"][0]
    assert [phase["phase"] for phase in item["phase_history"]] == ["screen", "deep"]
    assert len(item["attempted_template_ids"]) == 3
    assert len(set(item["attempted_template_ids"])) == 3
    assert len(sent_probe_values) == 3
    assert item["probe_requests_used"] == 3
    assert item["verdict"] == "PASS"


def test_shared_network_budget_counts_seed_and_stops_before_next_candidate(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    checked: list[str] = []

    def seed_capture(*args, network_budget, **kwargs):
        del args, kwargs
        assert network_budget.reserve("http_tool")
        return HTML, _surface(), {"events": "seed.jsonl"}

    def check(args, *, candidate, network_budget, **kwargs):
        del args, kwargs
        checked.append(candidate["parameter"])
        assert network_budget.reserve("http_tool")
        assert network_budget.reserve("browser")
        assert network_budget.reserve("browser")
        return {
            "target": candidate["url"].split("?", 1)[0],
            "parameter": candidate["parameter"],
            "verdict": "PASS", "reason_code": "XSS_BROWSER_SAFE_RENDER",
            "stop_reason": "completed", "probe_requests_used": 1,
            "network_requests_used": 3,
            "attempted_template_ids": ["first"],
            "available_template_count": 2,
            "budget_exhausted": False, "budget_stop_reason": None,
        }

    monkeypatch.setattr(explore, "_seed_capture", seed_capture)
    monkeypatch.setattr(explore, "_check_candidate", check)
    assert explore.main([
        "--seed-url", SEED, "--parameter", "keyword", "--repeat-safe",
        "--max-probes", "2", "--network-request-budget", "4",
        "--out-dir", str(tmp_path),
    ]) == 1
    summary = json.loads(capsys.readouterr().out)
    assert checked == ["keyword"]
    assert summary["network_requests_used"] == 4
    assert summary["network_requests_by_source"] == {"http_tool": 2, "browser": 2}
    assert summary["untested_candidates"][0]["parameter"] == "pageIndex"
    assert summary["untested_candidates"][0]["budget_stop_reason"] == "network_request_budget"
    assert summary["candidates"][0]["verdict"] == "REVIEW"


def test_exact_network_budget_after_complete_candidate_keeps_pass(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    def seed_capture(*args, network_budget, **kwargs):
        del args, kwargs
        assert network_budget.reserve("http_tool")
        return HTML, _surface(), {"events": "seed.jsonl"}

    def check(args, *, network_budget, **kwargs):
        del args, kwargs
        assert network_budget.reserve("http_tool")
        assert network_budget.reserve("browser")
        return {
            "verdict": "PASS", "reason_code": "XSS_BROWSER_SAFE_RENDER",
            "stop_reason": "completed", "probe_requests_used": 1,
            "network_requests_used": 2,
            "attempted_template_ids": ["first"],
            "available_template_count": 1,
            "budget_exhausted": False, "budget_stop_reason": None,
        }

    monkeypatch.setattr(explore, "_seed_capture", seed_capture)
    monkeypatch.setattr(explore, "_check_candidate", check)
    assert explore.main([
        "--seed-url", SEED, "--repeat-safe", "--max-candidates", "1",
        "--network-request-budget", "3", "--out-dir", str(tmp_path),
    ]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["network_requests_used"] == 3
    assert summary["budget_exhausted"] is False
    assert summary["candidates"][0]["verdict"] == "PASS"


def test_time_budget_prevents_candidate_run_and_lists_untested(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(
        explore, "_seed_capture",
        lambda *args, **kwargs: (HTML, _surface(), {"events": "seed.jsonl"}),
    )
    ticks = iter([0, 601, 601, 601, 601])
    monkeypatch.setattr(
        explore, "time", SimpleNamespace(monotonic=lambda: next(ticks, 601))
    )
    monkeypatch.setattr(
        explore, "_check_candidate",
        lambda *args, **kwargs: pytest.fail("expired campaign must not run a candidate"),
    )
    assert explore.main([
        "--seed-url", SEED, "--repeat-safe", "--time-budget-seconds", "600",
        "--out-dir", str(tmp_path),
    ]) == 1
    summary = json.loads(capsys.readouterr().out)
    assert summary["tested_candidates"] == 0
    assert len(summary["untested_candidates"]) == 2
    assert summary["budget_stop_reason"] == "time_budget"


def test_probe_http_count_includes_error_call_but_excludes_planner() -> None:
    assert explore._probe_http_count({
        "tool_statuses": {
            "baseline": "ok", "marker": "ok", "plan": "ok",
            "probe": "ok", "probe_2": "error", "probe_plan": "ok",
            "browser": "ok", "verify": "ok",
        }
    }) == 2


def test_candidate_with_fewer_applicable_probes_keeps_finished_verdict(
    tmp_path: Path, monkeypatch
) -> None:
    """A script-string context can finish its three probes below the global catalog cap."""
    candidate = explore._campaign_candidates(
        seed_url=SEED,
        seed_html=HTML,
        surface=_surface(),
        preferred="keyword",
        linked_paths=(),
        limit=1,
    )[0][0]

    def run_attempt(args, **_kwargs):
        assert args.max_probes == 3
        assert args.requested_max_probes == explore.MAX_EXPANDED_PROBES
        return {
            "verdict": "PASS",
            "reason_code": "XSS_BROWSER_SAFE_RENDER",
            "missing_evidence": [],
            "stop_reason": "completed",
            "browser_error": None,
            "artifacts": {},
            "probe_request_count": 3,
            "probe_plan": {"available_template_count": 3, "coverage_complete": True},
            "budget_exhausted": False,
        }

    monkeypatch.setattr(explore, "_run_attempt", run_attempt)
    args = argparse.Namespace(
        browser_asset_paths_file=None,
        browser_asset_path=[],
        browser_repeat_safe_read_path=[],
        browser_versioned_font_path=[],
        browser_external_static_origin=[],
        auto_static_recovery=False,
        characterize_impact=False,
        impact_max_cases=3,
        max_probes=explore.MAX_EXPANDED_PROBES,
        preserve_seed_parameter=None,
    )
    result = explore._check_candidate(
        args, candidate=candidate, campaign_dir=tmp_path, index=1,
        auth_store=None, auth_context_id="", probe_request_limit=3,
    )
    assert result["verdict"] == "PASS"
    assert result["budget_exhausted"] is False
