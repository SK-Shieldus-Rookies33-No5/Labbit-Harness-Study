"""The XSS campaign continues past a scoped PASS and keeps linked GETs bounded."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import httpx
import pytest

import examples.explore_xss_url as explore
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools as real_default_tools

SEED = "https://site.test/noticelist.php?pageIndex=1&keyword=test"
HTML = (
    '<html><a href="/noticeview.php?board_id=17&pageIndex=1">notice</a>'
    "</html>"
)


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
