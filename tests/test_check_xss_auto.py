"""The URL-only CLI gates repeated GETs and passes captured auth into exploration."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import examples.check_xss_auto as auto


def test_url_only_cli_captures_session_then_runs_bounded_exploration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = "https://site.test/search?pageIndex=1&keyword=test"
    secret = "0123456789abcdef0123456789abcdef"
    seen: list[tuple[str, object]] = []
    monkeypatch.setattr(auto.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")

    def capture(url, store, context_id):
        assert url == target
        store.register(
            context_id, origin="https://site.test",
            headers={"Cookie": f"PHPSESSID={secret}"},
        )
        seen.append(("capture", store))

    def explore(argv, *, preloaded_auth_store, preloaded_auth_context_id):
        assert argv[:3] == ["--seed-url", target, "--repeat-safe"]
        assert "--auto-static-recovery" in argv
        assert preloaded_auth_context_id == "operator-session"
        assert preloaded_auth_store.inject(
            preloaded_auth_context_id, target, {}
        )["Cookie"] == f"PHPSESSID={secret}"
        seen.append(("explore", preloaded_auth_store))
        return 0

    monkeypatch.setattr(auto, "capture_phpsessid_with_browser", capture)
    monkeypatch.setattr(auto, "explore_main", explore)
    assert auto.main([target]) == 0
    assert [item[0] for item in seen] == ["capture", "explore"]
    assert not seen[0][1].exists("operator-session")


def test_url_only_cli_rejects_state_changing_get_before_capture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(auto.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    monkeypatch.setattr(
        auto, "capture_phpsessid_with_browser",
        lambda *_args: pytest.fail("must not capture before repeat-safe confirmation"),
    )
    with pytest.raises(SystemExit) as error:
        auto.main(["https://site.test/memo?memo=hello"])
    assert error.value.code == 2


def test_url_only_cli_rejects_invalid_query_before_browser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(auto.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(
        auto, "capture_phpsessid_with_browser",
        lambda *_args: pytest.fail("invalid URL must not launch browser"),
    )
    with pytest.raises(SystemExit) as error:
        auto.main(["https://site.test/search?token=abc"])
    assert error.value.code == 2


def test_expanded_portfolio_budget_is_checked_before_browser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        auto, "capture_phpsessid_with_browser",
        lambda *_args: pytest.fail("oversized portfolio must not launch browser"),
    )
    with pytest.raises(SystemExit) as error:
        auto.main([
            "https://site.test/search?keyword=test",
            "--payload-portfolio", "expanded",
            "--max-probes", "16",
        ])
    assert error.value.code == 2


def test_url_only_cli_forwards_reviewed_browser_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = "https://site.test/search?keyword=test"
    manifest = "work/approved-browser-assets.txt"
    monkeypatch.setattr(auto.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    monkeypatch.setattr(auto, "_browser_asset_manifest", lambda _path: ["/static/app.js"])

    def capture(_url, store, context_id):
        store.register(
            context_id,
            origin="https://site.test",
            headers={"Cookie": "PHPSESSID=example"},
        )

    def explore(argv, *, preloaded_auth_store, preloaded_auth_context_id):
        assert preloaded_auth_store.exists(preloaded_auth_context_id)
        assert argv.count("--allow-linked-path") == 1
        assert argv[argv.index("--allow-linked-path") + 1] == "/details"
        assert argv[argv.index("--browser-asset-paths-file") + 1] == manifest
        assert argv[argv.index("--browser-repeat-safe-read-path") + 1] == "/api/status"
        assert argv[argv.index("--browser-versioned-font-path") + 1] == "/static/font.woff2?v=4.7.0"
        assert argv[argv.index("--browser-external-static-origin") + 1] == "https://fonts.test"
        assert argv[argv.index("--impact-max-cases") + 1] == "5"
        assert "--characterize-impact" in argv
        assert argv[argv.index("--max-candidates") + 1] == "4"
        assert argv[argv.index("--max-probes") + 1] == "16"
        assert argv[argv.index("--payload-portfolio") + 1] == "expanded"
        assert "--canary-cookie-transfer" in argv
        return 0

    monkeypatch.setattr(auto, "capture_phpsessid_with_browser", capture)
    monkeypatch.setattr(auto, "explore_main", explore)
    assert auto.main([
        target,
        "--max-candidates", "4",
        "--allow-linked-path", "/details",
        "--browser-asset-paths-file", manifest,
        "--browser-asset-path", "/static/font.woff2",
        "--browser-repeat-safe-read-path", "/api/status",
        "--browser-versioned-font-path", "/static/font.woff2?v=4.7.0",
        "--browser-external-static-origin", "https://fonts.test",
        "--characterize-impact", "--impact-max-cases", "5",
        "--max-probes", "16", "--payload-portfolio", "expanded",
        "--canary-cookie-transfer",
    ]) == 0


def test_url_only_cli_rejects_invalid_browser_scope_before_capture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(auto.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(
        auto, "capture_phpsessid_with_browser",
        lambda *_args: pytest.fail("invalid browser scope must not launch browser"),
    )
    with pytest.raises(SystemExit) as error:
        auto.main([
            "https://site.test/search?keyword=test",
            "--browser-asset-path", "/logout",
        ])
    assert error.value.code == 2
