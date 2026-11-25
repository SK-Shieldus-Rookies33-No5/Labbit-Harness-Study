"""Scan a query URL after an interactive, proxy-captured PHP browser login.

Only the full URL is required on the command line. The operator confirms that
repeated GETs are safe, logs in using a dedicated browser, and presses Enter.
The remaining proxy capture and bounded XSS candidate checks run automatically.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from base_harness.browser_proxy_session import capture_phpsessid_with_browser
from base_harness.proxy_cookie_auth import ProxyCookieCaptureError
from base_harness.redaction import is_sensitive_name, mask_text
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.xss.linked_candidates import select_linked_get_candidates
from base_harness.tools.builtin.xss.payload_portfolio import MAX_EXPANDED_PROBES

if __package__:
    from .check_xss_url import (
        _browser_asset_manifest,
        _browser_asset_paths,
        _browser_external_static_origins,
        _browser_repeat_safe_read_paths,
        _browser_versioned_font_paths,
        _target,
    )
    from .explore_xss_url import main as explore_main
else:
    from check_xss_url import (
        _browser_asset_manifest,
        _browser_asset_paths,
        _browser_external_static_origins,
        _browser_repeat_safe_read_paths,
        _browser_versioned_font_paths,
        _target,
    )
    from explore_xss_url import main as explore_main

_PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,79}\Z")
_SIMPLE_VALUE = re.compile(r"[A-Za-z0-9_-]{0,32}\Z")


def _validate_seed_url(url: str) -> list[str]:
    parts = urlsplit(url)
    if parts.fragment or not parts.query or len(parts.query) > 1024:
        raise ValueError("provide a full HTTP(S) URL with a query and no fragment")
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    names = [name for name, _ in pairs]
    if (
        not names
        or len(names) > 12
        or len(set(names)) != len(names)
        or any(
            _PARAMETER.fullmatch(name) is None
            or is_sensitive_name(name)
            or _SIMPLE_VALUE.fullmatch(value) is None
            or mask_text(value) != value
            for name, value in pairs
        )
    ):
        raise ValueError("query needs at most 12 distinct, simple non-secret inputs")
    _target(url, names[0])
    return names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="Full approved HTTP(S) GET URL with query parameters")
    parser.add_argument(
        "--max-candidates", type=int, choices=range(1, 13), default=8,
        help="Maximum inputs to test (default: 8; maximum: 12)",
    )
    parser.add_argument(
        "--allow-linked-path", action="append", default=[], metavar="/EXACT/PATH",
        help="Optional approved, repeat-safe linked GET path",
    )
    parser.add_argument("--browser-asset-path", action="append", default=[])
    parser.add_argument("--browser-asset-paths-file", type=Path)
    parser.add_argument("--browser-repeat-safe-read-path", action="append", default=[])
    parser.add_argument("--browser-versioned-font-path", action="append", default=[])
    parser.add_argument("--browser-external-static-origin", action="append", default=[])
    parser.add_argument(
        "--characterize-impact", action="store_true",
        help="After confirmed XSS, run bounded syntax and capability probes",
    )
    parser.add_argument(
        "--max-probes", type=int, choices=range(1, MAX_EXPANDED_PROBES + 1), default=1,
        help="Maximum vetted execution payloads per candidate (default: 1; core max: 3)",
    )
    parser.add_argument(
        "--payload-portfolio", choices=("core", "expanded"), default="core",
        help="Core templates or bounded expanded automatic execution templates",
    )
    parser.add_argument(
        "--canary-cookie-transfer", action="store_true",
        help="After verified XSS, test only synthetic cookie transfer without remote delivery",
    )
    parser.add_argument(
        "--impact-max-cases", type=int, choices=range(1, 6), default=3,
        help="Maximum post-FAIL trials per candidate (default: 3; maximum: 5)",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("work/xss-explorations"))
    args = parser.parse_args(argv)
    if args.payload_portfolio == "core" and args.max_probes > 3:
        parser.error("--max-probes above 3 requires --payload-portfolio expanded")
    if args.payload_portfolio == "expanded" and args.max_candidates * args.max_probes > 64:
        parser.error("expanded portfolio allows at most 64 candidate-probe attempts per run")
    try:
        names = _validate_seed_url(args.url)
        if len(args.allow_linked_path) > 8:
            raise ValueError("at most 8 exact linked GET paths are allowed")
        if args.allow_linked_path:
            select_linked_get_candidates(
                seed_url=args.url, seed_html="", surface_candidates=[],
                allowed_paths=tuple(args.allow_linked_path), limit=1,
            )
        target_path = urlsplit(args.url).path or "/"
        manifest = (
            _browser_asset_manifest(args.browser_asset_paths_file)
            if args.browser_asset_paths_file else []
        )
        assets = _browser_asset_paths(
            [*args.browser_asset_path, *manifest], target_path
        )
        _browser_repeat_safe_read_paths(args.browser_repeat_safe_read_path, target_path)
        _browser_versioned_font_paths(args.browser_versioned_font_path, assets)
        _browser_external_static_origins(args.browser_external_static_origin, args.url)
    except ValueError as exc:
        parser.error(str(exc))

    if not sys.stdin.isatty():
        parser.error("an interactive terminal is required for safety and login confirmation")
    print(
        f"입력한 GET을 반복 조회하며 쿼리·허용된 연결 입력을 최대 "
        f"{args.max_candidates}개 점검합니다. 현재 쿼리 입력: {len(names)}개.",
        file=sys.stderr,
    )
    if args.allow_linked_path:
        print(
            "추가 허용한 GET 경로: " + ", ".join(args.allow_linked_path),
            file=sys.stderr,
        )
    try:
        approved = input(
            "이 URL과 추가 경로의 반복 GET이 상태를 바꾸지 않음을 확인했나요? [y/N]: "
        )
    except EOFError:
        parser.error("repeat-safe confirmation needs an interactive terminal")
    if approved.strip().lower() not in {"y", "yes"}:
        parser.error("scan cancelled; repeated GET safety was not confirmed")

    auth_store = AuthContextStore()
    context_id = "operator-session"
    try:
        capture_phpsessid_with_browser(args.url, auth_store, context_id)
    except ProxyCookieCaptureError as exc:
        parser.error(str(exc))

    explore_args = [
        "--seed-url", args.url,
        "--repeat-safe",
        "--max-candidates", str(args.max_candidates),
        "--max-probes", str(args.max_probes),
        "--payload-portfolio", args.payload_portfolio,
        "--auto-static-recovery",
        "--out-dir", str(args.out_dir),
    ]
    for path in args.allow_linked_path:
        explore_args.extend(("--allow-linked-path", path))
    for path in args.browser_asset_path:
        explore_args.extend(("--browser-asset-path", path))
    if args.browser_asset_paths_file:
        explore_args.extend(("--browser-asset-paths-file", str(args.browser_asset_paths_file)))
    for path in args.browser_repeat_safe_read_path:
        explore_args.extend(("--browser-repeat-safe-read-path", path))
    for path in args.browser_versioned_font_path:
        explore_args.extend(("--browser-versioned-font-path", path))
    for origin in args.browser_external_static_origin:
        explore_args.extend(("--browser-external-static-origin", origin))
    if args.characterize_impact:
        explore_args.extend(
            ("--characterize-impact", "--impact-max-cases", str(args.impact_max_cases))
        )
    if args.canary_cookie_transfer:
        explore_args.append("--canary-cookie-transfer")
    try:
        return explore_main(
            explore_args,
            preloaded_auth_store=auth_store,
            preloaded_auth_context_id=context_id,
        )
    finally:
        auth_store.clear()


if __name__ == "__main__":
    raise SystemExit(main())
