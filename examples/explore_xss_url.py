"""Bounded reflected XSS exploration over a seed GET and approved linked paths.

An original seed response supplies candidate inputs. Every candidate still gets
its own Harness HTTP, browser, verifier, and evidence-linked report. A PASS is
scoped to that candidate; this runner never labels the whole service safe.
"""

from __future__ import annotations

import argparse
import getpass
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit
from uuid import uuid4

from base_harness.app import Harness
from base_harness.audit import read_events
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.proxy_cookie_auth import (
    ProxyCookieCaptureError,
    capture_phpsessid_via_proxy,
)
from base_harness.redaction import is_sensitive_name, mask_text
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.linked_candidates import select_linked_get_candidates
from base_harness.tools.builtin.xss.payload_portfolio import MAX_EXPANDED_PROBES
from base_harness.tools.transactions import TransactionStore
from base_harness.types import FinishReason, Message, ModelResponse

if __package__:
    from .check_xss_url import (
        _browser_asset_manifest,
        _browser_asset_paths,
        _browser_external_static_origins,
        _browser_repeat_safe_read_paths,
        _browser_versioned_font_paths,
        _call,
        _preserved_query_value,
        _prompt_cookie_value,
        _recoverable_browser_assets,
        _run_attempt,
        _target,
    )
else:
    from check_xss_url import (
        _browser_asset_manifest,
        _browser_asset_paths,
        _browser_external_static_origins,
        _browser_repeat_safe_read_paths,
        _browser_versioned_font_paths,
        _call,
        _preserved_query_value,
        _prompt_cookie_value,
        _recoverable_browser_assets,
        _run_attempt,
        _target,
    )

_PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,79}\Z")
_SIMPLE_VALUE = re.compile(r"[A-Za-z0-9_-]{0,32}\Z")
_MAX_CANDIDATES = 12


def _seed_query_candidates(
    seed_url: str, surface_candidates: list[dict[str, Any]], preferred: str | None
) -> list[dict[str, Any]]:
    """Use only query inputs actually present in the saved seed GET."""
    parts = urlsplit(seed_url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    names = [name for name, _ in pairs]
    if len(pairs) > 12 or len(names) != len(set(names)):
        raise ValueError("seed query must contain at most 12 distinct parameters")
    indexed = {
        (item.get("url"), item.get("parameter")): item
        for item in surface_candidates
        if item.get("method") == "GET"
        and item.get("location") == "query"
        and "request" in item.get("observed_in", [])
    }
    clean = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    candidates: list[dict[str, Any]] = []
    for name, value in pairs:
        if (
            _PARAMETER.fullmatch(name) is None
            or is_sensitive_name(name)
            or _SIMPLE_VALUE.fullmatch(value) is None
            or mask_text(value) != value
        ):
            continue
        item = indexed.get((clean, name))
        if item is None:
            continue
        candidates.append(
            {
                "url": seed_url,
                "parameter": name,
                "original_value": value,
                "surface_candidate_id": item.get("candidate_id"),
                "evidence_call_ids": item.get("evidence_call_ids", []),
                "source": "seed_query",
            }
        )
    if preferred:
        if preferred not in {item["parameter"] for item in candidates}:
            raise ValueError("preferred parameter has no safe same-run seed evidence")
        candidates.sort(key=lambda item: item["parameter"] != preferred)
    return candidates


def _seed_capture(
    seed_url: str,
    *,
    run_dir: Path,
    auth_store: AuthContextStore | None,
    auth_context_id: str,
) -> tuple[str, dict[str, Any], dict[str, str]]:
    """Fetch the unmodified seed through Harness, then map its same-run inputs."""
    parts = urlsplit(seed_url)
    clean = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    hostname = f"[{parts.hostname}]" if ":" in (parts.hostname or "") else parts.hostname
    host = f"{hostname}:{parts.port or (443 if parts.scheme == 'https' else 80)}"
    request_args: dict[str, Any] = {
        "url": seed_url,
        "headers": {"Cache-Control": "no-cache", "Pragma": "no-cache"},
    }
    if auth_context_id:
        request_args["auth_context_id"] = auth_context_id
    model = ScriptedClient(
        [
            _call("seed", "http_request", request_args),
            _call("surface", "xss_surface_map", {"response_call_ids": ["seed"], "limit": 20}),
            ModelResponse(Message("assistant", "Seed input map complete."), FinishReason.STOP),
        ]
    )
    config = HarnessConfig(
        loop=LoopLimits(max_steps=3, max_tool_calls=2, repeat_call_limit=2),
        tools=ToolLimits(timeout_s=45, max_response_bytes=262_144),
        policy=PolicyConfig(
            allowed_hosts=(host,),
            allowed_url_paths=(parts.path or "/",),
            repeat_safe_get_targets=(clean,),
        ),
        log_dir=run_dir,
    )
    store = TransactionStore()
    observations = XssObservationStore()
    tools = default_tools(store, config.tools, auth_store=auth_store, xss_observations=observations)
    output = Harness(
        config, model=model, tools=tools, store=store, xss_observations=observations
    ).run("Map inputs from one operator-supplied repeat-safe GET.", out_dir=run_dir)
    events = {
        event["data"].get("call_id"): event["data"]
        for event in read_events(output.log_path)
        if event["event"] == "tool_result"
    }
    source = events.get("seed", {})
    mapped = events.get("surface", {})
    if (
        output.result.stop_reason.value != "completed"
        or source.get("status") != "ok"
        or mapped.get("status") != "ok"
        or mapped.get("truncated") is not False
    ):
        raise ValueError("seed HTTP capture or XSS surface mapping did not complete")
    try:
        rows = [json.loads(line) for line in output.transactions_path.read_text().splitlines()]
        records = [
            row
            for row in rows
            if row.get("run_id") == output.result.run_id
            and row.get("transaction_id") == "seed"
        ]
        record = records[0]
        response = record["response"]
        body = response["body"]
        content_types = [
            header["value"].split(";", 1)[0].strip().lower()
            for header in response["headers"]
            if header["name"].lower() == "content-type"
        ]
        surface = json.loads(mapped["content"])
    except (IndexError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("seed HTTP evidence is incomplete") from exc
    if (
        len(records) != 1
        or record.get("request", {}).get("method") != "GET"
        or response.get("status") != 200
        or body.get("state") != "captured"
        or body.get("truncated") is not False
        or not isinstance(body.get("text"), str)
        or content_types != ["text/html"]
        or surface.get("source_kind") != "same_run_saved_http"
        or surface.get("input_call_ids") != ["seed"]
        or not isinstance(surface.get("candidates"), list)
    ):
        raise ValueError("seed requires one complete 200 HTML GET and same-run input map")
    return body["text"], surface, {
        "events": str(output.log_path),
        "transactions": str(output.transactions_path),
        "surface_call_id": "surface",
    }


def _campaign_candidates(
    *,
    seed_url: str,
    seed_html: str,
    surface: dict[str, Any],
    preferred: str | None,
    linked_paths: tuple[str, ...],
    limit: int,
) -> tuple[list[dict[str, Any]], bool]:
    seed = _seed_query_candidates(seed_url, surface["candidates"], preferred)
    linked = (
        select_linked_get_candidates(
            seed_url=seed_url,
            seed_html=seed_html,
            surface_candidates=surface["candidates"],
            allowed_paths=linked_paths,
            limit=min(20, limit),
        )
        if linked_paths
        else []
    )
    unique_linked: list[dict[str, Any]] = []
    seen = {(urlsplit(item["url"]).path, item["parameter"]) for item in seed}
    for item in linked:
        key = (urlsplit(item["url"]).path, item["parameter"])
        if key not in seen:
            unique_linked.append({**item, "source": "approved_html_link"})
            seen.add(key)
    reserve = min(2, len(unique_linked), max(0, limit - 1))
    selected = seed[: limit - reserve]
    selected.extend(unique_linked[: limit - len(selected)])
    limited = (
        len(seed) + len(unique_linked) > len(selected)
        or surface.get("output_limited") is True
        or surface.get("source_candidate_list_capped") is True
    )
    return selected, limited


def _check_candidate(
    args: argparse.Namespace,
    *,
    candidate: dict[str, Any],
    campaign_dir: Path,
    index: int,
    auth_store: AuthContextStore | None,
    auth_context_id: str,
) -> dict[str, Any]:
    candidate_args = argparse.Namespace(**vars(args))
    candidate_args.url = candidate["url"]
    candidate_args.parameter = candidate["parameter"]
    candidate_args.mode = "reflected"
    candidate_args.characterize_impact = args.characterize_impact
    candidate_args.impact_max_cases = args.impact_max_cases
    candidate_args.max_probes = args.max_probes
    candidate_args.canary_cookie_transfer = getattr(args, "canary_cookie_transfer", False)
    candidate_args.raw_request_stdin = False
    candidate_args.raw_request_clipboard = False
    clean, host = _target(candidate_args.url, candidate_args.parameter)
    path = urlsplit(clean).path
    manifest = (
        _browser_asset_manifest(args.browser_asset_paths_file)
        if args.browser_asset_paths_file
        else []
    )
    assets = _browser_asset_paths([*args.browser_asset_path, *manifest], path)
    read_paths = _browser_repeat_safe_read_paths(args.browser_repeat_safe_read_path, path)
    versioned_fonts = _browser_versioned_font_paths(args.browser_versioned_font_path, assets)
    external_origins = _browser_external_static_origins(args.browser_external_static_origin, clean)
    preserve_original = candidate["source"] == "approved_html_link" or (
        candidate["source"] == "seed_query"
        and args.preserve_seed_parameter == candidate_args.parameter
    )
    prefix = (
        _preserved_query_value(candidate_args.url, candidate_args.parameter)
        if preserve_original
        else ""
    )
    history: list[dict[str, Any]] = []
    for attempt in range(1, 4):
        run_dir = campaign_dir / f"candidate-{index:02d}-attempt-{attempt}"
        summary = _run_attempt(
            candidate_args,
            run_dir=run_dir,
            clean_target=clean,
            allowed_host=host,
            target_path=path,
            input_location="query",
            browser_asset_paths=assets,
            browser_read_paths=read_paths,
            browser_query_paths=(),
            versioned_font_paths=versioned_fonts,
            external_static_origins=external_origins,
            marker_prefix=prefix,
            auth_store=auth_store,
            auth_context_id=auth_context_id,
        )
        run_dir.mkdir(parents=True, exist_ok=True)
        saved = run_dir / "summary.json"
        summary["artifacts"]["summary"] = str(saved)
        saved.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
        added = (
            _recoverable_browser_assets(summary["browser_error"], assets, path)
            if args.auto_static_recovery
            and summary["verdict"] == "REVIEW"
            and summary["stop_reason"] == "completed"
            and attempt < 3
            else ()
        )
        history.append(
            {"attempt": attempt, "verdict": summary["verdict"], "added_asset_paths": list(added)}
        )
        if not added:
            break
        assets = _browser_asset_paths([*assets, *added], path)
    return {
        "target": clean,
        "parameter": candidate["parameter"],
        "source": candidate["source"],
        "surface_candidate_id": candidate["surface_candidate_id"],
        "seed_evidence_call_ids": candidate["evidence_call_ids"],
        "verdict": summary["verdict"] if summary["stop_reason"] == "completed" else "REVIEW",
        "reason_code": (
            summary["reason_code"]
            if summary["stop_reason"] == "completed"
            else "XSS_HARNESS_INCOMPLETE"
        ),
        "missing_evidence": (
            summary["missing_evidence"]
            if summary["stop_reason"] == "completed"
            else [*summary["missing_evidence"], "완료된 Harness 실행"]
        ),
        "stop_reason": summary["stop_reason"],
        "attempt_history": history,
        "artifacts": summary["artifacts"],
        "impact_characterization": summary.get("impact_characterization"),
        "probe_attempts": summary.get("probe_attempts", []),
        "canary_cookie_transfer": summary.get("canary_cookie_transfer"),
    }


def main(
    argv: list[str] | None = None,
    *,
    preloaded_auth_store: AuthContextStore | None = None,
    preloaded_auth_context_id: str = "",
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed-url", required=True, help="Original same-origin HTML GET URL")
    parser.add_argument("--parameter", help="Run this seed query parameter first")
    parser.add_argument(
        "--preserve-seed-parameter",
        metavar="NAME",
        help="Keep the original value of this one seed query parameter (for a record key)",
    )
    parser.add_argument(
        "--allow-linked-path", action="append", default=[], metavar="/EXACT/PATH",
        help="Operator-confirmed repeat-safe linked GET path; may be repeated",
    )
    parser.add_argument(
        "--repeat-safe", action="store_true",
        help="Confirm seed and linked GETs are repeat-safe",
    )
    auth_input = parser.add_mutually_exclusive_group()
    auth_input.add_argument("--auth-cookie-prompt", action="store_true")
    auth_input.add_argument(
        "--capture-phpsessid-proxy",
        action="store_true",
        help="Capture one PHPSESSID from an existing browser session via the scoped proxy",
    )
    parser.add_argument(
        "--capture-auth-marker", metavar="TEXT",
        help="Nonsecret text unique to the authenticated HTML page; required with proxy capture",
    )
    parser.add_argument(
        "--capture-timeout", type=int, default=180, metavar="SECONDS",
        help="Wait 1..600 seconds for the exact proxied seed GET (default: 180)",
    )
    parser.add_argument(
        "--max-candidates", type=int, default=8,
        choices=range(1, _MAX_CANDIDATES + 1),
    )
    parser.add_argument("--browser-asset-path", action="append", default=[])
    parser.add_argument("--browser-asset-paths-file", type=Path)
    parser.add_argument("--browser-repeat-safe-read-path", action="append", default=[])
    parser.add_argument("--browser-versioned-font-path", action="append", default=[])
    parser.add_argument("--browser-external-static-origin", action="append", default=[])
    parser.add_argument("--auto-static-recovery", action="store_true")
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
        help="After verified XSS, test a synthetic cookie transfer without collector network I/O",
    )
    parser.add_argument(
        "--characterize-impact", action="store_true",
        help="After a verified FAIL, run bounded syntax and capability probes",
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
    if preloaded_auth_store is not None:
        if args.auth_cookie_prompt or args.capture_phpsessid_proxy:
            parser.error("preloaded authentication cannot be combined with CLI cookie capture")
        if (
            not preloaded_auth_context_id
            or not preloaded_auth_store.exists(preloaded_auth_context_id)
        ):
            parser.error("preloaded authentication context is missing")
    if args.capture_phpsessid_proxy != bool(args.capture_auth_marker):
        parser.error("--capture-phpsessid-proxy requires --capture-auth-marker, and vice versa")
    if not args.repeat_safe:
        parser.error("--repeat-safe is required for seed, candidate, and browser reload GETs")
    try:
        parts = urlsplit(args.seed_url)
        if parts.fragment or not parts.query or len(parts.query) > 1024:
            raise ValueError("seed URL needs a query and no fragment")
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        names = [name for name, _ in pairs]
        if (
            not names
            or len(names) > 12
            or len(names) != len(set(names))
            or any(
                _PARAMETER.fullmatch(name) is None
                or is_sensitive_name(name)
                or _SIMPLE_VALUE.fullmatch(value) is None
                or mask_text(value) != value
                for name, value in pairs
            )
        ):
            raise ValueError("seed query needs at most 12 distinct, simple non-secret inputs")
        _target(args.seed_url, args.parameter or names[0])
        if args.preserve_seed_parameter is not None:
            if args.preserve_seed_parameter not in names:
                raise ValueError("preserved seed parameter must exist in the seed query")
            _preserved_query_value(args.seed_url, args.preserve_seed_parameter)
        allowed_paths = tuple(args.allow_linked_path)
        if len(allowed_paths) > 8:
            raise ValueError("at most 8 exact linked paths are allowed")
        # Validate all operator paths even if the seed currently has no matching link.
        if allowed_paths:
            select_linked_get_candidates(
                seed_url=args.seed_url,
                seed_html="",
                surface_candidates=[],
                allowed_paths=allowed_paths,
                limit=1,
            )
    except ValueError as exc:
        parser.error(str(exc))

    auth_store: AuthContextStore | None = preloaded_auth_store
    auth_context_id = preloaded_auth_context_id
    if args.auth_cookie_prompt:
        cookie = ""
        try:
            cookie = _prompt_cookie_value(
                getpass.getpass("Cookie value or Cookie: header (hidden): ")
            )
            auth_store = AuthContextStore()
            auth_context_id = "operator-session"
            auth_store.register(
                auth_context_id,
                origin=f"{parts.scheme}://{parts.netloc}",
                headers={"Cookie": cookie},
            )
        except ValueError as exc:
            parser.error(f"invalid authenticated Cookie header: {exc}")
        finally:
            del cookie
    elif args.capture_phpsessid_proxy:
        auth_store = AuthContextStore()
        auth_context_id = "operator-session"
        try:
            capture_phpsessid_via_proxy(
                args.seed_url,
                auth_store,
                auth_context_id,
                expected_marker=args.capture_auth_marker,
                timeout_s=args.capture_timeout,
                on_ready=lambda proxy_url, ca_file: print(
                    "Use a logged-in test browser profile through " + proxy_url
                    + "; trust the temporary CA " + ca_file
                    + " in that profile. Visit the exact seed GET URL.",
                    file=sys.stderr,
                ),
            )
        except ProxyCookieCaptureError as exc:
            parser.error(str(exc))
        finally:
            print(
                "Capture proxy stopped; remove its browser proxy and CA trust settings.",
                file=sys.stderr,
            )

    campaign_dir = args.out_dir / ("xssExplore" + uuid4().hex[:12])
    try:
        seed_html, surface, seed_artifacts = _seed_capture(
            args.seed_url,
            run_dir=campaign_dir / "seed",
            auth_store=auth_store,
            auth_context_id=auth_context_id,
        )
        candidates, limited = _campaign_candidates(
            seed_url=args.seed_url,
            seed_html=seed_html,
            surface=surface,
            preferred=args.parameter,
            linked_paths=allowed_paths,
            limit=args.max_candidates,
        )
    except ValueError as exc:
        parser.error(str(exc))
    results = []
    for index, candidate in enumerate(candidates, 1):
        results.append(
            _check_candidate(
                args,
                candidate=candidate,
                campaign_dir=campaign_dir,
                index=index,
                auth_store=auth_store,
                auth_context_id=auth_context_id,
            )
        )
    candidate_verdict = (
        "FAIL" if any(item["verdict"] == "FAIL" for item in results)
        else "REVIEW" if not results or any(item["verdict"] == "REVIEW" for item in results)
        else "PASS"
    )
    summary = {
        "seed_target": urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", "")),
        "candidate_verdict": candidate_verdict,
        "campaign_verdict": "FAIL" if candidate_verdict == "FAIL" else "REVIEW",
        "service_coverage_complete": False,
        "auth_mode": (
            "browser_proxy_captured_phpsessid"
            if preloaded_auth_store is not None
            else "proxy_captured_phpsessid"
            if args.capture_phpsessid_proxy
            else "operator_session_cookie" if auth_store is not None else "anonymous"
        ),
        "tested_candidates": len(results),
        "candidate_limit_reached": limited,
        "surface_analysis_status": surface.get("analysis_status"),
        "seed_artifacts": seed_artifacts,
        "candidates": results,
    }
    campaign_dir.mkdir(parents=True, exist_ok=True)
    summary_path = campaign_dir / "summary.json"
    summary["summary_path"] = str(summary_path)
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if results and all(item["stop_reason"] == "completed" for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
