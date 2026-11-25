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
import time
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
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.builtin.xss.goal_navigation import valid_goal_path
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
_DEFAULT_PROBE_REQUEST_BUDGET = 64
_DEFAULT_NETWORK_REQUEST_BUDGET = 256
_DEFAULT_TIME_BUDGET_SECONDS = 600


def _probe_limit(raw: str | int, portfolio: str) -> int:
    """Resolve an operator's per-input coverage cap against the reviewed catalog."""
    maximum = 3 if portfolio == "core" else MAX_EXPANDED_PROBES
    if raw == "all":
        return maximum
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("--max-probes must be a positive number or all") from exc
    if not 1 <= value <= maximum:
        raise ValueError(f"--max-probes must be between 1 and {maximum}, or all")
    return value


def _probe_http_count(summary: dict[str, Any]) -> int:
    """Count executed top-level active payload GET calls, including errors."""
    statuses = summary.get("tool_statuses")
    if isinstance(statuses, dict):
        return sum(
            name == "probe" or (name.startswith("probe_") and name[6:].isdigit())
            for name in statuses
        )
    attempts = summary.get("probe_attempts")
    return len(attempts) if isinstance(attempts, list) else 0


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
    network_budget: NetworkRequestBudget | None = None,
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
    tools = default_tools(
        store, config.tools, auth_store=auth_store, xss_observations=observations,
        **({"xss_network_budget": network_budget} if network_budget is not None else {}),
    )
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
    probe_request_limit: int | None = None,
    deadline_monotonic: float | None = None,
    network_budget: NetworkRequestBudget | None = None,
    skip_template_ids: tuple[str, ...] = (),
    phase: str = "single",
    initial_browser_assets: tuple[str, ...] = (),
) -> dict[str, Any]:
    candidate_args = argparse.Namespace(**vars(args))
    candidate_args.url = candidate["url"]
    candidate_args.parameter = candidate["parameter"]
    candidate_args.mode = "reflected"
    candidate_args.characterize_impact = args.characterize_impact
    candidate_args.impact_max_cases = args.impact_max_cases
    candidate_args.max_probes = args.max_probes
    candidate_args.skip_template_ids = skip_template_ids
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
    # The screen result already includes the operator's manifest and any
    # recovered assets. Count distinct paths before applying the 64-path cap;
    # adding that scope to the original manifest verbatim can exceed the cap
    # even when no new path was introduced.
    asset_values = list(dict.fromkeys(
        [*args.browser_asset_path, *manifest, *initial_browser_assets]
    ))
    try:
        assets = _browser_asset_paths(asset_values, path)
    except ValueError as exc:
        if not initial_browser_assets or str(exc) != "at most 64 browser asset paths are allowed":
            raise
        return {
            "target": clean,
            "parameter": candidate["parameter"],
            "source": candidate["source"],
            "surface_candidate_id": candidate["surface_candidate_id"],
            "seed_evidence_call_ids": candidate["evidence_call_ids"],
            "verdict": "REVIEW",
            "reason_code": "XSS_BROWSER_ASSET_SCOPE_LIMIT",
            "missing_evidence": ["64개 이내의 정적 자산 범위로 수행한 심화 브라우저 관찰"],
            "stop_reason": "asset_scope_limit",
            "attempt_history": [],
            "artifacts": {},
            "attempt_artifacts": [],
            "probe_attempts": [],
            "attempted_template_ids": [],
            "available_template_count": None,
            "browser_error": {"reason_code": "XSS_BROWSER_ASSET_SCOPE_LIMIT"},
            "browser_asset_paths": list(initial_browser_assets),
            "probe_requests_used": 0,
            "network_requests_used": 0,
            "budget_exhausted": False,
            "budget_stop_reason": None,
        }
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
    attempt_artifacts: list[dict[str, Any]] = []
    network_before = network_budget.used if network_budget is not None else 0
    probes_used = 0
    budget_stop_reason: str | None = None
    for attempt in range(1, 4):
        remaining = (
            probe_request_limit - probes_used
            if probe_request_limit is not None
            else args.max_probes
        )
        if remaining <= 0:
            budget_stop_reason = "probe_request_budget"
            break
        if network_budget is not None and network_budget.exhausted:
            budget_stop_reason = "network_request_budget"
            break
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            budget_stop_reason = "time_budget"
            break
        candidate_args.max_probes = min(args.max_probes, remaining)
        candidate_args.requested_max_probes = args.max_probes
        candidate_args.deadline_monotonic = deadline_monotonic
        run_dir = campaign_dir / f"candidate-{index:02d}-{phase}-attempt-{attempt}"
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
            network_budget=network_budget,
        )
        attempt_probes = _probe_http_count(summary)
        probes_used += attempt_probes
        run_dir.mkdir(parents=True, exist_ok=True)
        saved = run_dir / "summary.json"
        summary["artifacts"]["summary"] = str(saved)
        saved.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
        attempt_artifacts.append(summary["artifacts"])
        added = (
            _recoverable_browser_assets(summary["browser_error"], assets, path)
            if args.auto_static_recovery
            and summary["verdict"] == "REVIEW"
            and summary["stop_reason"] == "completed"
            and attempt < 3
            else ()
        )
        history.append(
            {
                "attempt": attempt,
                "verdict": summary["verdict"],
                "added_asset_paths": list(added),
                "probe_requests_used": attempt_probes,
                "probe_limit": candidate_args.max_probes,
                "phase": phase,
            }
        )
        if summary.get("budget_exhausted"):
            budget_stop_reason = summary.get("budget_stop_reason") or "time_budget"
            break
        if not added:
            break
        assets = _browser_asset_paths([*assets, *added], path)
    if not history:
        reason = budget_stop_reason or "time_budget"
        return {
            "target": clean,
            "parameter": candidate["parameter"],
            "source": candidate["source"],
            "surface_candidate_id": candidate["surface_candidate_id"],
            "seed_evidence_call_ids": candidate["evidence_call_ids"],
            "verdict": "REVIEW",
            "reason_code": "XSS_CAMPAIGN_BUDGET_EXHAUSTED",
            "missing_evidence": ["해당 입력의 실행 프로브"],
            "stop_reason": "budget_exhausted",
            "attempt_history": [],
            "artifacts": {},
            "probe_requests_used": 0,
            "network_requests_used": (
                network_budget.used - network_before if network_budget is not None else 0
            ),
            "budget_exhausted": True,
            "budget_stop_reason": reason,
            "not_run": True,
        }
    budget_exhausted = budget_stop_reason is not None
    final_verdict = summary["verdict"] if summary["stop_reason"] == "completed" else "REVIEW"
    if budget_exhausted and final_verdict != "FAIL":
        final_verdict = "REVIEW"
    return {
        "target": clean,
        "parameter": candidate["parameter"],
        "source": candidate["source"],
        "surface_candidate_id": candidate["surface_candidate_id"],
        "seed_evidence_call_ids": candidate["evidence_call_ids"],
        "verdict": final_verdict,
        "reason_code": (
            "XSS_CAMPAIGN_BUDGET_EXHAUSTED"
            if budget_exhausted and final_verdict != "FAIL"
            else summary["reason_code"]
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
        "attempt_artifacts": attempt_artifacts,
        "impact_characterization": summary.get("impact_characterization"),
        "probe_attempts": summary.get("probe_attempts", []),
        "attempted_template_ids": summary.get("probe_plan", {}).get(
            "attempted_template_ids", []
        ),
        "available_template_count": summary.get("probe_plan", {}).get(
            "available_template_count"
        ),
        "coverage_complete": summary.get("probe_plan", {}).get(
            "coverage_complete", False
        ),
        "browser_error": summary.get("browser_error"),
        "browser_asset_paths": list(assets),
        "canary_cookie_transfer": summary.get("canary_cookie_transfer"),
        "goal_navigation": summary.get("goal_navigation"),
        "probe_requests_used": probes_used,
        "network_requests_used": (
            network_budget.used - network_before if network_budget is not None else 0
        ),
        "budget_exhausted": budget_exhausted,
        "budget_stop_reason": budget_stop_reason,
    }


def _needs_deepening(result: dict[str, Any], requested_probes: int) -> bool:
    """Schedule another run only when a first-pass probe has usable evidence."""
    attempted = result.get("attempted_template_ids")
    if (
        requested_probes <= 1
        or result.get("verdict") == "FAIL"
        or result.get("browser_error")
        or not isinstance(attempted, list)
        or not attempted
    ):
        return False
    available = result.get("available_template_count")
    target = min(requested_probes, available) if type(available) is int else requested_probes
    return len(set(attempted)) < target


def _merge_candidate_phases(
    screen: dict[str, Any], deep: dict[str, Any] | None, *,
    requested_probes: int, deferred_reason: str | None = None,
) -> dict[str, Any]:
    """Keep both runs' evidence; a shallow PASS alone cannot cover deep probes."""
    phases = [screen, deep] if deep is not None else [screen]
    attempted = list(dict.fromkeys(
        template_id
        for item in phases
        for template_id in item.get("attempted_template_ids", [])
        if isinstance(template_id, str)
    ))
    available = next(
        (
            value for item in reversed(phases)
            if type(value := item.get("available_template_count")) is int
        ),
        None,
    )
    target = min(requested_probes, available) if available is not None else requested_probes
    coverage_met = len(attempted) >= target
    failed = next((item for item in phases if item.get("verdict") == "FAIL"), None)
    review = next((item for item in phases if item.get("verdict") == "REVIEW"), None)
    budget_reason = deferred_reason or next(
        (item.get("budget_stop_reason") for item in phases if item.get("budget_stop_reason")),
        None,
    )
    if failed is not None:
        verdict = "FAIL"
        reason_code = failed.get("reason_code", "XSS_BROWSER_EXECUTION")
        missing = failed.get("missing_evidence", [])
    elif budget_reason is not None:
        verdict, reason_code = "REVIEW", "XSS_CAMPAIGN_BUDGET_EXHAUSTED"
        missing = ["예산 때문에 시험하지 못한 실행 구문"]
    elif review is not None:
        verdict, reason_code = "REVIEW", review.get("reason_code", "XSS_EVIDENCE_INCOMPLETE")
        missing = review.get("missing_evidence", [])
    elif coverage_met and all(item.get("verdict") == "PASS" for item in phases):
        verdict, reason_code, missing = "PASS", phases[-1].get("reason_code"), []
    else:
        verdict, reason_code = "REVIEW", "XSS_PROBE_COVERAGE_INCOMPLETE"
        missing = ["요청한 실행 구문의 브라우저 검증"]
    merged = {**screen, **(deep or {})}
    merged.update({
        "verdict": verdict,
        "reason_code": reason_code,
        "missing_evidence": missing,
        "probe_requests_used": sum(item.get("probe_requests_used", 0) for item in phases),
        "network_requests_used": sum(item.get("network_requests_used", 0) for item in phases),
        "attempted_template_ids": attempted,
        "coverage_complete": (
            available is not None and len(attempted) >= available
        ),
        "budget_exhausted": budget_reason is not None,
        "budget_stop_reason": budget_reason,
        "phase_history": [
            {
                "phase": "screen" if index == 0 else "deep",
                "verdict": item.get("verdict"),
                "reason_code": item.get("reason_code"),
                "probe_requests_used": item.get("probe_requests_used", 0),
                "network_requests_used": item.get("network_requests_used", 0),
                "artifacts": item.get("attempt_artifacts", [item.get("artifacts", {})]),
            }
            for index, item in enumerate(phases)
        ],
        "attempt_history": [
            attempt for item in phases for attempt in item.get("attempt_history", [])
        ],
        "probe_attempts": [
            attempt for item in phases for attempt in item.get("probe_attempts", [])
        ],
        "goal_navigation": next(
            (
                item["goal_navigation"] for item in phases
                if isinstance(item.get("goal_navigation"), dict)
                and item["goal_navigation"].get("status")
                in {"OBSERVED", "NOT_OBSERVED", "REVIEW", "INCONCLUSIVE"}
            ),
            phases[-1].get("goal_navigation"),
        ),
    })
    return merged


def main(
    argv: list[str] | None = None,
    *,
    preloaded_auth_store: AuthContextStore | None = None,
    preloaded_auth_context_id: str = "",
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed-url", required=True, help="Original same-origin HTML GET URL")
    parser.add_argument(
        "--goal-path", metavar="/EXACT/PATH",
        help="After confirmed XSS, observe one exact same-origin navigation goal",
    )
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
        "--max-probes", default="1", metavar="N|all",
        help="Maximum vetted execution payloads per candidate, or all applicable (default: 1)",
    )
    parser.add_argument(
        "--payload-portfolio", choices=("core", "expanded"), default="core",
        help="Core templates or bounded expanded automatic execution templates",
    )
    parser.add_argument(
        "--probe-request-budget", type=int, default=_DEFAULT_PROBE_REQUEST_BUDGET,
        metavar="N",
        help=(
            "Campaign budget for top-level execution-payload GETs; browser assets and "
            "post-FAIL impact checks are separate (default: 64)"
        ),
    )
    parser.add_argument(
        "--network-request-budget", type=int, default=_DEFAULT_NETWORK_REQUEST_BUDGET,
        metavar="N",
        help=(
            "Total seed, calibration, probe, browser navigation and asset request "
            "budget across the campaign (default: 256)"
        ),
    )
    parser.add_argument(
        "--time-budget-seconds", type=int, default=_DEFAULT_TIME_BUDGET_SECONDS,
        metavar="SECONDS",
        help="Campaign wall-clock cutoff after login capture (default: 600)",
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
    try:
        args.max_probes = _probe_limit(args.max_probes, args.payload_portfolio)
    except ValueError as exc:
        parser.error(str(exc))
    if args.probe_request_budget < 1 or args.time_budget_seconds < 1:
        parser.error("probe-request and time budgets must be positive")
    if not 1 <= args.network_request_budget <= 4096:
        parser.error("network-request-budget must be between 1 and 4096")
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
        if args.goal_path and not valid_goal_path(args.goal_path):
            raise ValueError("--goal-path must be one exact queryless absolute path")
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
    campaign_started = time.monotonic()
    deadline_monotonic = campaign_started + args.time_budget_seconds
    network_budget = NetworkRequestBudget(args.network_request_budget)
    try:
        seed_html, surface, seed_artifacts = _seed_capture(
            args.seed_url,
            run_dir=campaign_dir / "seed",
            auth_store=auth_store,
            auth_context_id=auth_context_id,
            network_budget=network_budget,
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
    results: list[dict[str, Any]] = []
    untested: list[dict[str, str]] = []
    probe_requests_used = 0
    screens: dict[int, dict[str, Any]] = {}
    screen_args = argparse.Namespace(**vars(args))
    screen_args.max_probes = 1

    def exhausted_reason() -> str | None:
        if time.monotonic() >= deadline_monotonic:
            return "time_budget"
        if network_budget.exhausted:
            return "network_request_budget"
        if probe_requests_used >= args.probe_request_budget:
            return "probe_request_budget"
        return None

    # First pass: visit every candidate once before deepening any one input.
    for index, candidate in enumerate(candidates, 1):
        remaining = args.probe_request_budget - probe_requests_used
        budget_reason = exhausted_reason()
        if budget_reason:
            parts_candidate = urlsplit(candidate["url"])
            untested.append({
                "target": urlunsplit((parts_candidate.scheme, parts_candidate.netloc,
                                      parts_candidate.path or "/", "", "")),
                "parameter": candidate["parameter"],
                "reason_code": "XSS_CAMPAIGN_BUDGET_EXHAUSTED",
                "budget_stop_reason": budget_reason,
            })
            continue
        # Reserve one payload call for each later candidate when possible;
        # allow up to three calls for static asset recovery in this phase.
        later_candidates = len(candidates) - index
        candidate_probe_limit = min(3, remaining, max(1, remaining - later_candidates))
        result = _check_candidate(
            screen_args,
            candidate=candidate,
            campaign_dir=campaign_dir,
            index=index,
            auth_store=auth_store,
            auth_context_id=auth_context_id,
            probe_request_limit=candidate_probe_limit,
            deadline_monotonic=deadline_monotonic,
            network_budget=network_budget,
            phase="screen",
        )
        probe_requests_used += result.get("probe_requests_used", 0)
        if result.get("not_run"):
            untested.append({
                "target": result["target"],
                "parameter": candidate["parameter"],
                "reason_code": result["reason_code"],
                "budget_stop_reason": result["budget_stop_reason"],
            })
        else:
            screens[index] = result

    # Second pass: use remaining budget for adaptive alternatives. The first
    # phase's template IDs are excluded from each new evidence-linked run.
    for index, candidate in enumerate(candidates, 1):
        screen = screens.get(index)
        if screen is None:
            continue
        if not _needs_deepening(screen, args.max_probes):
            results.append(
                _merge_candidate_phases(screen, None, requested_probes=args.max_probes)
                if screen.get("attempted_template_ids") else screen
            )
            continue
        budget_reason = exhausted_reason()
        if budget_reason is not None:
            results.append(_merge_candidate_phases(
                screen, None, requested_probes=args.max_probes,
                deferred_reason=budget_reason,
            ))
            continue
        deep = _check_candidate(
            args,
            candidate=candidate,
            campaign_dir=campaign_dir,
            index=index,
            auth_store=auth_store,
            auth_context_id=auth_context_id,
            probe_request_limit=args.probe_request_budget - probe_requests_used,
            deadline_monotonic=deadline_monotonic,
            network_budget=network_budget,
            skip_template_ids=tuple(screen["attempted_template_ids"]),
            phase="deep",
            initial_browser_assets=tuple(screen.get("browser_asset_paths", ())),
        )
        probe_requests_used += deep.get("probe_requests_used", 0)
        results.append(_merge_candidate_phases(
            screen, None if deep.get("not_run") else deep,
            requested_probes=args.max_probes,
            deferred_reason=(deep.get("budget_stop_reason") if deep.get("not_run") else None),
        ))
    candidate_verdict = (
        "FAIL" if any(item["verdict"] == "FAIL" for item in results)
        else "REVIEW"
        if untested or not results or any(item["verdict"] == "REVIEW" for item in results)
        else "PASS"
    )
    budget_exhausted = bool(untested) or any(item.get("budget_exhausted") for item in results)
    budget_stop_reason = next(
        (
            item.get("budget_stop_reason")
            for item in [*results, *untested]
            if item.get("budget_stop_reason")
        ),
        None,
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
        "untested_candidates": untested,
        "candidate_limit_reached": limited,
        "probe_request_budget": args.probe_request_budget,
        "probe_requests_used": probe_requests_used,
        "network_request_budget": args.network_request_budget,
        "network_requests_used": network_budget.used,
        "network_requests_by_source": network_budget.snapshot().get("by_source", {}),
        "time_budget_seconds": args.time_budget_seconds,
        "elapsed_seconds": round(time.monotonic() - campaign_started, 3),
        "budget_exhausted": budget_exhausted,
        "budget_stop_reason": budget_stop_reason,
        "surface_analysis_status": surface.get("analysis_status"),
        "seed_artifacts": seed_artifacts,
        "candidates": results,
    }
    if args.goal_path:
        goal_results = [
            {"candidate": index, **item["goal_navigation"]}
            for index, item in enumerate(results, 1)
            if isinstance(item.get("goal_navigation"), dict)
        ]
        statuses = [item.get("status") for item in goal_results]
        goal_status = (
            "OBSERVED" if "OBSERVED" in statuses
            else "NOT_OBSERVED" if "NOT_OBSERVED" in statuses
            else "REVIEW" if any(item["verdict"] == "FAIL" for item in results)
            else "NOT_RUN"
        )
        summary["goal_navigation"] = {
            "goal_path": args.goal_path,
            "status": goal_status,
            "candidate_results": goal_results,
        }
    campaign_dir.mkdir(parents=True, exist_ok=True)
    summary_path = campaign_dir / "summary.json"
    summary["summary_path"] = str(summary_path)
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return (
        0
        if results and not budget_exhausted
        and all(item["stop_reason"] == "completed" for item in results)
        else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
