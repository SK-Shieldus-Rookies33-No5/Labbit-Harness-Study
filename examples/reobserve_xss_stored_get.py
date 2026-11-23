"""Replay only the browser and verifier for a saved stored-GET XSS run.

No HTTP write tool is registered. Browser navigation is limited to the exact,
queryless display URL and explicitly listed, queryless asset paths. Saved
baseline/write/read records remain the source of the probe and ordering.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import asdict, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from base_harness.audit import read_events
from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.tools.builtin.xss.browser_runtime import (
    STATIC_ASSET_SUFFIXES,
    BrowserObserver,
    playwright_browser_observer,
)
from base_harness.tools.builtin.xss.stored_generic import (
    _linked,
    xss_browser_observe_stored_generic_tool,
    xss_verify_stored_generic_tool,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.executor import DefaultToolExecutor
from base_harness.tools.registry import ToolRegistry
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext, ToolResult, ToolStatus


def _one_artifact(directory: Path, suffix: str) -> Path:
    matches = list(directory.glob(f"*{suffix}"))
    if len(matches) != 1 or not matches[0].is_file():
        raise ValueError(f"expected one saved {suffix} artifact")
    return matches[0]


def _load_source(directory: Path) -> tuple[str, str, TransactionStore, dict[str, str]]:
    summary_path = directory / "summary.json"
    transaction_path = _one_artifact(directory, ".transactions.jsonl")
    event_path = _one_artifact(directory, ".events.jsonl")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    statuses = summary.get("tool_statuses") if isinstance(summary, dict) else None
    if (
        not isinstance(summary, dict)
        or summary.get("mode") != "stored"
        or summary.get("payload_attempted") is not True
        or not isinstance(statuses, dict)
        or any(statuses.get(call_id) != "ok" for call_id in ("baseline", "write", "read"))
    ):
        raise ValueError("saved run lacks a completed stored HTTP chain")
    probe_id = summary.get("probe_id")
    if not isinstance(probe_id, str):
        raise ValueError("saved run lacks a probe ID")
    records = [
        json.loads(line) for line in transaction_path.read_text(encoding="utf-8").splitlines()
    ]
    if (
        len(records) != 3
        or not all(isinstance(record, dict) for record in records)
        or [record.get("transaction_id") for record in records] != ["baseline", "write", "read"]
        or any(
            not all(
                isinstance(record.get(section), dict)
                for section in ("request", "response", "execution")
            )
            for record in records
        )
    ):
        raise ValueError("saved run must contain exactly baseline/write/read records")
    run_id = records[0].get("run_id")
    if not isinstance(run_id, str) or not run_id or any(r.get("run_id") != run_id for r in records):
        raise ValueError("saved HTTP records have inconsistent run IDs")
    events = read_events(event_path)
    if not events or any(
        not isinstance(event, dict)
        or not isinstance(event.get("data"), dict)
        or event.get("run_id") != run_id
        for event in events
    ):
        raise ValueError("saved audit events do not match HTTP run ID")
    expected_names = {
        "baseline": "http_request",
        "write": "xss_stored_get_write",
        "read": "http_request",
    }
    call_positions: dict[str, int] = {}
    result_positions: dict[str, int] = {}
    call_data: dict[str, dict[str, Any]] = {}
    record_by_call = {record["transaction_id"]: record for record in records}
    for call_id, name in expected_names.items():
        calls = [
            (index, event)
            for index, event in enumerate(events)
            if event.get("event") == "tool_call"
            and event.get("data", {}).get("call_id") == call_id
        ]
        results = [
            (index, event)
            for index, event in enumerate(events)
            if event.get("event") == "tool_result"
            and event.get("data", {}).get("call_id") == call_id
        ]
        if (
            len(calls) != 1
            or len(results) != 1
            or calls[0][1].get("data", {}).get("name") != name
            or results[0][1].get("data", {}).get("name") != name
            or results[0][1].get("data", {}).get("status") != "ok"
        ):
            raise ValueError("saved audit lacks a successful HTTP tool call")
        call_positions[call_id] = calls[0][0]
        result_positions[call_id] = results[0][0]
        call_data[call_id] = calls[0][1]["data"]
        arguments = call_data[call_id].get("arguments")
        request = record_by_call[call_id].get("request")
        if (
            not isinstance(arguments, dict)
            or not isinstance(request, dict)
            or arguments.get("url") != request.get("url")
            or arguments.get("method", "GET") != request.get("method")
            or (call_id == "write" and arguments.get("method") != "GET")
        ):
            raise ValueError("saved HTTP call arguments do not match the captured request")
    if not (
        call_positions["baseline"] < result_positions["baseline"]
        < call_positions["write"] < result_positions["write"]
        < call_positions["read"] < result_positions["read"]
    ):
        raise ValueError("saved audit HTTP calls are out of order")
    approvals = [
        (index, event)
        for index, event in enumerate(events)
        if event.get("event") == "approval_used"
        and event.get("data", {}).get("call_id") == "write"
    ]
    if (
        len(approvals) != 1
        or approvals[0][1].get("data", {}).get("name") != "xss_stored_get_write"
        or approvals[0][1].get("data", {}).get("arguments") != call_data["write"].get("arguments")
        or not approvals[0][1].get("data", {}).get("approval_ref")
        or not result_positions["write"] < approvals[0][0] < call_positions["read"]
    ):
        raise ValueError("saved write has no unique approval record")
    if records[1].get("request", {}).get("method") != "GET":
        raise ValueError("saved write method is unsupported")
    store = TransactionStore()
    for record in records:
        store.add(run_id, record)
    value, missing = _linked(*records, store.ids(run_id), probe_id)
    if value is None or missing:
        raise ValueError("saved HTTP records do not form a complete stored probe chain")
    display_url = records[2]["request"].get("url")
    if not isinstance(display_url, str) or summary.get("target") != display_url:
        raise ValueError("saved display URL does not match the summary")
    parsed = urlsplit(display_url)
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError("replay display URL must be queryless and omit credentials")
    digests = {
        "summary_sha256": hashlib.sha256(summary_path.read_bytes()).hexdigest(),
        "transactions_sha256": hashlib.sha256(transaction_path.read_bytes()).hexdigest(),
        "events_sha256": hashlib.sha256(event_path.read_bytes()).hexdigest(),
    }
    return run_id, probe_id, store, digests


def _browser_policy(display_url: str, assets: list[str]) -> PolicyConfig:
    parsed = urlsplit(display_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("saved display URL is not HTTP(S)")
    if len(assets) > 12:
        raise ValueError("at most 12 browser asset paths are allowed")
    read_path = parsed.path or "/"

    def exact_path(path: str) -> bool:
        return not (
            not path.startswith("/")
            or path.startswith("//")
            or any(char in path for char in "?#*%\\")
            or any(ord(char) <= 32 or ord(char) == 127 for char in path)
            or any(segment in {".", ".."} for segment in path.split("/"))
        )

    if not exact_path(read_path):
        raise ValueError("saved display path is not an exact unambiguous path")
    paths = [read_path]
    for path in assets:
        if not exact_path(path):
            raise ValueError("browser assets must be exact queryless same-origin paths")
        if Path(path).suffix.lower() not in STATIC_ASSET_SUFFIXES:
            raise ValueError("browser asset path needs a static file extension")
        if path not in paths:
            paths.append(path)
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    host = f"{host}:{parsed.port or (443 if parsed.scheme == 'https' else 80)}"
    return PolicyConfig(
        allowed_hosts=(host,),
        allowed_url_paths=tuple(paths),
        repeat_safe_get_targets=(display_url,),
    )


def _check_expected_origin(display_url: str, expected_origin: str) -> None:
    """Require an independent operator target before opening a saved URL."""
    try:
        expected = urlsplit(expected_origin)
        actual = urlsplit(display_url)
        if (
            expected.scheme not in {"http", "https"}
            or not expected.hostname
            or expected.username is not None
            or expected.password is not None
            or expected.path not in {"", "/"}
            or expected.query
            or expected.fragment
        ):
            raise ValueError("expected origin must be a bare HTTP(S) origin")
        expected_port = expected.port or (443 if expected.scheme == "https" else 80)
        actual_port = actual.port or (443 if actual.scheme == "https" else 80)
        if (expected.scheme, expected.hostname.lower(), expected_port) != (
            actual.scheme,
            (actual.hostname or "").lower(),
            actual_port,
        ):
            raise ValueError("saved display URL does not match --expected-origin")
    except ValueError as exc:
        if str(exc).startswith("saved display URL") or str(exc).startswith("expected origin"):
            raise
        raise ValueError("expected origin is invalid") from exc


def _execute(
    store: TransactionStore,
    run_id: str,
    probe_id: str,
    display_url: str,
    policy: PolicyConfig,
    observer: BrowserObserver,
) -> tuple[ToolResult, ToolResult, XssObservationStore]:
    observations = XssObservationStore()
    tools = (
        xss_browser_observe_stored_generic_tool(
            store, observations, observer=observer, policy=policy
        ),
        xss_verify_stored_generic_tool(store, observations),
    )
    registry = ToolRegistry()
    registry.register_all(tools)
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(policy), ToolLimits(timeout_s=45))
    args: dict[str, Any] = {
        "baseline_call_id": "baseline",
        "write_call_id": "write",
        "read_call_id": "read",
        "probe_id": probe_id,
    }
    context = ToolContext(
        run_id,
        "browser-replay",
        evidence_ids=frozenset({"baseline", "write", "read"}),
        scan_check="stored_xss",
        scan_target=display_url,
    )
    browser = executor.execute(
        ToolCall("browser-replay", tools[0].name, {**args, "display_url": display_url}),
        context,
    )
    if browser.ok:
        args["observation_call_id"] = "browser-replay"
    verify = executor.execute(
        ToolCall("verify-replay", tools[1].name, args),
        replace(
            context,
            call_id="verify-replay",
            evidence_ids=context.evidence_ids | ({"browser-replay"} if browser.ok else set()),
        ),
    )
    return browser, verify, observations


def main(argv: list[str] | None = None, *, browser_observer: BrowserObserver | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, required=True, help="Saved stored-GET run folder")
    parser.add_argument(
        "--expected-origin",
        required=True,
        help="Operator-confirmed HTTP(S) origin that must match the saved display URL",
    )
    parser.add_argument("--repeat-safe-display", action="store_true")
    parser.add_argument("--browser-asset-path", action="append", default=[], metavar="/PATH")
    parser.add_argument("--out-dir", type=Path, default=Path("work/xss-browser-replays"))
    args = parser.parse_args(argv)
    if not args.repeat_safe_display:
        parser.error("--repeat-safe-display is required for browser reload")
    try:
        run_id, probe_id, store, digests = _load_source(args.run_dir)
        display_url = store.get(run_id, "read")["request"]["url"]
        _check_expected_origin(display_url, args.expected_origin)
        if store.get(run_id, "read")["request"].get("auth_context_id"):
            raise ValueError("authenticated replay requires a registered live auth context")
        policy = _browser_policy(display_url, args.browser_asset_path)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    observer = browser_observer or playwright_browser_observer
    browser, verify, observations = _execute(store, run_id, probe_id, display_url, policy, observer)
    replay_id = "xssReplay" + uuid4().hex[:12]
    output_dir = args.out_dir / replay_id
    output_dir.mkdir(parents=True, exist_ok=False)
    observations_path = output_dir / "browser-observations.jsonl"
    observations.export(run_id, observations_path)
    replay_events_path = output_dir / "replay-events.jsonl"
    with replay_events_path.open("w", encoding="utf-8") as handle:
        for result in (browser, verify):
            handle.write(
                json.dumps(
                    {
                        "replay_id": replay_id,
                        "source_run_id": run_id,
                        "event": "tool_result",
                        "call_id": result.call_id,
                        "tool_name": result.name,
                        "status": result.status.value,
                        "duration_ms": result.duration_ms,
                        "no_write_tool_registered": True,
                        "observed_at_utc": datetime.now(UTC).isoformat(),
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
    finding = verify.findings[0] if verify.ok and verify.findings else None
    summary: dict[str, Any] = {
        "replay_id": replay_id,
        "source_run_id": run_id,
        "source_artifact_sha256": digests,
        "target": display_url,
        "write_tool_calls": 0,
        "get_side_effects_assessed": False,
        "browser_status": browser.status.value,
        "browser_diagnostic": json.loads(browser.content)
        if browser.status is ToolStatus.ERROR and browser.content.startswith("{")
        else browser.content
        if not browser.ok
        else None,
        "verifier_status": verify.status.value,
        "verdict": finding.verdict.value if finding else "REVIEW",
        "reason_code": finding.reason_code if finding else "NO_VERIFIER_FINDING",
        "missing_evidence": list(finding.missing_evidence) if finding else ["verifier finding"],
        "evidence_call_ids": [ref.call_id for ref in finding.evidence] if finding else [],
        "finding": asdict(finding) if finding else None,
        "observations": str(observations_path),
        "replay_events": str(replay_events_path),
        "observed_at_utc": datetime.now(UTC).isoformat(),
    }
    summary_path = output_dir / "summary.json"
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {k: v for k, v in summary.items() if k != "finding"}, ensure_ascii=False, indent=2
        )
    )
    store.discard(run_id)
    observations.discard(run_id)
    return 0 if verify.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
