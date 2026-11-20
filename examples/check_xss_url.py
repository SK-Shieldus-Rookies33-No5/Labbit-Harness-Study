"""Bounded reflected or query/fragment-query DOM XSS check for an operator supplied URL.

This example uses the real Harness HTTP, probe plan, browser, and verifier tools,
but fixes the call order so a model cannot expand the request scope. A URL by
itself does not establish that revisiting it is safe: --repeat-safe is required.
"""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

from base_harness.app import Harness
from base_harness.audit import read_events
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    playwright_browser_observer,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall


def _call(call_id: str, name: str, arguments: dict[str, Any]) -> ModelResponse:
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall(call_id, name, arguments),)),
        FinishReason.TOOL_CALLS,
    )


def _tool_result(messages: Sequence[Message], call_id: str) -> tuple[bool, dict[str, Any]]:
    for message in reversed(messages):
        if message.role != "tool" or message.tool_call_id != call_id:
            continue
        if not message.content.startswith(f"[call_id={call_id} status=ok]"):
            return False, {}
        match = re.search(
            r"<<<UNTRUSTED_TOOL_OUTPUT [0-9a-f]+>>>\n(.*?)\n"
            r"<<<END_UNTRUSTED_TOOL_OUTPUT [0-9a-f]+>>>",
            message.content,
            re.DOTALL,
        )
        if match is None:
            return False, {}
        try:
            data = json.loads(match.group(1))
        except json.JSONDecodeError:
            return False, {}
        return isinstance(data, dict), data if isinstance(data, dict) else {}
    return False, {}


def _replace_query(
    url: str,
    parameter: str,
    value: str,
    mode: str = "reflected",
    input_location: str | None = None,
) -> str:
    parts = urlsplit(url)
    if mode == "dom" and (input_location or "fragment_query") == "fragment_query":
        fragment = urlsplit(parts.fragment)
        pairs = parse_qsl(fragment.query, keep_blank_values=True)
        updated = [(name, value if name == parameter else item) for name, item in pairs]
        new_fragment = fragment.path + "?" + urlencode(updated)
        return urlunsplit(
            (parts.scheme, parts.netloc, parts.path or "/", parts.query, new_fragment)
        )
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    updated = [(name, value if name == parameter else item) for name, item in pairs]
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(updated), ""))


def _target(
    url: str, parameter: str, mode: str = "reflected", input_location: str | None = None
) -> tuple[str, str]:
    parts = urlsplit(url)
    location = input_location or ("fragment_query" if mode == "dom" else "query")
    if location not in {"query", "fragment_query"} or (mode != "dom" and location != "query"):
        raise ValueError("unsupported input location")
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or (location == "query" and parts.fragment)
    ):
        raise ValueError("URL must be HTTP(S), include a host, and omit credentials/fragment")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("URL has an invalid port") from exc
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,79}", parameter):
        raise ValueError("parameter name is unsupported")
    if location == "fragment_query":
        fragment = urlsplit(parts.fragment)
        if not parts.fragment or fragment.fragment:
            raise ValueError("DOM URL needs a fragment query without a nested fragment")
        query = fragment.query
    else:
        query = parts.query
    if [name for name, _ in parse_qsl(query, keep_blank_values=True)].count(parameter) != 1:
        raise ValueError("URL must contain exactly one selected parameter in the chosen location")
    clean = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    host = f"[{parts.hostname}]:{port}" if ":" in parts.hostname else f"{parts.hostname}:{port}"
    return clean, host


def _bounded_browser(request: BrowserObservationRequest) -> BrowserObservationResult:
    return playwright_browser_observer(replace(request, max_requests=12))


def _browser_asset_paths(values: Sequence[str], target_path: str) -> tuple[str, ...]:
    """Accept only a few exact, same-origin browser asset paths."""
    if len(values) > 12:
        raise ValueError("at most 12 browser asset paths are allowed")
    paths: list[str] = []
    for path in values:
        if (
            not path.startswith("/")
            or "//" in path
            or any(char in path for char in "?#*%\\")
            or any(ord(char) <= 32 or ord(char) == 127 for char in path)
            or any(segment in {".", ".."} for segment in path.split("/"))
            or urlsplit(path).path != path
        ):
            raise ValueError("browser asset paths must be exact same-origin absolute paths")
        if path != target_path and path not in paths:
            paths.append(path)
    return tuple(paths)


def _browser_policy(
    policy: PolicyConfig, target_path: str, assets: tuple[str, ...]
) -> PolicyConfig:
    return replace(policy, allowed_url_paths=(target_path, *assets))


def _planned_target(
    url: str, parameter: str, mode: str = "reflected", input_location: str | None = None
) -> str:
    clean, host = _target(url, parameter, mode, input_location)
    parts = urlsplit(clean)
    return f"{parts.scheme}://{host}{parts.path}"


def _planned_request_matches(
    url: str,
    candidate: str,
    parameter: str,
    probe_id: str,
    mode: str = "reflected",
    input_location: str | None = None,
) -> bool:
    try:
        if _target(url, parameter, mode, input_location) != _target(
            candidate, parameter, mode, input_location
        ):
            return False
    except ValueError:
        return False
    before, after = urlsplit(url), urlsplit(candidate)
    if mode == "dom" and (input_location or "fragment_query") == "fragment_query":
        original_fragment, proposed_fragment = urlsplit(before.fragment), urlsplit(after.fragment)
        if before.query != after.query or original_fragment.path != proposed_fragment.path:
            return False
        original = parse_qsl(original_fragment.query, keep_blank_values=True)
        proposed = parse_qsl(proposed_fragment.query, keep_blank_values=True)
    else:
        original = parse_qsl(before.query, keep_blank_values=True)
        proposed = parse_qsl(after.query, keep_blank_values=True)
    return [(name, value) for name, value in original if name != parameter] == [
        (name, value) for name, value in proposed if name != parameter
    ] and any(name == parameter and probe_id in value for name, value in proposed)


class XssFlow:
    """Execute one program-owned plan from a verified benign marker response."""

    def __init__(
        self, url: str, parameter: str, mode: str, input_location: str | None = None
    ) -> None:
        self.url = url
        self.parameter = parameter
        self.mode = mode
        self.input_location = input_location or ("fragment_query" if mode == "dom" else "query")
        self.probe_id: str | None = None
        self.marker = "xssMarker" + uuid4().hex[:12]
        self.baseline_url = _replace_query(
            url, parameter, "xssBaseline" + uuid4().hex[:8], mode, self.input_location
        )
        self.marker_url = _replace_query(url, parameter, self.marker, mode, self.input_location)
        self.step = 0
        self.payload_attempted = False
        self.plan: dict[str, Any] = {}
        self.headers = {"Cache-Control": "no-cache", "Pragma": "no-cache"}

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        del tools
        step = self.step
        self.step += 1
        if step == 0:
            return _call(
                "baseline", "http_request", {"url": self.baseline_url, "headers": self.headers}
            )
        if step == 1:
            return _call(
                "marker", "http_request", {"url": self.marker_url, "headers": self.headers}
            )
        if step == 2:
            arguments = {
                "mode": self.mode,
                "marker_call_id": "marker",
                "marker": self.marker,
                "parameter": self.parameter,
            }
            if self.mode == "dom":
                arguments["input_location"] = self.input_location
            return _call(
                "plan",
                "xss_probe_plan",
                arguments,
            )
        if step == 3:
            ok, self.plan = _tool_result(messages, "plan")
            probes = self.plan.get("probes")
            plan_ready = (
                ok
                and self.plan.get("plan_status") == "ready"
                and self.plan.get("source_call_id") == "marker"
                and self.plan.get("mode") == self.mode
                and self.plan.get("max_probe_requests") == 1
                and self.plan.get("target")
                == _planned_target(self.url, self.parameter, self.mode, self.input_location)
                and (
                    self.mode != "dom"
                    or self.plan.get("input", {}).get("location") == self.input_location
                )
                and isinstance(probes, list)
                and len(probes) == 1
                and isinstance(probes[0], dict)
            )
            if not plan_ready:
                # A marker alone can document missing browser/payload evidence; no execution claim.
                return _call("verify", f"xss_verify_{self.mode}", self._verify_args("marker"))
            probe = probes[0]
            probe_id = probe.get("probe_id")
            request_args = probe.get("request_arguments")
            if (
                probe.get("request_tool") != "http_request"
                or not isinstance(probe_id, str)
                or not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id)
                or not isinstance(request_args, dict)
                or not isinstance(request_args.get("url"), str)
                or not _planned_request_matches(
                    self.url,
                    request_args["url"],
                    self.parameter,
                    probe_id,
                    self.mode,
                    self.input_location,
                )
            ):
                return _call("verify", f"xss_verify_{self.mode}", self._verify_args("marker"))
            self.probe_id = probe_id
            self.payload_attempted = True
            return _call(
                "probe",
                "http_request",
                {"url": request_args["url"], "headers": self.headers},
            )
        if step == 4 and self.payload_attempted:
            arguments = {
                "baseline_call_id": "baseline",
                "probe_call_id": "probe",
                "mode": self.mode,
                "probe_id": self.probe_id,
                "parameter": self.parameter,
            }
            if self.mode == "dom":
                arguments["input_location"] = self.input_location
            return _call(
                "browser",
                "xss_browser_probe",
                arguments,
            )
        if step == 5 and self.payload_attempted:
            ok, _ = _tool_result(messages, "browser")
            args = self._verify_args("probe")
            if ok:
                args["observation_call_id"] = "browser"
            return _call("verify", f"xss_verify_{self.mode}", args)
        return ModelResponse(
            Message("assistant", "Bounded XSS check finished."), FinishReason.STOP
        )

    def _verify_args(self, probe_call_id: str) -> dict[str, Any]:
        arguments = {
            "baseline_call_id": "baseline",
            "probe_call_id": probe_call_id,
            "probe_id": self.marker if probe_call_id == "marker" else self.probe_id,
            "parameter": self.parameter,
        }
        if self.mode == "dom":
            arguments["input_location"] = self.input_location
        return arguments


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--url", required=True, help="GET URL with one selected query or fragment-query parameter"
    )
    parser.add_argument("--parameter", help="Single selected parameter to replace")
    parser.add_argument("--mode", choices=("reflected", "dom", "stored"), default="reflected")
    parser.add_argument(
        "--dom-input",
        choices=("fragment-query", "query"),
        default="fragment-query",
        help="Where the DOM XSS input is read from (default: fragment-query)",
    )
    parser.add_argument(
        "--repeat-safe",
        action="store_true",
        help="Acknowledge that repeated GETs and browser reloads do not change target state",
    )
    parser.add_argument(
        "--browser-asset-path",
        action="append",
        default=[],
        metavar="/PATH",
        help="Exact same-origin static asset path to permit in browser observations (max 12)",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("work/xss-url-checks"))
    args = parser.parse_args(argv)

    if args.mode == "stored":
        required = "Stored needs a write template, later read/display path, approval, and cleanup."
        print(
            json.dumps(
                {"status": "unsupported_by_this_runner", "mode": args.mode, "required": required}
            )
        )
        return 2
    if not args.parameter:
        parser.error("--parameter is required")
    if args.mode != "dom" and args.dom_input != "fragment-query":
        parser.error("--dom-input query requires --mode dom")
    input_location = args.dom_input.replace("-", "_") if args.mode == "dom" else "query"
    try:
        clean_target, allowed_host = _target(args.url, args.parameter, args.mode, input_location)
        target_path = urlsplit(clean_target).path
        browser_asset_paths = _browser_asset_paths(args.browser_asset_path, target_path)
    except ValueError as exc:
        parser.error(str(exc))
    if not args.repeat_safe:
        parser.error("--repeat-safe is required: browser observation revisits and reloads the URL")

    run_tag = "xssRun" + uuid4().hex[:12]
    flow = XssFlow(args.url, args.parameter, args.mode, input_location)
    run_dir = args.out_dir / run_tag
    config = HarnessConfig(
        loop=LoopLimits(max_steps=7, max_tool_calls=6, repeat_call_limit=2, stop_after_findings=1),
        tools=ToolLimits(timeout_s=45, max_response_bytes=262_144),
        policy=PolicyConfig(
            allowed_hosts=(allowed_host,),
            allowed_url_paths=(target_path,),
            repeat_safe_get_targets=(clean_target,),
        ),
        log_dir=run_dir,
    )
    browser_policy = _browser_policy(config.policy, target_path, browser_asset_paths)
    store = TransactionStore()
    observations = XssObservationStore()
    tools = default_tools(
        store,
        config.tools,
        xss_observations=observations,
        xss_live_browser=True,
        xss_browser_policy=browser_policy,
        xss_browser_observer=_bounded_browser,
    )
    output = Harness(
        config, model=flow, tools=tools, store=store, xss_observations=observations
    ).run(
        "One GET query or fragment-query XSS check within the supplied endpoint only.",
        out_dir=run_dir,
        scan_check=f"{args.mode}_xss",
        scan_target=clean_target,
    )
    events = list(read_events(output.log_path))
    results = {
        event["data"]["call_id"]: event["data"]
        for event in events
        if event["event"] == "tool_result"
    }
    finding = output.result.findings[0] if output.result.findings else None
    summary = {
        "target": clean_target,
        "mode": args.mode,
        "input_location": input_location,
        "browser_asset_paths": list(browser_asset_paths),
        "parameter": args.parameter,
        "probe_id": flow.probe_id if flow.payload_attempted else None,
        "payload_attempted": flow.payload_attempted,
        "probe_plan": {
            "plan_status": flow.plan.get("plan_status"),
            "reason_code": flow.plan.get("reason_code"),
            "original_context": flow.plan.get("original_context"),
            "template_ids": [
                item.get("template_id")
                for item in flow.plan.get("probes", [])
                if isinstance(item, dict)
            ],
            "missing_evidence": flow.plan.get("missing_evidence", []),
        },
        "tool_statuses": {key: value.get("status") for key, value in results.items()},
        "verdict": finding.verdict.value if finding else "REVIEW",
        "reason_code": finding.reason_code if finding else "NO_VERIFIER_FINDING",
        "missing_evidence": list(finding.missing_evidence) if finding else ["verifier finding"],
        "evidence_call_ids": [item.call_id for item in finding.evidence] if finding else [],
        "stop_reason": output.result.stop_reason.value,
        "artifacts": {
            "events": str(output.log_path),
            "transactions": str(output.transactions_path),
            "browser_observations": str(output.browser_observations_path),
            "report_json": str(output.reports.get("json")),
            "report_markdown": str(output.reports.get("markdown")),
        },
    }
    run_dir.mkdir(parents=True, exist_ok=True)
    summary_path = run_dir / "summary.json"
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {**summary, "artifacts": {**summary["artifacts"], "summary": str(summary_path)}},
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if output.result.stop_reason.value == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
