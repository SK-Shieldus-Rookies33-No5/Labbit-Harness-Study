"""Bounded stored-XSS check for an operator supplied state-changing GET.

The application must provide one queryless, repeat-safe display URL. This
runner makes one approved GET write, then uses the Harness HTTP, browser and
generic stored-XSS verifier tools. It does not use an LLM API or retrieve flags.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

import httpx

from base_harness.app import Harness
from base_harness.audit import read_events
from base_harness.config import Approval, HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.xss.browser_runtime import (
    STATIC_ASSET_SUFFIXES,
    BrowserObservationRequest,
    BrowserObservationResult,
    BrowserObserver,
    playwright_browser_observer,
)
from base_harness.tools.builtin.xss.stateful_get import xss_stored_get_write_tool
from base_harness.tools.proxy_cookie_auth import (
    ProxyCookieCaptureError,
    capture_phpsessid_via_proxy,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EvidenceRef,
    Finding,
    FinishReason,
    Message,
    ModelResponse,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
)


def _call(call_id: str, name: str, arguments: dict[str, Any]) -> ModelResponse:
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall(call_id, name, arguments),)),
        FinishReason.TOOL_CALLS,
    )


def _tool_ok(messages: Sequence[Message], call_id: str) -> bool:
    for message in reversed(messages):
        if message.role == "tool" and message.tool_call_id == call_id:
            return message.content.startswith(f"[call_id={call_id} status=ok]")
    return False


def _tool_json(messages: Sequence[Message], call_id: str) -> dict[str, Any]:
    for message in reversed(messages):
        if message.role != "tool" or message.tool_call_id != call_id:
            continue
        if not _tool_ok(messages, call_id):
            return {}
        match = re.search(
            r"<<<UNTRUSTED_TOOL_OUTPUT [0-9a-f]+>>>\n(.*?)\n"
            r"<<<END_UNTRUSTED_TOOL_OUTPUT [0-9a-f]+>>>",
            message.content,
            re.DOTALL,
        )
        if match is None:
            return {}
        try:
            value = json.loads(match.group(1))
        except json.JSONDecodeError:
            return {}
        return value if isinstance(value, dict) else {}
    return {}


def _origin_and_path(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.fragment
    ):
        raise ValueError("URLs must use HTTP(S), include a host and omit credentials/fragment")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("URL has an invalid port") from exc
    path = parts.path or "/"
    if (
        not path.startswith("/")
        or path.startswith("//")
        or any(char in path for char in "%\\")
        or any(ord(char) <= 32 or ord(char) == 127 for char in path)
        or any(segment in {".", ".."} for segment in path.split("/"))
    ):
        raise ValueError("URL path must be an unambiguous absolute path")
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme}://{host}:{port}", path


def _validate_urls(write_url: str, parameter: str, read_url: str) -> tuple[str, str, str]:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,79}", parameter):
        raise ValueError("parameter name is unsupported")
    write_origin, write_path = _origin_and_path(write_url)
    read_origin, read_path = _origin_and_path(read_url)
    write_parts, read_parts = urlsplit(write_url), urlsplit(read_url)
    if write_origin != read_origin:
        raise ValueError("write and read URLs must have the same origin")
    if read_parts.query:
        raise ValueError("read URL must have no query; browser reload must not write")
    try:
        fields = parse_qsl(write_parts.query, keep_blank_values=True, strict_parsing=True)
    except ValueError as exc:
        raise ValueError("write URL needs one valid query field") from exc
    if len(fields) != 1 or fields[0][0] != parameter:
        raise ValueError("write URL must contain exactly the selected query parameter")
    host = write_origin.split("://", 1)[1]
    return host, write_path, read_path


def _probe_write_url(write_url: str, parameter: str, value: str) -> str:
    parts = urlsplit(write_url)
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path or "/", urlencode({parameter: value}), "")
    )


def _bounded_browser(request: BrowserObservationRequest) -> BrowserObservationResult:
    return playwright_browser_observer(replace(request, max_requests=12))


def _browser_asset_paths(values: Sequence[str], read_path: str) -> tuple[str, ...]:
    if len(values) > 12:
        raise ValueError("at most 12 browser asset paths are allowed")
    paths: list[str] = []
    for path in values:
        if (
            not path.startswith("/")
            or path.startswith("//")
            or any(char in path for char in "?#*%\\")
            or any(ord(char) <= 32 or ord(char) == 127 for char in path)
            or any(segment in {".", ".."} for segment in path.split("/"))
        ):
            raise ValueError("browser assets must be exact same-origin absolute paths")
        if Path(path).suffix.lower() not in STATIC_ASSET_SUFFIXES:
            raise ValueError("browser asset path needs a static file extension")
        if path != read_path and path not in paths:
            paths.append(path)
    return tuple(paths)


def _scoped_read_tool(
    spec: ToolSpec, read_url: str, *, auth_context_id: str = ""
) -> ToolSpec:
    """Retain the real HTTP tool, but make this runner's GET strictly read-only."""
    if spec.name != "http_request":
        raise ValueError("expected the Harness http_request tool")

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput | str:
        if (
            arguments.get("url") != read_url
            or arguments.get("method") != "GET"
            or arguments.get("auth_context_id", "") != auth_context_id
        ):
            return ToolOutput("only the exact repeat-safe read URL is allowed", is_error=True)
        return spec.handler(arguments, context)

    return replace(
        spec,
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "const": read_url},
                "method": {"type": "string", "const": "GET"},
                **(
                    {"auth_context_id": {"type": "string", "const": auth_context_id}}
                    if auth_context_id else {}
                ),
            },
            "required": ["url", "method", *(["auth_context_id"] if auth_context_id else [])],
            "additionalProperties": False,
        },
        handler=handler,
    )


def _baseline_check_tool(store: TransactionStore, read_url: str, probe_id: str) -> ToolSpec:
    def handler(arguments: dict[str, Any], context: ToolContext) -> str:
        record = store.get(context.run_id, "baseline")
        request = (record or {}).get("request") or {}
        response = (record or {}).get("response") or {}
        execution = (record or {}).get("execution") or {}
        body = response.get("body") or {}
        headers = response.get("headers") or []
        html_response = isinstance(headers, list) and any(
            isinstance(header, dict)
            and str(header.get("name", "")).lower() == "content-type"
            and str(header.get("value", "")).split(";", 1)[0].strip().lower()
            in {"text/html", "application/xhtml+xml"}
            for header in headers
        )
        ready = (
            "baseline" in context.evidence_ids
            and request.get("method") == "GET"
            and request.get("url") == read_url
            and type(response.get("status")) is int
            and 200 <= response["status"] < 300
            and execution.get("error") is None
            and execution.get("timeout") is False
            and body.get("state") == "captured"
            and body.get("truncated") is False
            and isinstance(body.get("text"), str)
            and probe_id not in body.get("text", "")
            and html_response
        )
        return json.dumps(
            {
                "ready": ready,
                "reason_code": "BASELINE_READY" if ready else "XSS_BASELINE_INCOMPLETE",
            }
        )

    return ToolSpec(
        name="xss_stored_baseline_check",
        description="Check a captured, complete pre-write GET before permitting a stored probe.",
        parameters={
            "type": "object",
            "properties": {"baseline_call_id": {"const": "baseline"}},
            "required": ["baseline_call_id"],
            "additionalProperties": False,
        },
        handler=handler,
    )


def _review_tool(read_url: str) -> ToolSpec:
    details = {
        "baseline": ("XSS_BASELINE_INCOMPLETE", "완전한 기준 조회 응답"),
        "write": ("XSS_WRITE_INCOMPLETE", "승인된 프로브 쓰기 HTTP 기록"),
        "read": ("XSS_READ_INCOMPLETE", "쓰기 후 동일 경로의 조회 기록"),
    }

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        stage = arguments["stage"]
        reason_code, missing = details[stage]
        evidence = tuple(
            EvidenceRef(call_id, label)
            for call_id, label in (
                ("baseline", "변경 전 조회"),
                ("write", "프로브 쓰기"),
                ("read", "쓰기 후 조회"),
            )
            if call_id in context.evidence_ids
        )
        finding = Finding(
            check="stored_xss",
            verdict=Verdict.REVIEW,
            title="저장형 XSS 점검",
            target=read_url,
            rationale="저장형 XSS 확인에 필요한 HTTP 증거가 완전하지 않아 점검을 중단했습니다.",
            evidence=evidence,
            reason_code=reason_code,
            missing_evidence=(missing,),
            limitations=("이 실행에서 확인된 경로와 요청에 한정합니다.",),
        )
        return ToolOutput(
            json.dumps({"verdict": "REVIEW", "reason_code": reason_code}), findings=(finding,)
        )

    return ToolSpec(
        name="xss_stored_review",
        description="Record REVIEW when a bounded stored XSS flow stops before verification.",
        parameters={
            "type": "object",
            "properties": {"stage": {"type": "string", "enum": list(details)}},
            "required": ["stage"],
            "additionalProperties": False,
        },
        handler=handler,
    )


class StoredGetFlow:
    """A fixed plan: baseline, one approved write, read, browser, verify."""

    def __init__(
        self, read_url: str, write_url: str, probe_id: str, auth_context_id: str = ""
    ) -> None:
        self.read_url = read_url
        self.write_url = write_url
        self.probe_id = probe_id
        self.auth_context_id = auth_context_id
        self.step = 0
        self.payload_attempted = False

    def _request(self, url: str) -> dict[str, str]:
        arguments = {"url": url, "method": "GET"}
        if self.auth_context_id:
            arguments["auth_context_id"] = self.auth_context_id
        return arguments

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        del tools
        step = self.step
        self.step += 1
        if step == 0:
            return _call("baseline", "http_request", self._request(self.read_url))
        if step == 1:
            return _call(
                "baseline_check", "xss_stored_baseline_check", {"baseline_call_id": "baseline"}
            )
        if step == 2:
            if _tool_json(messages, "baseline_check").get("ready") is not True:
                return _call("review", "xss_stored_review", {"stage": "baseline"})
            self.payload_attempted = True
            return _call("write", "xss_stored_get_write", self._request(self.write_url))
        if step == 3:
            if not _tool_ok(messages, "write"):
                return _call("review", "xss_stored_review", {"stage": "write"})
            return _call("read", "http_request", self._request(self.read_url))
        if step == 4:
            if not _tool_ok(messages, "read"):
                return _call("review", "xss_stored_review", {"stage": "read"})
            return _call(
                "browser",
                "xss_browser_observe_stored_generic",
                {
                    "baseline_call_id": "baseline",
                    "write_call_id": "write",
                    "read_call_id": "read",
                    "probe_id": self.probe_id,
                    "display_url": self.read_url,
                    **({"auth_context_id": self.auth_context_id} if self.auth_context_id else {}),
                },
            )
        if step == 5:
            arguments = {
                "baseline_call_id": "baseline",
                "write_call_id": "write",
                "read_call_id": "read",
                "probe_id": self.probe_id,
            }
            if _tool_ok(messages, "browser"):
                arguments["observation_call_id"] = "browser"
            return _call("verify", "xss_verify_stored_generic", arguments)
        return ModelResponse(
            Message("assistant", "Bounded stored XSS check finished."), FinishReason.STOP
        )


def main(
    argv: list[str] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    browser_observer: BrowserObserver | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write-url", required=True, help="GET URL with exactly one selected query parameter"
    )
    parser.add_argument(
        "--parameter", required=True, help="Query parameter to replace with one probe"
    )
    parser.add_argument("--read-url", required=True, help="Queryless repeat-safe display URL")
    parser.add_argument(
        "--allow-one-write", action="store_true", help="Approve exactly one state-changing GET"
    )
    parser.add_argument(
        "--repeat-safe-display",
        action="store_true",
        help="Declare read URL safe for browser reload",
    )
    parser.add_argument("--browser-asset-path", action="append", default=[], metavar="/PATH")
    parser.add_argument(
        "--capture-phpsessid-proxy", action="store_true",
        help="Capture one PHPSESSID from the authenticated, queryless display GET",
    )
    parser.add_argument(
        "--capture-auth-marker", metavar="TEXT",
        help="Nonsecret text unique to the authenticated HTML page; required with proxy capture",
    )
    parser.add_argument(
        "--capture-timeout", type=int, default=180, metavar="SECONDS",
        help="Wait 1..600 seconds for the exact proxied display GET (default: 180)",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("work/xss-stored-get-checks"))
    args = parser.parse_args(argv)
    if args.capture_phpsessid_proxy != bool(args.capture_auth_marker):
        parser.error("--capture-phpsessid-proxy requires --capture-auth-marker, and vice versa")
    if not args.allow_one_write:
        parser.error("--allow-one-write is required for a state-changing GET")
    if not args.repeat_safe_display:
        parser.error("--repeat-safe-display is required for browser reloads")
    try:
        host, write_path, read_path = _validate_urls(args.write_url, args.parameter, args.read_url)
        assets = _browser_asset_paths(args.browser_asset_path, read_path)
    except ValueError as exc:
        parser.error(str(exc))

    auth_store: AuthContextStore | None = None
    auth_context_id = ""
    if args.capture_phpsessid_proxy:
        auth_store = AuthContextStore()
        auth_context_id = "operator-session"
        try:
            capture_phpsessid_via_proxy(
                args.read_url, auth_store, auth_context_id,
                expected_marker=args.capture_auth_marker,
                timeout_s=args.capture_timeout,
                on_ready=lambda proxy_url, ca_file: print(
                    "Use a logged-in test browser profile through " + proxy_url
                    + "; trust the temporary CA " + ca_file
                    + ". Visit the exact queryless read URL.",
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

    probe_id = "__xss_probe_" + uuid4().hex[:12]
    payload = '<img src="data:image/png;base64,AA" onerror="window.' + probe_id + '=1">'
    exact_write_url = _probe_write_url(args.write_url, args.parameter, payload)
    run_dir = args.out_dir / ("xssStored" + uuid4().hex[:12])
    policy = PolicyConfig(
        allowed_hosts=(host,),
        allowed_url_paths=tuple(dict.fromkeys((write_path, read_path))),
        repeat_safe_get_targets=(args.read_url,),
        approvals=(
            Approval(
                approval_ref="one-stored-get-probe",
                tool="xss_stored_get_write",
                method="GET",
                url=exact_write_url,
                max_calls=1,
                note="Operator enabled one exact query-bound probe for this run.",
            ),
        ),
    )
    browser_policy = replace(policy, allowed_url_paths=(read_path, *assets))
    config = HarnessConfig(
        loop=LoopLimits(max_steps=7, max_tool_calls=6, repeat_call_limit=3, stop_after_findings=1),
        tools=ToolLimits(timeout_s=45, max_response_bytes=262_144),
        policy=policy,
        log_dir=run_dir,
    )
    store, observations = TransactionStore(), XssObservationStore()
    catalog = default_tools(
        store,
        config.tools,
        auth_store=auth_store,
        transport=transport,
        xss_observations=observations,
        xss_live_browser=True,
        xss_browser_policy=browser_policy,
        xss_browser_observer=browser_observer or _bounded_browser,
    )
    selected = {spec.name: spec for spec in catalog}
    raw_http = selected["http_request"]
    tools = [
        _scoped_read_tool(raw_http, args.read_url, auth_context_id=auth_context_id),
        xss_stored_get_write_tool(raw_http, exact_write_url, auth_context_id=auth_context_id),
        _baseline_check_tool(store, args.read_url, probe_id),
        selected["xss_browser_observe_stored_generic"],
        selected["xss_verify_stored_generic"],
        _review_tool(args.read_url),
    ]
    flow = StoredGetFlow(args.read_url, exact_write_url, probe_id, auth_context_id)
    output = Harness(
        config, model=flow, tools=tools, store=store, xss_observations=observations
    ).run(
        "One approved stored-XSS GET write and one repeat-safe display path.",
        out_dir=run_dir,
        scan_check="stored_xss",
        scan_target=args.read_url,
    )
    results = {
        event["data"]["call_id"]: event["data"]
        for event in read_events(output.log_path)
        if event["event"] == "tool_result"
    }
    finding = output.result.findings[0] if output.result.findings else None
    summary = {
        "target": args.read_url,
        "mode": "stored",
        "auth_mode": "proxy_captured_phpsessid" if auth_store is not None else "anonymous",
        "parameter": args.parameter,
        "payload_attempted": flow.payload_attempted,
        "probe_id": probe_id if flow.payload_attempted else None,
        "tool_statuses": {key: value.get("status") for key, value in results.items()},
        "verdict": finding.verdict.value if finding else "REVIEW",
        "reason_code": finding.reason_code if finding else "NO_VERIFIER_FINDING",
        "missing_evidence": list(finding.missing_evidence) if finding else ["verifier finding"],
        "evidence_call_ids": [ref.call_id for ref in finding.evidence] if finding else [],
        "stop_reason": output.result.stop_reason.value,
        "artifacts": {
            "events": str(output.log_path),
            "transactions": str(output.transactions_path),
            "browser_observations": str(output.browser_observations_path),
            "report_json": str(output.reports["json"]),
            "report_markdown": str(output.reports["markdown"]),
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
