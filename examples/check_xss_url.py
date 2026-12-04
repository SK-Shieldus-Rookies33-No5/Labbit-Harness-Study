"""Bounded reflected or query/fragment-query DOM XSS check for an operator supplied URL.

This example uses the real Harness HTTP, probe plan, browser, and verifier tools,
but fixes the call order so a model cannot expand the request scope. A URL by
itself does not establish that revisiting it is safe: --repeat-safe is required.
Only unambiguous same-origin static browser asset blocks can trigger up to two
additional checks; other incomplete evidence remains REVIEW.
"""

from __future__ import annotations

import argparse
import getpass
import json
import re
import subprocess
import sys
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

from base_harness.app import Harness
from base_harness.audit import read_events
from base_harness.config import Approval, HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.protocols import PolicyGuard
from base_harness.proxy_cookie_auth import (
    ProxyCookieCaptureError,
    capture_phpsessid_via_proxy,
)
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import XssObservationStore, default_tools
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.builtin.xss.browser_runtime import (
    REFLECTED_BROWSER_MAX_REQUESTS,
    STATIC_ASSET_SUFFIXES,
    BrowserObservationRequest,
    BrowserObservationResult,
    normalize_external_static_origin,
    playwright_browser_observer,
)
from base_harness.tools.builtin.xss.canary_tool import xss_canary_transfer_tool
from base_harness.tools.builtin.xss.filter_profile import make_calibration
from base_harness.tools.builtin.xss.goal_navigation import (
    valid_goal_path,
    xss_goal_navigation_tool,
)
from base_harness.tools.builtin.xss.payload_portfolio import MAX_EXPANDED_PROBES
from base_harness.tools.builtin.xss.probe_plan import _replace_fragment_marker, _replace_marker
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic.proxy import HttpForwardProxy, ProxyConfig
from base_harness.traffic.store import TrafficStore
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall


@contextmanager
def _goal_proxy_context(
    allowed_hosts: tuple[str, ...],
    guard: PolicyGuard,
    budget: NetworkRequestBudget,
    max_requests: int,
) -> Iterator[str]:
    """Compose the traffic proxy outside the XSS Tool implementation layer."""
    with (
        TrafficStore(":memory:", max_body_bytes=1) as traffic,
        HttpForwardProxy(
            traffic,
            allowed_hosts=allowed_hosts,
            guard=guard,
            run_id="xss-goal-browser",
            config=ProxyConfig(max_total_requests=max_requests),
            network_budget=budget,
        ) as proxy,
    ):
        yield proxy.proxy_url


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


def _tool_succeeded(messages: Sequence[Message], call_id: str) -> bool:
    for message in reversed(messages):
        if message.role == "tool" and message.tool_call_id == call_id:
            return message.content.startswith(f"[call_id={call_id} status=ok]")
    return False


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


def _preserved_query_value(url: str, parameter: str) -> str:
    """Keep one simple operator-supplied record key for a valid detail page."""
    values = [value for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True)
              if name == parameter]
    if len(values) != 1 or re.fullmatch(r"[A-Za-z0-9_-]{1,32}", values[0]) is None:
        raise ValueError(
            "preserved query value must be one simple 1..32 character record key"
        )
    return values[0]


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


def _raw_get_url_and_cookie(raw: str, origin: str) -> tuple[str, str]:
    """Read one Burp-style GET without letting its Cookie enter ToolCall arguments."""
    if not raw or len(raw) > 32_768 or "\r" in raw.replace("\r\n", ""):
        raise ValueError("raw request is empty, oversized, or has invalid line endings")
    try:
        base = urlsplit(origin)
        _ = base.port
    except ValueError as exc:
        raise ValueError("origin must be a valid HTTP(S) origin") from exc
    if (
        base.scheme not in {"http", "https"}
        or not base.hostname
        or base.username is not None
        or base.password is not None
        or base.path not in {"", "/"}
        or base.query
        or base.fragment
    ):
        raise ValueError("origin must be a bare HTTP(S) origin")
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    if body.strip():
        raise ValueError("text follows the GET headers; copy only Burp Request Raw")
    lines = head.split("\n")
    if len(lines) < 2 or len(lines) > 65:
        raise ValueError("raw request needs a request line and bounded headers")
    match = re.fullmatch(r"GET (\S+) HTTP/1\.[01]", lines[0])
    if match is None:
        raise ValueError(
            "first line is not a raw HTTP/1.x GET; copy Burp Request Raw after the prompt"
        )
    target = match.group(1)
    parts = urlsplit(target)
    if (
        not target.startswith("/")
        or target.startswith("//")
        or parts.scheme
        or parts.netloc
        or parts.fragment
        or "\\" in target
        or any(ord(char) < 32 or ord(char) == 127 for char in target)
    ):
        raise ValueError("raw request target must be a local path and query")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line or line[0].isspace() or ":" not in line:
            raise ValueError("raw request has an invalid or folded header")
        name, value = line.split(":", 1)
        key = name.lower()
        if (
            not re.fullmatch(r"[A-Za-z0-9-]+", name)
            or key in headers
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
        ):
            raise ValueError("raw request has duplicate or invalid headers")
        headers[key] = value.strip()
    if headers.get("host", "").lower() != base.netloc.lower():
        raise ValueError("raw Host and --origin must match exactly")
    if any(name in headers for name in ("authorization", "proxy-authorization", "x-api-key")):
        raise ValueError("raw request contains unsupported authentication headers")
    url = urlunsplit((base.scheme, base.netloc, parts.path or "/", parts.query, ""))
    return url, headers.get("cookie", "")


def _prompt_cookie_value(raw: str) -> str:
    """Accept a Cookie value or one copied Cookie header without logging it."""
    value = raw.strip()
    if "\r" in value or "\n" in value:
        raise ValueError("paste one Cookie line, not a full HTTP request")
    if re.match(r"(?i)^cookie\s*:", value):
        value = value.split(":", 1)[1].strip()
    if not value:
        raise ValueError("an authenticated Cookie value is required")
    return value


def _bounded_browser(request: BrowserObservationRequest) -> BrowserObservationResult:
    return playwright_browser_observer(
        replace(request, max_requests=REFLECTED_BROWSER_MAX_REQUESTS)
    )


def _browser_asset_paths(values: Sequence[str], target_path: str) -> tuple[str, ...]:
    """Accept a bounded list of exact, same-origin static browser asset paths."""
    if len(values) > 64:
        raise ValueError("at most 64 browser asset paths are allowed")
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
        if path != target_path and Path(path).suffix.lower() not in STATIC_ASSET_SUFFIXES:
            raise ValueError("browser asset path needs a static file extension")
        if path != target_path and path not in paths:
            paths.append(path)
    return tuple(paths)


def _browser_repeat_safe_read_paths(
    values: Sequence[str], target_path: str
) -> tuple[str, ...]:
    """Accept only operator-declared exact, queryless browser GET subrequest paths."""
    if len(values) > 8:
        raise ValueError("at most 8 repeat-safe browser read paths are allowed")
    paths: list[str] = []
    for path in values:
        if (
            not isinstance(path, str)
            or len(path) > 256
            or re.fullmatch(r"/[A-Za-z0-9/_~.\-]*", path) is None
            or path.startswith("//")
            or any(segment in {".", ".."} for segment in path.split("/"))
            or path == target_path
            or Path(path).suffix.lower() in STATIC_ASSET_SUFFIXES
        ):
            raise ValueError("browser read paths must be exact queryless dynamic paths")
        if path not in paths:
            paths.append(path)
    return tuple(paths)


def _browser_versioned_font_paths(
    values: Sequence[str], asset_paths: tuple[str, ...]
) -> tuple[str, ...]:
    """Accept only exact numeric-version font URLs already in the asset allowlist."""
    if len(values) > 8:
        raise ValueError("at most 8 versioned browser font paths are allowed")
    paths: list[str] = []
    for value in values:
        if not isinstance(value, str) or len(value) > 256:
            raise ValueError("versioned browser font URL must be an exact path and query")
        parts = urlsplit(value)
        if (
            parts.scheme
            or parts.netloc
            or parts.fragment
            or parts.path not in asset_paths
            or Path(parts.path).suffix.lower() not in {".woff", ".woff2", ".ttf"}
            or re.fullmatch(r"v=[0-9]+(?:\.[0-9]+){0,3}", parts.query) is None
            or value != f"{parts.path}?{parts.query}"
        ):
            raise ValueError(
                "versioned browser font URL must match an allowed font path and numeric v query"
            )
        if value not in paths:
            paths.append(value)
    return tuple(paths)


_MAX_REVIEW_ATTEMPTS = 3
_MAX_RECOVERY_ASSETS_PER_ATTEMPT = 8
_AUTO_RECOVERY_RESOURCE_TYPES = frozenset({"font", "image", "stylesheet"})
_AUTO_RECOVERY_SUFFIXES = frozenset(
    {
        ".css", ".gif", ".ico", ".jpeg", ".jpg", ".otf",
        ".png", ".svg", ".ttf", ".webp", ".woff", ".woff2",
    }
)


def _recoverable_browser_assets(
    browser_error: dict[str, Any] | None,
    allowed_paths: tuple[str, ...],
    target_path: str,
) -> tuple[str, ...]:
    """Return only exact static paths from an unambiguous same-origin browser block.

    Browser diagnostics aggregate request types and report at most 12 distinct paths.
    Unclear or truncated diagnostics must leave the XSS result at REVIEW.
    """
    if not browser_error or browser_error.get("reason_code") != "XSS_BROWSER_BLOCKED_REQUESTS":
        return ()
    blocked = browser_error.get("blocked_requests")
    reasons = browser_error.get("blocked_reason_counts")
    kinds = browser_error.get("blocked_resource_types")
    paths = browser_error.get("blocked_request_paths")
    if (
        type(blocked) is not int
        or blocked <= 0
        or not isinstance(reasons, dict)
        or reasons != {"path_not_allowed": blocked}
        or not isinstance(kinds, dict)
        or not kinds
        or not set(kinds).issubset(_AUTO_RECOVERY_RESOURCE_TYPES)
        or any(type(count) is not int or count <= 0 for count in kinds.values())
        or sum(kinds.values()) != blocked
        or not isinstance(paths, list)
        or not 0 < len(paths) < 12
        or any(not isinstance(path, str) for path in paths)
        or len(set(paths)) != len(paths)
        or any(Path(path).suffix.lower() not in _AUTO_RECOVERY_SUFFIXES for path in paths)
        or browser_error.get("blocked_other_origins")
    ):
        return ()
    try:
        all_paths = _browser_asset_paths([*allowed_paths, *paths], target_path)
    except ValueError:
        return ()
    new_paths = tuple(path for path in all_paths if path not in allowed_paths)
    if not new_paths or len(new_paths) > _MAX_RECOVERY_ASSETS_PER_ATTEMPT:
        return ()
    return new_paths


def _browser_asset_manifest(path: Path) -> list[str]:
    """Read an operator-reviewed path list from work/ without following it outside work/."""
    try:
        resolved = path.resolve(strict=True)
        if (
            not resolved.is_relative_to(Path("work").resolve())
            or not resolved.is_file()
            or resolved.stat().st_size > 16_384
        ):
            raise ValueError("browser asset manifest must be a small file under work/")
        lines = resolved.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValueError("browser asset manifest is unavailable or invalid") from exc
    if not lines or any(not line or line.strip() != line for line in lines):
        raise ValueError("browser asset manifest must contain one exact path per line")
    return lines


def _browser_external_static_origins(
    values: Sequence[str], target_url: str
) -> tuple[str, ...]:
    """Bound explicit third-party CSS/font origins before constructing network tools."""
    if len(values) > 4:
        raise ValueError("at most 4 external static origins are allowed")
    target = urlsplit(target_url)
    origins: list[str] = []
    for value in values:
        origin = normalize_external_static_origin(value)
        candidate = urlsplit(origin)
        if (
            target.scheme == candidate.scheme
            and target.hostname == candidate.hostname
            and (target.port or 443) == (candidate.port or 443)
        ):
            raise ValueError("use browser asset paths for the target origin")
        if origin not in origins:
            origins.append(origin)
    return tuple(origins)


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
        self,
        url: str,
        parameter: str,
        mode: str,
        input_location: str | None = None,
        auth_context_id: str = "",
        impact_max_cases: int = 0,
        marker_prefix: str = "",
        max_probes: int = 1,
        payload_portfolio: str = "core",
        canary_cookie_transfer: bool = False,
        deadline_monotonic: float | None = None,
        skip_template_ids: tuple[str, ...] = (),
        goal_url: str = "",
    ) -> None:
        if payload_portfolio not in {"core", "expanded"}:
            raise ValueError("payload_portfolio must be core or expanded")
        max_allowed = 3 if payload_portfolio == "core" else MAX_EXPANDED_PROBES
        if type(max_probes) is not int or not 1 <= max_probes <= max_allowed:
            raise ValueError(f"max_probes must be between 1 and {max_allowed}")
        if (
            not isinstance(skip_template_ids, tuple)
            or len(skip_template_ids) > max_allowed
            or any(
                not isinstance(item, str)
                or re.fullmatch(r"[a-z0-9_]{1,100}", item) is None
                for item in skip_template_ids
            )
        ):
            raise ValueError("skip_template_ids must contain bounded template IDs")
        self.url = url
        self.parameter = parameter
        self.mode = mode
        self.input_location = input_location or ("fragment_query" if mode == "dom" else "query")
        self.auth_context_id = auth_context_id
        self.impact_max_cases = impact_max_cases
        self.marker_prefix = marker_prefix
        self.max_probes = max_probes
        self.skip_template_ids = frozenset(skip_template_ids)
        self.planner_max_probes = min(max_allowed, max_probes + len(self.skip_template_ids))
        self.payload_portfolio = payload_portfolio
        self.canary_cookie_transfer = canary_cookie_transfer
        self.goal_url = goal_url
        self.goal_stage = ""
        self.goal_result: dict[str, Any] = {}
        self.deadline_monotonic = deadline_monotonic
        self.budget_stop_reason: str | None = None
        self.probe_id: str | None = None
        self.marker = "xssMarker" + uuid4().hex[:12]
        self.baseline_url = (
            url
            if marker_prefix
            else _replace_query(
                url, parameter, "xssBaseline" + uuid4().hex[:8], mode,
                self.input_location,
            )
        )
        self.marker_url = _replace_query(
            url, parameter, marker_prefix + self.marker, mode, self.input_location
        )
        self.calibration_url = _replace_query(
            url,
            parameter,
            marker_prefix + make_calibration(self.marker),
            mode,
            self.input_location,
        )
        self.calibrate = payload_portfolio == "expanded" and mode == "reflected"
        self.step = 0
        self.payload_attempted = False
        self.probe_entries: list[dict[str, str]] = []
        self.probe_history: list[dict[str, Any]] = []
        self.probe_index = 0
        self.remaining_probe_indices: list[int] = []
        self.probe_stage = ""
        self.confirmed_probe_ids: tuple[str, str] | None = None
        self.confirmed_probe_template = ""
        self.canary_stage = ""
        self.canary_result: dict[str, Any] = {}
        self.plan: dict[str, Any] = {}
        self.capability_plan: dict[str, Any] = {}
        self.capability_summary: dict[str, Any] = {}
        self.capability_cases: list[dict[str, str]] = []
        self.capability_index = 0
        self.capability_stage = ""
        self.headers = {"Cache-Control": "no-cache", "Pragma": "no-cache"}

    def _http_args(self, url: str) -> dict[str, Any]:
        arguments: dict[str, Any] = {"url": url, "headers": self.headers}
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
            return _call(
                "baseline", "http_request", self._http_args(self.baseline_url)
            )
        if step == 1:
            return _call(
                "marker", "http_request", self._http_args(self.marker_url)
            )
        if step == 2 and self.calibrate:
            return _call("calibration", "http_request", self._http_args(self.calibration_url))
        if step == (3 if self.calibrate else 2):
            arguments = {
                "mode": self.mode,
                "marker_call_id": "marker",
                "marker": self.marker,
                "parameter": self.parameter,
            }
            if self.mode == "dom":
                arguments["input_location"] = self.input_location
            if self.marker_prefix:
                arguments["marker_prefix"] = self.marker_prefix
            if self.planner_max_probes > 1:
                arguments["max_probes"] = self.planner_max_probes
            if self.payload_portfolio != "core":
                arguments["payload_portfolio"] = self.payload_portfolio
            if self.calibrate and _tool_succeeded(messages, "calibration"):
                arguments["calibration_call_id"] = "calibration"
            return _call(
                "plan",
                "xss_probe_plan",
                arguments,
            )
        if step == (4 if self.calibrate else 3):
            ok, self.plan = _tool_result(messages, "plan")
            probes = self.plan.get("probes")
            compact_plan = (
                self.plan.get("request_encoding") == "source_call_marker_replacement_v1"
            )
            plan_ready = (
                ok
                and self.plan.get("plan_status") == "ready"
                and self.plan.get("source_call_id") == "marker"
                and self.plan.get("mode") == self.mode
                and type(self.plan.get("max_probe_requests")) is int
                and 1 <= self.plan["max_probe_requests"] <= self.planner_max_probes
                and self.plan.get("target")
                == _planned_target(self.url, self.parameter, self.mode, self.input_location)
                and (
                    self.mode != "dom"
                    or self.plan.get("input", {}).get("location") == self.input_location
                )
                and isinstance(probes, list)
                and len(probes) == self.plan["max_probe_requests"]
                and all(isinstance(probe, dict) for probe in probes)
                and self.plan.get("request_encoding") in {
                    None, "source_call_marker_replacement_v1"
                }
                and (
                    not compact_plan
                    or (
                        self.payload_portfolio == "expanded"
                        and self.plan.get("replacement_marker") == self.marker
                        and self.plan.get("marker_prefix") == self.marker_prefix
                        and self.plan.get("auth_context_id") == self.auth_context_id
                    )
                )
            )
            if not plan_ready:
                # A marker alone can document missing browser/payload evidence; no execution claim.
                return _call("verify", f"xss_verify_{self.mode}", self._verify_args("marker"))
            parsed: list[dict[str, str]] = []
            seen_probe_ids: set[str] = set()
            for index, probe in enumerate(probes, 1):
                probe_id = probe.get("probe_id")
                if compact_plan:
                    value = probe.get("value")
                    if not isinstance(value, str) or len(value) > 1024:
                        break
                    planned_url = (
                        _replace_fragment_marker(
                            self.marker_url, self.parameter, self.marker, value
                        )
                        if self.input_location == "fragment_query"
                        else _replace_marker(
                            self.marker_url, self.parameter, self.marker, value,
                            marker_prefix=self.marker_prefix,
                        )
                    )
                else:
                    request_args = probe.get("request_arguments")
                    planned_url = (
                        request_args.get("url") if isinstance(request_args, dict) else None
                    )
                if (
                    probe.get("request_tool") != "http_request"
                    or not isinstance(probe_id, str)
                    or not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id)
                    or probe_id in seen_probe_ids
                    or not isinstance(planned_url, str)
                    or not _planned_request_matches(
                        self.url, planned_url, self.parameter,
                        probe_id, self.mode, self.input_location,
                    )
                ):
                    break
                seen_probe_ids.add(probe_id)
                suffix = "" if index == 1 else f"_{index}"
                parsed.append({
                    "probe_id": probe_id,
                    "template_id": str(probe.get("template_id", "")),
                    "family": str(
                        probe.get(
                            "family",
                            probe.get("expected_browser_signal", {}).get("dom_tag", ""),
                        )
                    ),
                    "variant_kind": str(probe.get("variant_kind", "core")),
                    "url": planned_url,
                    "http_id": "probe" + suffix,
                    "browser_id": "browser" + suffix,
                    "verify_id": "verify" + suffix,
                    "feedback_id": "feedback" + suffix,
                })
            if len(parsed) != len(probes):
                return _call("verify", f"xss_verify_{self.mode}", self._verify_args("marker"))
            self.probe_entries = [
                item for item in parsed
                if item["template_id"] not in self.skip_template_ids
            ][: self.max_probes]
            if not self.probe_entries:
                return _call("verify", f"xss_verify_{self.mode}", self._verify_args("marker"))
            self.remaining_probe_indices = list(range(1, len(self.probe_entries)))
            self.probe_id = self.probe_entries[0]["probe_id"]
            self.probe_stage = "await_http"
            if self._time_exhausted():
                self.budget_stop_reason = "time_budget"
                self.probe_stage = "done"
                return _call("verify", f"xss_verify_{self.mode}", self._verify_args("marker"))
            self.payload_attempted = True
            return _call(
                self.probe_entries[0]["http_id"],
                "http_request",
                self._http_args(self.probe_entries[0]["url"]),
            )
        if self.probe_stage and self.probe_stage != "done":
            return self._next_probe_call(messages)
        if self.goal_stage == "await_result":
            _, self.goal_result = _tool_result(messages, "goal_navigation")
            self.goal_stage = "done"
            return self._after_confirmed_execution("Goal navigation check finished.")
        if self.canary_stage == "await_result":
            _, self.canary_result = _tool_result(messages, "canary_transfer")
            self.canary_stage = "done"
            return ModelResponse(
                Message("assistant", "Synthetic cookie transfer check finished."),
                FinishReason.STOP,
            )
        if step >= 7 and self.capability_stage and self.capability_stage != "done":
            return self._next_capability_call(messages)
        return ModelResponse(
            Message("assistant", "Bounded XSS check finished."), FinishReason.STOP
        )

    def _next_probe_call(self, messages: Sequence[Message]) -> ModelResponse:
        current = self.probe_entries[self.probe_index]
        if self.probe_stage == "await_http":
            if not _tool_succeeded(messages, current["http_id"]):
                self.probe_stage = "done"
                return ModelResponse(
                    Message("assistant", "XSS probe HTTP request failed."), FinishReason.STOP
                )
            self.probe_stage = "await_browser"
            args = {
                "baseline_call_id": "baseline",
                "probe_call_id": current["http_id"],
                "mode": self.mode,
                "probe_id": current["probe_id"],
                "parameter": self.parameter,
            }
            if self.mode == "dom":
                args["input_location"] = self.input_location
            return _call(current["browser_id"], "xss_browser_probe", args)
        if self.probe_stage == "await_browser":
            ok, _ = _tool_result(messages, current["browser_id"])
            args = self._verify_args(current["http_id"], current["probe_id"])
            if ok:
                args["observation_call_id"] = current["browser_id"]
            self.probe_stage = "await_verify"
            return _call(current["verify_id"], f"xss_verify_{self.mode}", args)
        if self.probe_stage == "await_verify":
            ok, finding = _tool_result(messages, current["verify_id"])
            browser_ok = _tool_succeeded(messages, current["browser_id"])
            verdict = finding.get("verdict") if ok else "REVIEW"
            self.probe_history.append({
                "template_id": current["template_id"],
                "probe_id": current["probe_id"],
                "http_call_id": current["http_id"],
                "browser_call_id": current["browser_id"],
                "verify_call_id": current["verify_id"],
                "verdict": verdict if verdict in {"PASS", "FAIL", "REVIEW"} else "REVIEW",
                "reason_code": finding.get("reason_code") if ok else "XSS_VERIFIER_INCOMPLETE",
            })
            if verdict == "FAIL" and finding.get("reason_code") == "XSS_BROWSER_EXECUTION":
                self.confirmed_probe_ids = current["http_id"], current["browser_id"]
                self.confirmed_probe_template = current["template_id"]
                self.probe_id = current["probe_id"]
                self.probe_stage = "done"
                return self._after_confirmed_execution("Confirmed XSS execution.")
            if not browser_ok or not self.remaining_probe_indices:
                self.probe_stage = "done"
                return ModelResponse(
                    Message("assistant", "Bounded XSS probes finished."), FinishReason.STOP
                )
            if self.payload_portfolio == "core":
                if self._time_exhausted():
                    self.budget_stop_reason = "time_budget"
                    self.probe_stage = "done"
                    return ModelResponse(
                        Message("assistant", "XSS check stopped at the time budget."),
                        FinishReason.STOP,
                    )
                self.probe_index = self.remaining_probe_indices.pop(0)
                next_probe = self.probe_entries[self.probe_index]
                self.probe_id = next_probe["probe_id"]
                self.probe_stage = "await_http"
                return _call(
                    next_probe["http_id"], "http_request", self._http_args(next_probe["url"])
                )
            self.probe_stage = "await_feedback"
            return _call(
                current["feedback_id"],
                "xss_probe_feedback",
                {
                    "probe_call_id": current["http_id"],
                    "probe_id": current["probe_id"],
                    "parameter": self.parameter,
                },
            )
        if self.probe_stage == "await_feedback":
            ok, feedback = _tool_result(messages, current["feedback_id"])
            if ok and feedback.get("status") in {"OBSERVED", "UNKNOWN"}:
                self.probe_history[-1]["filter_feedback"] = {
                    key: feedback[key]
                    for key in (
                        "status", "reason_code", "exact_reflection",
                        "html_escaped_reflection", "tag_stripped_possible", "fingerprint",
                    )
                    if key in feedback
                }
            if self._time_exhausted():
                self.budget_stop_reason = "time_budget"
                self.probe_stage = "done"
                return ModelResponse(
                    Message("assistant", "XSS check stopped at the time budget."),
                    FinishReason.STOP,
                )
            self.probe_index = self._choose_next_probe(feedback if ok else {})
            next_probe = self.probe_entries[self.probe_index]
            self.probe_id = next_probe["probe_id"]
            self.probe_stage = "await_http"
            return _call(next_probe["http_id"], "http_request", self._http_args(next_probe["url"]))
        raise RuntimeError("invalid XSS probe stage")

    def _time_exhausted(self) -> bool:
        return self.deadline_monotonic is not None and time.monotonic() >= self.deadline_monotonic

    def _choose_next_probe(self, feedback: dict[str, Any]) -> int:
        """Prioritize a different family after filtering; never discard a candidate."""
        current = self.probe_entries[self.probe_index]
        attempted_ids = {item["probe_id"] for item in self.probe_history}
        attempted_families = [
            item["family"]
            for item in self.probe_entries
            if item["probe_id"] in attempted_ids
        ]
        escaped = feedback.get("html_escaped_reflection") is True
        stripped = feedback.get("tag_stripped_possible") is True
        preferred_kinds = {
            "tag_case", "tag_space", "tag_slash", "attr_quote", "attr_space",
            "entity_handler",
        }
        def score(index: int) -> tuple[int, int, int, int]:
            item = self.probe_entries[index]
            return (
                int(item["family"] == current["family"] and (escaped or stripped)),
                attempted_families.count(item["family"]),
                int(escaped and item["variant_kind"] not in preferred_kinds),
                index,
            )
        chosen = min(self.remaining_probe_indices, key=score)
        self.remaining_probe_indices.remove(chosen)
        return chosen

    def _finish_or_canary(self, text: str) -> ModelResponse:
        if self.canary_cookie_transfer and self.confirmed_probe_ids:
            probe_call_id, browser_call_id = self.confirmed_probe_ids
            self.canary_stage = "await_result"
            arguments = {
                "baseline_call_id": "baseline",
                "probe_call_id": probe_call_id,
                "observation_call_id": browser_call_id,
                "mode": self.mode,
                "parameter": self.parameter,
                "template_id": self.confirmed_probe_template,
                "probe_id": self.probe_id,
            }
            if self.mode == "dom":
                arguments["input_location"] = self.input_location
            return _call(
                "canary_transfer",
                "xss_canary_transfer",
                arguments,
            )
        return ModelResponse(Message("assistant", text), FinishReason.STOP)

    def _after_confirmed_execution(self, text: str) -> ModelResponse:
        if self.goal_url and not self.goal_stage and self.confirmed_probe_ids:
            probe_call_id, browser_call_id = self.confirmed_probe_ids
            self.goal_stage = "await_result"
            arguments = {
                "baseline_call_id": "baseline",
                "probe_call_id": probe_call_id,
                "browser_call_id": browser_call_id,
                "mode": self.mode,
                "parameter": self.parameter,
                "template_id": self.confirmed_probe_template,
                "probe_id": self.probe_id,
                "method": "GET",
                "goal_url": self.goal_url,
            }
            if self.mode == "dom":
                arguments["input_location"] = self.input_location
            return _call("goal_navigation", "xss_goal_navigation", arguments)
        if self.impact_max_cases and not self.capability_stage and self.confirmed_probe_ids:
            probe_call_id, browser_call_id = self.confirmed_probe_ids
            self.capability_stage = "await_plan"
            arguments = {
                "baseline_call_id": "baseline",
                "probe_call_id": probe_call_id,
                "observation_call_id": browser_call_id,
                "mode": self.mode,
                "parameter": self.parameter,
                "template_id": self.confirmed_probe_template,
                "probe_id": self.probe_id,
                "max_cases": self.impact_max_cases,
            }
            if self.mode == "dom":
                arguments["input_location"] = self.input_location
            return _call("cap_plan", "xss_capability_plan", arguments)
        return self._finish_or_canary(text)

    def _verify_args(self, probe_call_id: str, probe_id: str | None = None) -> dict[str, Any]:
        arguments = {
            "baseline_call_id": "baseline",
            "probe_call_id": probe_call_id,
            "probe_id": self.marker if probe_call_id == "marker" else probe_id or self.probe_id,
            "parameter": self.parameter,
        }
        if self.mode == "dom":
            arguments["input_location"] = self.input_location
        return arguments

    def _finish_capabilities(self) -> ModelResponse:
        self.capability_stage = "await_summary"
        return _call(
            "cap_summary", "xss_capability_summary", {"plan_call_id": "cap_plan"}
        )

    def _next_capability_call(self, messages: Sequence[Message]) -> ModelResponse:
        if self.capability_stage == "await_plan":
            ok, self.capability_plan = _tool_result(messages, "cap_plan")
            cases = self.capability_plan.get("cases")
            if (
                not ok
                or self.capability_plan.get("plan_status") != "ready"
                or not isinstance(cases, list)
                or not 1 <= len(cases) <= self.impact_max_cases
            ):
                self.capability_stage = "done"
                return self._finish_or_canary("XSS impact plan was not ready.")
            parsed: list[dict[str, str]] = []
            used_ids = {
                "baseline", "marker", "plan", "probe", "browser", "verify",
                "cap_plan", "cap_summary",
            }
            for case in cases:
                if not isinstance(case, dict):
                    break
                http_id = case.get("http_call_id")
                browser_id = case.get("browser_call_id")
                probe_id = case.get("probe_id")
                request = case.get("http_request")
                browser = case.get("xss_browser_probe")
                url = request.get("url") if isinstance(request, dict) else None
                if (
                    not isinstance(http_id, str)
                    or not re.fullmatch(r"cap_http_[a-f0-9]{12}", http_id)
                    or not isinstance(browser_id, str)
                    or not re.fullmatch(r"cap_browser_[a-f0-9]{12}", browser_id)
                    or not isinstance(probe_id, str)
                    or not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id)
                    or not isinstance(url, str)
                    or not isinstance(browser, dict)
                    or browser.get("baseline_call_id") != "baseline"
                    or browser.get("probe_call_id") != http_id
                    or browser.get("probe_id") != probe_id
                    or browser.get("mode") != self.mode
                    or browser.get("parameter") != self.parameter
                    or browser.get("input_location") != self.input_location
                    or not _planned_request_matches(
                        self.url, url, self.parameter, probe_id, self.mode, self.input_location
                    )
                    or http_id in used_ids
                    or browser_id in used_ids
                    or http_id == browser_id
                ):
                    break
                used_ids.update((http_id, browser_id))
                parsed.append(
                    {"http_id": http_id, "browser_id": browser_id, "probe_id": probe_id, "url": url}
                )
            if len(parsed) != len(cases):
                self.capability_stage = "done"
                return self._finish_or_canary("XSS impact plan did not pass scope checks.")
            self.capability_cases = parsed
            self.capability_stage = "await_http"
            first = parsed[0]
            return _call(first["http_id"], "http_request", self._http_args(first["url"]))
        if self.capability_stage == "await_http":
            current = self.capability_cases[self.capability_index]
            if not _tool_succeeded(messages, current["http_id"]):
                return self._finish_capabilities()
            self.capability_stage = "await_browser"
            args = {
                "baseline_call_id": "baseline",
                "probe_call_id": current["http_id"],
                "mode": self.mode,
                "input_location": self.input_location,
                "probe_id": current["probe_id"],
                "parameter": self.parameter,
            }
            return _call(current["browser_id"], "xss_browser_probe", args)
        if self.capability_stage == "await_browser":
            current = self.capability_cases[self.capability_index]
            ok, _ = _tool_result(messages, current["browser_id"])
            if not ok:
                return self._finish_capabilities()
            self.capability_index += 1
            if self.capability_index >= len(self.capability_cases):
                return self._finish_capabilities()
            self.capability_stage = "await_http"
            next_case = self.capability_cases[self.capability_index]
            return _call(next_case["http_id"], "http_request", self._http_args(next_case["url"]))
        if self.capability_stage == "await_summary":
            _, self.capability_summary = _tool_result(messages, "cap_summary")
            self.capability_stage = "done"
        return self._finish_or_canary("Bounded XSS impact characterization finished.")


def _run_attempt(
    args: argparse.Namespace,
    *,
    run_dir: Path,
    clean_target: str,
    allowed_host: str,
    target_path: str,
    input_location: str,
    browser_asset_paths: tuple[str, ...],
    browser_read_paths: tuple[str, ...],
    browser_query_paths: tuple[str, ...],
    versioned_font_paths: tuple[str, ...],
    external_static_origins: tuple[str, ...],
    marker_prefix: str,
    auth_store: AuthContextStore | None,
    auth_context_id: str,
    network_budget: NetworkRequestBudget | None = None,
) -> dict[str, Any]:
    """Run one evidence-linked XSS check with fresh per-attempt IDs and policy."""
    canary_enabled = getattr(args, "canary_cookie_transfer", False)
    goal_path = getattr(args, "goal_path", "") or ""
    if goal_path and not valid_goal_path(goal_path):
        raise ValueError("goal_path must be one exact queryless absolute path")
    clean_parts = urlsplit(clean_target)
    goal_url = (
        urlunsplit((clean_parts.scheme, clean_parts.netloc, goal_path, "", ""))
        if goal_path else ""
    )
    network_before = network_budget.snapshot() if network_budget is not None else None
    flow = XssFlow(
        args.url,
        args.parameter,
        args.mode,
        input_location,
        auth_context_id=auth_context_id,
        impact_max_cases=args.impact_max_cases if args.characterize_impact else 0,
        marker_prefix=marker_prefix,
        max_probes=args.max_probes,
        payload_portfolio=getattr(args, "payload_portfolio", "core"),
        canary_cookie_transfer=canary_enabled,
        deadline_monotonic=getattr(args, "deadline_monotonic", None),
        skip_template_ids=tuple(getattr(args, "skip_template_ids", ())),
        goal_url=goal_url,
    )
    adaptive = getattr(args, "payload_portfolio", "core") == "expanded"
    max_probe_calls = (
        3 + 3 * args.max_probes
        + int(adaptive and args.mode == "reflected")
        + (args.max_probes - 1 if adaptive else 0)
    )
    max_capability_calls = 2 + 2 * args.impact_max_cases if args.characterize_impact else 0
    max_tool_calls = (
        max_probe_calls + max_capability_calls + int(canary_enabled) + int(bool(goal_url))
    )
    config = HarnessConfig(
        loop=LoopLimits(
            max_steps=max_tool_calls + 1,
            max_tool_calls=max_tool_calls,
            repeat_call_limit=2,
            stop_after_findings=0,
        ),
        tools=ToolLimits(
            timeout_s=45,
            # The expanded planner returns the bounded catalog of probe values
            # so later attempts can be ranked from observed responses. Keep
            # room for catalog growth; source URLs are not repeated in the plan.
            max_output_chars=65_536 if adaptive else ToolLimits().max_output_chars,
            max_response_bytes=262_144,
        ),
        policy=PolicyConfig(
            allowed_hosts=(allowed_host,),
            allowed_url_paths=(target_path, goal_path) if goal_path else (target_path,),
            repeat_safe_get_targets=(clean_target,),
            approvals=(
                Approval(
                    approval_ref="xss-goal-" + uuid4().hex[:12],
                    tool="xss_goal_navigation",
                    method="GET",
                    url=goal_url,
                    max_calls=1,
                    note="Operator-selected exact same-origin goal path",
                ),
            ) if goal_url else (),
        ),
        log_dir=run_dir,
    )
    browser_policy = _browser_policy(config.policy, target_path, browser_asset_paths)

    def browser_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        return _bounded_browser(
            replace(
                request,
                external_static_origins=external_static_origins,
                repeat_safe_read_paths=browser_read_paths,
                repeat_safe_query_rules=tuple(
                    (path, (args.parameter,)) for path in browser_query_paths
                ),
                exact_display_or_queryless_get=True,
                versioned_font_paths=versioned_font_paths,
                network_budget=network_budget,
            )
        )

    store = TransactionStore()
    observations = XssObservationStore()
    tools = default_tools(
        store,
        config.tools,
        auth_store=auth_store,
        xss_observations=observations,
        xss_live_browser=True,
        xss_browser_policy=browser_policy,
        xss_browser_observer=browser_observer,
        xss_network_budget=network_budget,
    )
    if canary_enabled:
        tools.append(
            xss_canary_transfer_tool(
                store,
                observations,
                policy=browser_policy,
                auth_store=auth_store,
                external_static_origins=external_static_origins,
                versioned_font_paths=versioned_font_paths,
                network_budget=network_budget,
            )
        )
    if goal_url:
        goal_policy = replace(
            config.policy,
            allowed_url_paths=(target_path, goal_path, *browser_asset_paths),
        )
        tools.append(
            xss_goal_navigation_tool(
                store,
                observations,
                policy=goal_policy,
                goal_url=goal_url,
                auth_store=auth_store,
                static_asset_paths=browser_asset_paths,
                versioned_font_paths=versioned_font_paths,
                external_static_origins=external_static_origins,
                network_budget=network_budget,
                proxy_context_factory=_goal_proxy_context,
            )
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
    browser_error = None
    for browser_id in results:
        if re.fullmatch(r"browser(?:_[0-9]+)?", browser_id) is None:
            continue
        browser_result = results.get(browser_id, {})
        if browser_result.get("status") != "error":
            continue
        try:
            detail = json.loads(browser_result.get("content", ""))
        except (TypeError, json.JSONDecodeError):
            detail = None
        if isinstance(detail, dict) and detail.get("reason_code") in {
            "XSS_BROWSER_BLOCKED_REQUESTS",
            "XSS_BROWSER_TIMEOUT",
            "XSS_BROWSER_RUNTIME_ERROR",
            "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED",
        }:
            browser_error = {
                key: detail[key]
                for key in (
                    "reason_code",
                    "blocked_requests",
                    "blocked_request_paths",
                    "blocked_reason_counts",
                    "blocked_resource_types",
                    "blocked_other_origins",
                    "requests_seen",
                    "exception_type",
                    "limit",
                    "used",
                    "denied",
                )
                if key in detail
            }
            break
    findings = output.result.findings
    finding = max(
        findings,
        key=lambda item: {"PASS": 1, "REVIEW": 2, "FAIL": 3}[item.verdict.value],
        default=None,
    )
    attempted_probe_requests = sum(
        bool(re.fullmatch(r"probe(?:_[0-9]+)?", call_id))
        for call_id in results
    )
    requested_max_probes = getattr(args, "requested_max_probes", args.max_probes)
    skipped_applicable = {
        item.get("template_id")
        for item in flow.plan.get("probes", [])
        if isinstance(item, dict)
        and item.get("template_id") in flow.skip_template_ids
    }
    attempted_or_skipped = attempted_probe_requests + len(skipped_applicable)
    network_after = network_budget.snapshot() if network_budget is not None else None
    network_denied_in_run = bool(
        network_before is not None
        and network_after is not None
        and network_after["denied"] > network_before["denied"]
    )
    budget_stop_reason = (
        "network_request_budget" if network_denied_in_run else flow.budget_stop_reason
    )
    if (
        budget_stop_reason is None
        and args.max_probes < requested_max_probes
        and attempted_probe_requests >= args.max_probes
        and type(flow.plan.get("available_template_count")) is int
        and flow.plan["available_template_count"] > attempted_or_skipped
        and not (finding and finding.verdict.value == "FAIL")
    ):
        budget_stop_reason = "probe_request_budget"
    budget_exhausted = budget_stop_reason is not None
    verdict = finding.verdict.value if finding else "REVIEW"
    reason_code = finding.reason_code if finding else "NO_VERIFIER_FINDING"
    missing_evidence = list(finding.missing_evidence) if finding else ["verifier finding"]
    if budget_exhausted and verdict != "FAIL":
        verdict = "REVIEW"
        reason_code = "XSS_PROBE_BUDGET_EXHAUSTED"
        missing_evidence.append("예산 때문에 시도하지 못한 실행 확인 구문")
    summary = {
        "target": clean_target,
        "mode": args.mode,
        "input_location": input_location,
        "browser_asset_paths": list(browser_asset_paths),
        "browser_repeat_safe_read_paths": list(browser_read_paths),
        "browser_repeat_safe_query_paths": list(browser_query_paths),
        "browser_versioned_font_paths": list(versioned_font_paths),
        "browser_external_static_origins": list(external_static_origins),
        "parameter": args.parameter,
        "payload_portfolio": getattr(args, "payload_portfolio", "core"),
        "preserved_original_value": bool(marker_prefix),
        "input_source": (
            "raw_request_clipboard"
            if args.raw_request_clipboard
            else "raw_request_stdin" if args.raw_request_stdin else "url"
        ),
        "auth_mode": (
            "proxy_captured_phpsessid"
            if getattr(args, "capture_phpsessid_proxy", False)
            else "operator_session_cookie" if auth_store is not None else "anonymous"
        ),
        "probe_id": flow.probe_id if flow.payload_attempted else None,
        "payload_attempted": flow.payload_attempted,
        "probe_attempts": flow.probe_history,
        "probe_request_count": attempted_probe_requests,
        "network_request_budget": network_after,
        "network_requests_used": (
            network_after["used"] - network_before["used"]
            if network_after is not None and network_before is not None else None
        ),
        "budget_exhausted": budget_exhausted,
        "budget_stop_reason": budget_stop_reason,
        "probe_plan": {
            "plan_status": flow.plan.get("plan_status"),
            "reason_code": flow.plan.get("reason_code"),
            "original_context": flow.plan.get("original_context"),
            "filter_profile": flow.plan.get("filter_profile", {"status": "NOT_RUN"}),
            "selection_strategy": flow.plan.get("selection_strategy"),
            "available_template_count": flow.plan.get("available_template_count"),
            "planned_template_count": flow.plan.get("max_probe_requests", 0),
            "planned_new_template_count": len(flow.probe_entries),
            "skipped_template_ids": sorted(flow.skip_template_ids),
            "coverage_complete": (
                type(flow.plan.get("available_template_count")) is int
                and len(flow.probe_history) + len(skipped_applicable)
                >= flow.plan["available_template_count"]
            ),
            "template_ids": [
                item.get("template_id")
                for item in flow.plan.get("probes", [])
                if isinstance(item, dict)
            ],
            "attempted_template_ids": [
                item["template_id"] for item in flow.probe_history
            ],
            "missing_evidence": flow.plan.get("missing_evidence", []),
        },
        "tool_statuses": {key: value.get("status") for key, value in results.items()},
        "browser_error": browser_error,
        "verdict": verdict,
        "reason_code": reason_code,
        "missing_evidence": missing_evidence,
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
    if args.characterize_impact:
        xss_confirmed = finding is not None and finding.verdict.value == "FAIL"
        if not xss_confirmed:
            impact_reason = "XSS_NOT_CONFIRMED"
        elif flow.capability_plan.get("plan_status") == "REVIEW":
            impact_reason = flow.capability_plan.get("reason_code", "XSS_CAPABILITY_NOT_COMPLETED")
        else:
            impact_reason = "XSS_CAPABILITY_NOT_COMPLETED"
        summary["impact_characterization"] = (
            flow.capability_summary
            if flow.capability_summary.get("assessment") == "bounded_browser_capabilities"
            else {
                "status": "INCONCLUSIVE" if xss_confirmed else "NOT_RUN",
                "reason_code": impact_reason,
                "cases": [],
            }
        )
    if canary_enabled:
        xss_confirmed = finding is not None and finding.verdict.value == "FAIL"
        result = flow.canary_result
        if result.get("assessment") == "synthetic_cookie_transfer" and result.get(
            "status"
        ) in {"OBSERVED", "NOT_OBSERVED", "INCONCLUSIVE", "REVIEW"}:
            summary["canary_cookie_transfer"] = {
                key: result[key]
                for key in (
                    "assessment", "status", "reason_code", "observation_complete",
                    "baseline_attempted", "probe_attempted", "reload_attempted",
                    "collector_network_sent", "evidence_call_ids", "limitations",
                )
                if key in result
            }
        else:
            summary["canary_cookie_transfer"] = {
                "assessment": "synthetic_cookie_transfer",
                "status": "INCONCLUSIVE" if xss_confirmed else "NOT_RUN",
                "reason_code": (
                    "XSS_CANARY_NOT_COMPLETED" if xss_confirmed else "XSS_NOT_CONFIRMED"
                ),
                "collector_network_sent": False,
                "evidence_call_ids": [],
            }
    if goal_url:
        result = flow.goal_result
        confirmed = finding is not None and finding.verdict.value == "FAIL"
        if result.get("assessment") == "goal_navigation" and result.get("status") in {
            "OBSERVED", "NOT_OBSERVED", "INCONCLUSIVE", "REVIEW",
        }:
            summary["goal_navigation"] = {
                key: result[key]
                for key in (
                    "assessment", "status", "reason_code", "goal_path",
                    "observation_complete", "baseline_stayed_source",
                    "probe_reached_goal", "goal_response_status", "requests_seen",
                    "blocked_requests", "request_limit_reached",
                    "blocked_nonstatic_request", "blocked_before_goal",
                    "blocked_after_goal", "blocked_post_goal_xhr",
                    "blocked_disqualifying_request",
                    "blocked_request_details",
                    "source_probe_html_observed",
                    "source_script_preserved",
                    "browser_error_phase", "browser_error_type",
                    "evidence_call_ids", "limitations",
                )
                if key in result
            }
        else:
            summary["goal_navigation"] = {
                "assessment": "goal_navigation",
                "status": "INCONCLUSIVE" if confirmed else "NOT_RUN",
                "reason_code": "XSS_GOAL_NOT_COMPLETED" if confirmed else "XSS_NOT_CONFIRMED",
                "goal_path": goal_path,
                "evidence_call_ids": [],
            }
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--url", help="GET URL with one selected query or fragment-query parameter"
    )
    source.add_argument(
        "--raw-request-stdin",
        action="store_true",
        help="Read one captured HTTP/1.x GET request from stdin without storing the raw request",
    )
    source.add_argument(
        "--raw-request-clipboard",
        action="store_true",
        help="Wait for a fresh Burp Request Raw copy, then read the macOS clipboard",
    )
    parser.add_argument("--origin", help="HTTP(S) origin for a raw request, including its port")
    parser.add_argument("--parameter", help="Single selected parameter to replace")
    parser.add_argument("--mode", choices=("reflected", "dom", "stored"), default="reflected")
    parser.add_argument(
        "--goal-path",
        metavar="/EXACT/PATH",
        help="After verified XSS, separately observe navigation to one exact same-origin GET path",
    )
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
    auth_input = parser.add_mutually_exclusive_group()
    auth_input.add_argument(
        "--auth-cookie-prompt",
        action="store_true",
        help=(
            "Prompt privately for an existing authenticated Cookie header; "
            "never pass it as a CLI argument"
        ),
    )
    auth_input.add_argument(
        "--capture-phpsessid-proxy",
        action="store_true",
        help="Capture one PHPSESSID from an existing browser session via the scoped proxy",
    )
    parser.add_argument(
        "--capture-auth-marker",
        metavar="TEXT",
        help="Nonsecret text unique to the authenticated HTML page; required with proxy capture",
    )
    parser.add_argument(
        "--capture-timeout",
        type=int,
        default=180,
        metavar="SECONDS",
        help="Wait 1..600 seconds for the exact proxied GET (default: 180)",
    )
    parser.add_argument(
        "--browser-asset-path",
        action="append",
        default=[],
        metavar="/PATH",
        help="Exact same-origin static asset path to permit in browser observations (max 64)",
    )
    parser.add_argument(
        "--browser-asset-paths-file",
        type=Path,
        metavar="FILE",
        help="Operator-reviewed file under work/ with one exact static path per line",
    )
    parser.add_argument(
        "--browser-external-static-origin",
        action="append",
        default=[],
        metavar="HTTPS_ORIGIN",
        help="Explicit HTTPS origin for browser CSS/fonts only; no auth headers (max 4)",
    )
    parser.add_argument(
        "--browser-repeat-safe-read-path",
        action="append",
        default=[],
        metavar="/EXACT/PATH",
        help=(
            "Operator-confirmed same-origin dynamic browser subrequest path; "
            "GET without query only (max 8)"
        ),
    )
    parser.add_argument(
        "--browser-repeat-safe-query-path",
        action="append",
        default=[],
        metavar="/EXACT/PATH",
        help=(
            "Operator-confirmed same-origin GET API path using only the selected "
            "--parameter query key, with a query of at most 512 characters (max 8)"
        ),
    )
    parser.add_argument(
        "--browser-versioned-font-path",
        action="append",
        default=[],
        metavar="/FONT/PATH?v=VERSION",
        help=(
            "Exact same-origin GET font URL with numeric v query; "
            "path must be in asset list (max 8)"
        ),
    )
    parser.add_argument(
        "--auto-static-recovery",
        action="store_true",
        help=(
            "Retry a REVIEW at most twice after allowing exact same-origin static "
            "image, font, or stylesheet paths reported by the browser"
        ),
    )
    parser.add_argument(
        "--characterize-impact",
        action="store_true",
        help="After a verified XSS FAIL, run a bounded same-path syntax/capability profile",
    )
    parser.add_argument(
        "--max-probes", default="1", metavar="N|all",
        help="Vetted payloads per input; all selects the full applicable catalog (default: 1)",
    )
    parser.add_argument(
        "--payload-portfolio", choices=("core", "expanded"), default="core",
        help="Core templates or a bounded expanded portfolio inspired by the reference corpus",
    )
    parser.add_argument(
        "--probe-request-budget", type=int, default=64, metavar="N",
        help="Maximum active payload GETs for this run, across static retries (default: 64)",
    )
    parser.add_argument(
        "--network-request-budget", type=int, default=256, metavar="N",
        help=(
            "Maximum admitted HTTP Tool and routed browser requests, including "
            "navigation, reloads, and assets (default: 256)"
        ),
    )
    parser.add_argument(
        "--time-budget-seconds", type=float, default=600, metavar="SECONDS",
        help="Wall-clock cutoff for starting further payload probes (default: 600)",
    )
    parser.add_argument(
        "--canary-cookie-transfer", action="store_true",
        help="After verified XSS, test only a synthetic cookie transfer in the browser",
    )
    parser.add_argument(
        "--preserve-original-value",
        action="store_true",
        help=(
            "Keep a simple original query value in the baseline and prefix the marker/probe; "
            "use for a repeat-safe detail record whose response needs a valid key"
        ),
    )
    parser.add_argument(
        "--impact-max-cases",
        type=int,
        choices=range(1, 6),
        default=3,
        metavar="1..5",
        help="Maximum post-FAIL capability trials (default: 3; hard maximum: 5)",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("work/xss-url-checks"))
    args = parser.parse_args(argv)
    catalog_limit = 3 if args.payload_portfolio == "core" else MAX_EXPANDED_PROBES
    if args.max_probes == "all":
        args.max_probes = catalog_limit
    elif str(args.max_probes).isdigit() and 1 <= int(args.max_probes) <= catalog_limit:
        args.max_probes = int(args.max_probes)
    else:
        parser.error(f"--max-probes must be 1..{catalog_limit} or all")
    if (
        args.probe_request_budget < 1
        or not 1 <= args.network_request_budget <= 4096
        or not 0 < args.time_budget_seconds <= 86_400
    ):
        parser.error(
            "probe and network budgets must be positive; time budget must be within one day"
        )
    args.requested_max_probes = args.max_probes
    args.max_probes = min(args.max_probes, args.probe_request_budget)
    if args.capture_phpsessid_proxy != bool(args.capture_auth_marker):
        parser.error("--capture-phpsessid-proxy requires --capture-auth-marker, and vice versa")

    raw_cookie = ""
    raw_input_mode = args.raw_request_stdin or args.raw_request_clipboard
    if raw_input_mode:
        if not args.origin:
            parser.error("--origin is required with a raw request")
        if args.raw_request_clipboard:
            if not sys.stdin.isatty():
                parser.error("--raw-request-clipboard needs an interactive terminal")
            print(
                "Copy Burp Request Raw now; do not paste it here. Return and press Enter only.",
                file=sys.stderr,
            )
            try:
                input()
            except EOFError:
                parser.error("--raw-request-clipboard needs an interactive terminal")
            try:
                raw = subprocess.run(
                    ["pbpaste"],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=5,
                ).stdout
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                parser.error("could not read the macOS clipboard with pbpaste")
        else:
            raw = sys.stdin.read(32_769)
        try:
            args.url, raw_cookie = _raw_get_url_and_cookie(raw, args.origin)
        except ValueError as exc:
            parser.error(str(exc))
        finally:
            del raw
    elif args.origin:
        parser.error("--origin is used only with a raw request")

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
    if args.preserve_original_value and args.mode != "reflected":
        parser.error("--preserve-original-value requires --mode reflected")
    if args.goal_path and (args.mode != "reflected" or not valid_goal_path(args.goal_path)):
        parser.error("--goal-path needs reflected mode and one exact queryless path")
    input_location = args.dom_input.replace("-", "_") if args.mode == "dom" else "query"
    try:
        clean_target, allowed_host = _target(args.url, args.parameter, args.mode, input_location)
        marker_prefix = (
            _preserved_query_value(args.url, args.parameter)
            if args.preserve_original_value
            else ""
        )
        target_path = urlsplit(clean_target).path
        manifest_paths = (
            _browser_asset_manifest(args.browser_asset_paths_file)
            if args.browser_asset_paths_file
            else []
        )
        browser_asset_paths = _browser_asset_paths(
            [*args.browser_asset_path, *manifest_paths], target_path
        )
        browser_read_paths = _browser_repeat_safe_read_paths(
            args.browser_repeat_safe_read_path, target_path
        )
        browser_query_paths = _browser_repeat_safe_read_paths(
            args.browser_repeat_safe_query_path, target_path
        )
        if browser_query_paths and re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", args.parameter
        ) is None:
            raise ValueError(
                "--browser-repeat-safe-query-path requires a simple --parameter query key"
            )
        versioned_font_paths = _browser_versioned_font_paths(
            args.browser_versioned_font_path, browser_asset_paths
        )
        external_static_origins = _browser_external_static_origins(
            args.browser_external_static_origin, clean_target
        )
    except ValueError as exc:
        parser.error(str(exc))
    if not args.repeat_safe:
        parser.error("--repeat-safe is required: browser observation revisits and reloads the URL")

    auth_store: AuthContextStore | None = None
    auth_context_id = ""
    if raw_cookie and (args.auth_cookie_prompt or args.capture_phpsessid_proxy):
        parser.error("raw request already contains Cookie; omit the other authentication option")
    if raw_cookie or args.auth_cookie_prompt:
        try:
            cookie = (
                raw_cookie
                if raw_cookie
                else _prompt_cookie_value(
                    getpass.getpass("Cookie value or Cookie: header (hidden): ")
                )
            )
        except ValueError as exc:
            parser.error(str(exc))
        if not cookie:
            parser.error("an authenticated Cookie header is required")
        auth_store = AuthContextStore()
        auth_context_id = "operator-session"
        parts = urlsplit(clean_target)
        try:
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
                args.url,
                auth_store,
                auth_context_id,
                expected_marker=args.capture_auth_marker,
                timeout_s=args.capture_timeout,
                on_ready=lambda proxy_url, ca_file: print(
                    "Use a logged-in test browser profile through " + proxy_url
                    + "; trust the temporary CA " + ca_file
                    + " in that profile. Visit the exact supplied GET URL.",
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

    args.deadline_monotonic = time.monotonic() + args.time_budget_seconds
    network_budget = NetworkRequestBudget(args.network_request_budget)
    remaining_probe_budget = args.probe_request_budget
    history: list[dict[str, Any]] = []
    summary: dict[str, Any] | None = None
    active_assets = browser_asset_paths
    for attempt in range(1, _MAX_REVIEW_ATTEMPTS + 1):
        if (
            remaining_probe_budget <= 0
            or network_budget.remaining <= 0
            or time.monotonic() >= args.deadline_monotonic
        ):
            break
        args.max_probes = min(args.requested_max_probes, remaining_probe_budget)
        run_dir = args.out_dir / ("xssRun" + uuid4().hex[:12])
        summary = _run_attempt(
            args,
            run_dir=run_dir,
            clean_target=clean_target,
            allowed_host=allowed_host,
            target_path=target_path,
            input_location=input_location,
            browser_asset_paths=active_assets,
            browser_read_paths=browser_read_paths,
            browser_query_paths=browser_query_paths,
            versioned_font_paths=versioned_font_paths,
            external_static_origins=external_static_origins,
            marker_prefix=marker_prefix,
            auth_store=auth_store,
            auth_context_id=auth_context_id,
            network_budget=network_budget,
        )
        remaining_probe_budget -= summary["probe_request_count"]
        completed = summary["stop_reason"] == "completed"
        added_assets = (
            _recoverable_browser_assets(summary["browser_error"], active_assets, target_path)
            if (
                args.auto_static_recovery
                and completed
                and summary["verdict"] == "REVIEW"
                and attempt < _MAX_REVIEW_ATTEMPTS
                and remaining_probe_budget > 0
                and network_budget.remaining > 0
                and time.monotonic() < args.deadline_monotonic
            )
            else ()
        )
        if added_assets:
            recovery_action = "retry_static_browser_assets"
        elif summary["verdict"] in {"PASS", "FAIL"}:
            recovery_action = "verdict_final"
        elif not completed:
            recovery_action = "harness_stopped"
        elif attempt == _MAX_REVIEW_ATTEMPTS:
            recovery_action = "review_retry_limit"
        else:
            recovery_action = "review_requires_operator"
        run_dir.mkdir(parents=True, exist_ok=True)
        summary_path = run_dir / "summary.json"
        summary["artifacts"]["summary"] = str(summary_path)
        history.append(
            {
                "attempt": attempt,
                "verdict": summary["verdict"],
                "reason_code": summary["reason_code"],
                "browser_error_reason_code": (
                    summary["browser_error"].get("reason_code")
                    if summary["browser_error"] else None
                ),
                "action": recovery_action,
                "added_asset_paths": list(added_assets),
                "summary": str(summary_path),
            }
        )
        summary["recovery"] = {
            "auto_static_recovery_enabled": args.auto_static_recovery,
            "attempt_count": attempt,
            "max_attempts": _MAX_REVIEW_ATTEMPTS,
            "action": recovery_action,
            "history": list(history),
        }
        summary_path.write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        if not added_assets:
            break
        active_assets = _browser_asset_paths([*active_assets, *added_assets], target_path)

    if summary is None:
        budget_reason = (
            "network_request_budget" if network_budget.remaining <= 0
            else "probe_request_budget" if remaining_probe_budget <= 0
            else "time_budget"
        )
        print(json.dumps({
            "target": clean_target,
            "mode": args.mode,
            "parameter": args.parameter,
            "payload_attempted": False,
            "probe_request_count": 0,
            "network_request_budget": network_budget.snapshot(),
            "network_requests_used": 0,
            "budget_exhausted": True,
            "budget_stop_reason": budget_reason,
            "verdict": "REVIEW",
            "reason_code": "XSS_PROBE_BUDGET_EXHAUSTED",
            "missing_evidence": ["예산 때문에 시작하지 못한 실행"],
            "stop_reason": "budget_exhausted",
            "artifacts": {},
            "recovery": {
                "auto_static_recovery_enabled": args.auto_static_recovery,
                "attempt_count": 0,
                "max_attempts": _MAX_REVIEW_ATTEMPTS,
                "action": budget_reason,
                "history": [],
            },
        }, ensure_ascii=False, indent=2))
        return 1
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if completed else 1


if __name__ == "__main__":
    raise SystemExit(main())
