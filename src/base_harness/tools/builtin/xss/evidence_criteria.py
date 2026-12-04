"""Shared, conservative browser signal criteria for XSS verdicts.

HTTP provenance, target matching, probe identity and event ordering are checked by
the individual verifier before this function is called. This module classifies only
the already-linked browser signals; it cannot turn a scanner candidate into proof.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any

from base_harness.types import Verdict

_PROBE_FIELDS = (
    "probe_before_render",
    "probe_after_render",
    "probe_after_reload",
)
_SIGNAL_FIELDS = (
    "literal_value_visible",
    "dom_element_created",
    "probe_executed",
    "reproduced_after_reload",
)
_BASELINE_FIELDS = (
    "baseline_probe_executed",
    "baseline_dom_element_created",
    "baseline_literal_value_visible",
    "baseline_reproduced_after_reload",
    "baseline_observation_complete",
)


@dataclass(frozen=True, slots=True)
class BrowserProof:
    verdict: Verdict
    reason_code: str


class _InlineScriptText(HTMLParser):
    """Collect raw inline JavaScript, excluding comments and external scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.scripts: list[str] = []
        self._current: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "script":
            return
        attributes = dict(attrs)
        script_type = (attributes.get("type") or "").strip().lower()
        self._current = (
            []
            if "src" not in attributes
            and script_type in {"", "text/javascript", "application/javascript"}
            else None
        )

    def handle_data(self, data: str) -> None:
        if self._current is not None:
            self._current.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._current is not None:
            self.scripts.append("".join(self._current))
            self._current = None


def _simple_function_string_sink(script: str, original_value: str) -> bool:
    """Recognize the same flat function and final assignment as the planner."""
    if any(token in script for token in ("//", "/*", "*/", "`", "\\", "<", ">")):
        return False
    function = re.compile(
        r"\bfunction\s+[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"\(\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"(?:,\s*[A-Za-z_$][A-Za-z0-9_$]*\s*)*)?\)\s*"
        r"\{(?P<body>[^{}]*)\}",
        flags=re.DOTALL,
    )
    literal = f"'{original_value}'"
    matches = [match for match in function.finditer(script) if literal in match.group("body")]
    if len(matches) != 1:
        return False
    match = matches[0]
    quote: str | None = None
    for char in script[: match.start()]:
        if char in {"'", '"'}:
            if quote is None:
                quote = char
            elif quote == char:
                quote = None
    if quote is not None or (
        script[: match.start()].count("{") != script[: match.start()].count("}")
    ):
        return False
    assignment = re.compile(
        r"\s*(?:(?:const|let|var)\s+)?[A-Za-z_$][A-Za-z0-9_$.]*\s*=\s*"
        r"(?:'[^'\\]*'\s*\+\s*)?"
        rf"'{re.escape(original_value)}'\s*;\s*\Z",
        flags=re.DOTALL,
    )
    return assignment.fullmatch(match.group("body")) is not None


def _first_declaration_literal(script: str, original_value: str) -> tuple[int, int] | None:
    """Locate only a complete literal in the first top-level declaration."""
    if any(token in script for token in ("//", "/*", "*/", "`", "\\", "<")):
        return None
    declaration = re.compile(
        r"\A\s*(?:const|let|var)[ \t]+[A-Za-z_$][A-Za-z0-9_$]*[ \t]*"
        rf"=[ \t]*(?P<literal>'{re.escape(original_value)}')[ \t]*;(?=\s|\Z)",
        flags=re.DOTALL,
    )
    match = declaration.match(script)
    return match.span("literal") if match is not None else None


def is_verified_script_top_level_string_probe(
    *, original_value: str, probe_value: str, probe_id: str,
    baseline_html: str, probe_html: str,
) -> bool:
    """Verify one fixed raw/weak-escape parity probe in a raw inline script.

    The browser execution signal is classified separately. A different server
    transformation, extra marker reflection, or changed sibling script fails
    this source-context check and remains REVIEW.
    """
    if (
        not isinstance(original_value, str) or not isinstance(probe_value, str)
        or not isinstance(probe_id, str)
        or re.fullmatch(r"[A-Za-z0-9_-]{8,80}", original_value) is None
        or re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id) is None
        or not isinstance(baseline_html, str) or not isinstance(probe_html, str)
        or probe_value != (
            "';window." + probe_id + "=1;//"
            + "\\';window." + probe_id + "=1;//"
        )
        or baseline_html.count(original_value) != 1
        or probe_id in baseline_html or probe_html.count(probe_id) != 2
    ):
        return False
    before, after = _InlineScriptText(), _InlineScriptText()
    before.feed(baseline_html)
    after.feed(probe_html)
    if len(before.scripts) != len(after.scripts):
        return False
    candidates = [
        (index, script, span)
        for index, script in enumerate(before.scripts)
        if (span := _first_declaration_literal(script, original_value)) is not None
    ]
    if len(candidates) != 1:
        return False
    index, script, (start, end) = candidates[0]
    if any(before.scripts[i] != after.scripts[i] for i in range(len(before.scripts)) if i != index):
        return False
    return any(
        after.scripts[index] == script[:start] + "'" + rendered + "'" + script[end:]
        for rendered in (probe_value, probe_value.replace("'", "\\'"))
    )


def is_verified_script_string_probe(
    *,
    original_value: str,
    probe_value: str,
    probe_id: str,
    baseline_html: str,
    probe_html: str,
    template_id: str | None = None,
) -> bool:
    """Verify the exact vetted breakout and raw single-quoted script reflection.

    This is a source-context gate, not browser execution proof. Both the tool
    verifier and report validator use it independently with linked HTTP data.
    """
    if (
        not isinstance(original_value, str)
        or not isinstance(probe_value, str)
        or not isinstance(probe_id, str)
        or not isinstance(baseline_html, str)
        or not isinstance(probe_html, str)
        or re.fullmatch(r"[A-Za-z0-9_-]{0,32}", original_value) is None
        or re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id) is None
    ):
        return False
    expressions = {
        "script_single_quote_function_breakout_variable_v1": f"window.{probe_id}=1",
        "script_single_quote_function_breakout_bracket_v1": f"window['{probe_id}']=1",
        "script_single_quote_function_breakout_global_v1": f"globalThis['{probe_id}']=1",
        "script_single_quote_function_breakout_self_v1": f"self['{probe_id}']=1",
        "script_single_quote_function_breakout_this_v1": f'this["{probe_id}"]=1',
    }
    if template_id is not None and template_id not in expressions:
        return False
    allowed = (expressions[template_id],) if template_id is not None else expressions.values()
    suffix = f";function __harness_resume_{probe_id}(){{var _='"
    if (
        not any(
            probe_value == original_value + "';}" + expression + suffix
            for expression in allowed
        )
        or probe_html.count(probe_value) != 1
    ):
        return False
    baseline_scripts, probe_scripts = _InlineScriptText(), _InlineScriptText()
    baseline_scripts.feed(baseline_html)
    probe_scripts.feed(probe_html)
    recognized = sum(
        _simple_function_string_sink(script, original_value)
        for script in baseline_scripts.scripts
    )
    return (
        recognized == 1
        and sum(script.count(f"'{probe_value}'") for script in probe_scripts.scripts) == 1
    )


def _simple_function_numeric_sink(script: str, original_value: str) -> tuple[int, int] | None:
    """Locate one final numeric assignment in a flat top-level function."""
    if any(token in script for token in ("//", "/*", "*/", "`", "\\", "<", ">")):
        return None
    function = re.compile(
        r"\bfunction\s+[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"\(\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"(?:,\s*[A-Za-z_$][A-Za-z0-9_$]*\s*)*)?\)\s*"
        r"\{(?P<body>[^{}]*)\}",
        flags=re.DOTALL,
    )
    assignment = re.compile(
        r"\s*(?:(?:const|let|var)\s+)?[A-Za-z_$][A-Za-z0-9_$.]*\s*=\s*"
        r"(?:'[^'\\]*'\s*\+\s*)?"
        rf"(?P<number>{re.escape(original_value)})\s*;\s*\Z",
        flags=re.DOTALL,
    )
    matches: list[tuple[int, int]] = []
    for match in function.finditer(script):
        body = match.group("body")
        if original_value not in body:
            continue
        quote: str | None = None
        for char in script[: match.start()]:
            if char in {"'", '"'}:
                if quote is None:
                    quote = char
                elif quote == char:
                    quote = None
        if quote is not None or (
            script[: match.start()].count("{") != script[: match.start()].count("}")
        ):
            return None
        assigned = assignment.fullmatch(body)
        if assigned is None:
            return None
        matches.append((
            match.start("body") + assigned.start("number"),
            match.start("body") + assigned.end("number"),
        ))
    return matches[0] if len(matches) == 1 else None


def is_verified_script_numeric_probe(
    *,
    original_value: str,
    probe_value: str,
    probe_id: str,
    baseline_html: str,
    probe_html: str,
    template_id: str | None = None,
) -> bool:
    """Independently verify an exact numeric-function breakout in raw inline JS."""
    if (
        not isinstance(original_value, str)
        or re.fullmatch(r"(?:0|[1-9][0-9]{0,11})", original_value) is None
        or not isinstance(probe_value, str)
        or not isinstance(probe_id, str)
        or re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id) is None
        or not isinstance(baseline_html, str)
        or not isinstance(probe_html, str)
    ):
        return False
    expressions = {
        "script_numeric_function_breakout_variable_v1": f"window.{probe_id}=1",
        "script_numeric_function_breakout_bracket_v1": f"window['{probe_id}']=1",
        "script_numeric_function_breakout_global_v1": f"globalThis['{probe_id}']=1",
        "script_numeric_function_breakout_self_v1": f"self['{probe_id}']=1",
        "script_numeric_function_breakout_this_v1": f'this["{probe_id}"]=1',
    }
    if template_id is not None and template_id not in expressions:
        return False
    allowed = (expressions[template_id],) if template_id is not None else expressions.values()
    if (
        not any(probe_value == original_value + ";}" + expression + ";{" for expression in allowed)
        or probe_html.count(probe_value) != 1
    ):
        return False
    baseline_scripts, probe_scripts = _InlineScriptText(), _InlineScriptText()
    baseline_scripts.feed(baseline_html)
    probe_scripts.feed(probe_html)
    candidates = [
        (script, span)
        for script in baseline_scripts.scripts
        if (span := _simple_function_numeric_sink(script, original_value)) is not None
    ]
    if len(candidates) != 1:
        return False
    script, (start, end) = candidates[0]
    expected = script[:start] + probe_value + script[end:]
    return sum(item == expected for item in probe_scripts.scripts) == 1


def classify_browser_proof(
    observation: Mapping[str, Any] | None,
    *,
    baseline_required: bool = False,
    verified_script_string_probe: bool = False,
    verified_script_numeric_probe: bool = False,
) -> BrowserProof:
    """Return PASS/FAIL only for complete and mutually consistent browser facts.

    The caller must first bind a trusted runtime observation to the correct HTTP
    request, response, target and unique probe. Synthetic observations are never
    accepted here. A PASS applies only to the observed value and display path.
    """
    incomplete = BrowserProof(Verdict.REVIEW, "XSS_BROWSER_INCOMPLETE")
    conflict = BrowserProof(Verdict.REVIEW, "XSS_BROWSER_CONFLICT")
    if observation is None or observation.get("source_kind") != "browser_runtime":
        return incomplete
    window = observation.get("observation_window_ms")
    if (
        observation.get("observation_complete") is not True
        or type(window) is not int
        or not 1000 <= window <= 10000
        or observation.get("blocked_requests") != 0
        or observation.get("response_modified") is not False
        or observation.get("devtools_injected") is not False
        or any(key not in observation for key in _PROBE_FIELDS)
        or any(type(observation.get(key)) is not bool for key in _SIGNAL_FIELDS)
    ):
        return incomplete
    if baseline_required:
        baseline_window = observation.get("baseline_observation_window_ms")
        if (
            any(type(observation.get(key)) is not bool for key in _BASELINE_FIELDS)
            or type(baseline_window) is not int
            or not 1000 <= baseline_window <= 10000
            or observation.get("baseline_probe_executed") is not False
            or observation.get("baseline_dom_element_created") is not False
            or observation.get("baseline_literal_value_visible") is not False
            or observation.get("baseline_reproduced_after_reload") is not True
            or observation.get("baseline_observation_complete") is not True
        ):
            return incomplete

    before = observation["probe_before_render"]
    after = observation["probe_after_render"]
    reload_value = observation["probe_after_reload"]
    if (
        observation.get("render_mode") == "html"
        and observation["dom_element_created"] is True
        and observation["probe_executed"] is True
        and observation["reproduced_after_reload"] is True
        and before is None
        and after not in (None, False, 0, "")
        and reload_value == after
    ):
        return BrowserProof(Verdict.FAIL, "XSS_BROWSER_EXECUTION")
    # A vetted inline-script breakout has no injected HTML element. The verifier
    # must first establish its exact payload and raw script-text reflection.
    if (
        (verified_script_string_probe or verified_script_numeric_probe)
        and baseline_required
        and observation.get("render_mode") == "undetermined"
        and observation["literal_value_visible"] is False
        and observation["dom_element_created"] is False
        and observation["probe_executed"] is True
        and observation["reproduced_after_reload"] is True
        and before is None
        and type(after) is int
        and after == 1
        and type(reload_value) is int
        and reload_value == 1
    ):
        return BrowserProof(Verdict.FAIL, "XSS_BROWSER_EXECUTION")
    if (
        observation.get("render_mode") == "text"
        and observation["literal_value_visible"] is True
        and observation["dom_element_created"] is False
        and observation["probe_executed"] is False
        and observation["reproduced_after_reload"] is True
        and before is None
        and after is None
        and reload_value is None
    ):
        return BrowserProof(Verdict.PASS, "XSS_BROWSER_SAFE_RENDER")
    return conflict
