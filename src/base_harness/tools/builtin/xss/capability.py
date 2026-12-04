"""Bounded, evidence-linked XSS syntax and impact capability checks.

This module plans a small, fixed set of harmless browser probes after a
reflected/DOM XSS execution has already been established.  It never reads or
returns cookie values, sends data to another origin, or chooses payloads from
untrusted text.  The caller executes each planned HTTP and browser call through
the normal Tool Executor and Policy Guard, then asks the summary tool to read
the resulting same-run evidence.
"""

from __future__ import annotations

import json
import re
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from threading import RLock
from typing import Any
from uuid import uuid4

from base_harness.redaction import mask_url
from base_harness.tools.transactions import REFERENCE_KEY, TransactionStore
from base_harness.types import CompactionPolicy, ToolContext, ToolOutput, ToolSpec, Verdict

from .evidence_criteria import (
    classify_browser_proof,
    is_verified_script_numeric_probe,
    is_verified_script_string_probe,
)
from .http_chain import _sent_at
from .payload_portfolio import _SIGNAL, VettedTemplate, candidate_templates
from .probe_plan import _replace_fragment_marker, _replace_marker, _target
from .reflected_dom import _linked
from .verdict import XssObservationStore

MAX_CAPABILITY_CASES = 5
_TOKEN = re.compile(r"[a-f0-9]{12,32}\Z")
_SCRIPT_TEMPLATES = frozenset(
    {
        "script_single_quote_function_breakout_variable_v1",
        "script_single_quote_function_breakout_bracket_v1",
        "script_single_quote_function_breakout_global_v1",
    }
)
_NUMERIC_SCRIPT_TEMPLATES = frozenset(
    {
        "script_numeric_function_breakout_variable_v1",
        "script_numeric_function_breakout_bracket_v1",
        "script_numeric_function_breakout_global_v1",
    }
)
_SCRIPT_PREFIX = re.compile(r"[A-Za-z0-9_-]{0,32}\Z")
_NUMERIC_PREFIX = re.compile(r"(?:0|[1-9][0-9]{0,11})\Z")
_HTML_TEXT_TEMPLATES = {
    "html_text_script_variable_v1": "script",
    "html_text_img_onerror_variable_v1": "img",
    "html_text_svg_onload_variable_v1": "svg",
}
_ATTRIBUTE_TEMPLATE = re.compile(
    r"(?:input_value|data_attr|html_text_input_value)_"
    r"(?P<quote>single|double)_(?P<delivery>img_onerror|svg_onload|script)_variable_v1\Z"
)
_UNQUOTED_SVG_TEMPLATES = frozenset(
    {"html_text_svg_onload_variable_v1", "query_svg_onload_variable_v1", "fragment_svg_variable_v1"}
)


@dataclass(frozen=True, slots=True)
class CapabilityCase:
    case_id: str
    category: str
    template_id: str
    probe_id: str
    payload: str
    request_url: str
    http_call_id: str
    browser_call_id: str
    baseline_call_id: str
    mode: str
    input_location: str
    parameter: str
    auth_context_id: str = ""

    def http_arguments(self) -> dict[str, str]:
        args = {"url": self.request_url}
        if self.auth_context_id:
            args["auth_context_id"] = self.auth_context_id
        return args

    def browser_arguments(self) -> dict[str, str]:
        return {
            "baseline_call_id": self.baseline_call_id,
            "probe_call_id": self.http_call_id,
            "mode": self.mode,
            "input_location": self.input_location,
            "probe_id": self.probe_id,
            "parameter": self.parameter,
        }

    def public(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "category": self.category,
            "template_id": self.template_id,
            "probe_id": self.probe_id,
            "http_call_id": self.http_call_id,
            "browser_call_id": self.browser_call_id,
            "http_request": self.http_arguments(),
            "xss_browser_probe": self.browser_arguments(),
        }


@dataclass(frozen=True, slots=True)
class CapabilityPlan:
    plan_call_id: str
    target: str
    mode: str
    original_probe_call_id: str
    original_browser_call_id: str
    cases: tuple[CapabilityCase, ...]


@dataclass(frozen=True, slots=True)
class _CaseDefinition:
    case_id: str
    category: str
    contexts: frozenset[str]
    delivery: str


# Stable IDs and explicit context constraints make later vetted families easy to
# review.  A successful original delivery is reused for capability cases.
_CATALOG = (
    _CaseDefinition(
        "syntax_img_onerror", "syntax", frozenset({"html_text", "dom_fragment"}), "img"
    ),
    _CaseDefinition("syntax_script_string", "syntax", frozenset({"script_text"}), "same"),
    _CaseDefinition(
        "dom_read",
        "capability",
        frozenset({"html_text", "quoted_attr", "dom_query", "dom_fragment", "script_text"}),
        "same",
    ),
    _CaseDefinition(
        "script_visible_cookie_present",
        "capability",
        frozenset({"html_text", "quoted_attr", "dom_query", "dom_fragment", "script_text"}),
        "same",
    ),
    _CaseDefinition(
        "syntax_svg_onload", "syntax", frozenset({"html_text", "quoted_attr", "dom_query"}), "svg"
    ),
    _CaseDefinition(
        "same_origin_response_read",
        "capability",
        frozenset({"html_text", "quoted_attr", "dom_query", "dom_fragment", "script_text"}),
        "same",
    ),
)


def _portfolio_template(template_id: str, context_kind: str) -> VettedTemplate | None:
    if context_kind not in {"html_text", "quoted_attr", "dom_query", "dom_fragment"}:
        return None
    return next(
        (item for item in candidate_templates(context_kind) if item.template_id == template_id),
        None,
    )


def _context(
    template_id: str, mode: str, location: str, observed_value: str | None = None
) -> tuple[str, str, str]:
    """Return (context, original delivery, breakout quote) for a vetted template."""
    if mode == "reflected" and location == "query":
        if template_id in _HTML_TEXT_TEMPLATES:
            return "html_text", _HTML_TEXT_TEMPLATES[template_id], ""
        if template_id in _SCRIPT_TEMPLATES:
            return "script_text", "script_string", ""
        if template_id in _NUMERIC_SCRIPT_TEMPLATES:
            return "script_numeric", "script_numeric", ""
        if match := _ATTRIBUTE_TEMPLATE.fullmatch(template_id):
            return (
                "quoted_attr",
                {"img_onerror": "img", "svg_onload": "svg", "script": "script"}[match["delivery"]],
                "'" if match["quote"] == "single" else '"',
            )
        # Expanded IDs are shared between HTML text and quoted attributes.
        # The exact sent value supplies the quote; never guess a breakout.
        if isinstance(observed_value, str):
            if observed_value.startswith(("'>", '">')):
                if template := _portfolio_template(template_id, "quoted_attr"):
                    return "quoted_attr", template.tag, observed_value[0]
            elif template := _portfolio_template(template_id, "html_text"):
                return "html_text", template.tag, ""
    if mode == "dom" and location == "query":
        if template_id == "query_img_onerror_variable_v1":
            return "dom_query", "img", ""
        if template_id == "query_svg_onload_variable_v1":
            return "dom_query", "svg", ""
        if template := _portfolio_template(template_id, "dom_query"):
            return "dom_query", template.tag, ""
    if mode == "dom" and location == "fragment_query":
        if template_id == "fragment_svg_variable_v1":
            return "dom_fragment", "svg", ""
        if template_id == "fragment_img_onerror_variable_v1":
            return "dom_fragment", "img", ""
        if template := _portfolio_template(template_id, "dom_fragment"):
            return "dom_fragment", template.tag, ""
    raise ValueError("template does not match XSS mode")


def _wrap(delivery: str, quote: str, script: str) -> str:
    prefix = quote + ">" if quote else ""
    if delivery == "script":
        return prefix + f"<script>{script}</script>"
    if delivery == "img":
        return prefix + '<img src="data:image/png;base64,AA" onerror="' + script + '">'
    if delivery == "svg":
        return prefix + '<svg onload="' + script + '">'
    raise ValueError("unsupported delivery")


def _wrap_portfolio(template_id: str, context_kind: str, quote: str, script: str) -> str:
    """Reuse the exact confirmed markup spelling for a follow-up case."""
    template = _portfolio_template(template_id, context_kind)
    if template is None:
        raise ValueError("unsupported portfolio delivery")
    if quote not in {"", "'", '"'} or (quote and context_kind != "quoted_attr"):
        raise ValueError("unsupported portfolio breakout")
    if template.markup.count(_SIGNAL) != 1:
        raise ValueError("portfolio signal is ambiguous")
    return (quote + ">" if quote else "") + template.markup.replace(_SIGNAL, script)


def _script_string_value(prefix: str, probe_id: str, script: str, template_id: str) -> str:
    """Resume the validated top-level function without adding a script tag."""
    property_name = {
        "script_single_quote_function_breakout_variable_v1": f"window.{probe_id}",
        "script_single_quote_function_breakout_bracket_v1": f"window['{probe_id}']",
        "script_single_quote_function_breakout_global_v1": f"globalThis['{probe_id}']",
    }.get(template_id)
    if property_name is None or f"window.{probe_id}" not in script:
        raise ValueError("unsupported script-string capability template")
    script = script.replace(f"window.{probe_id}", property_name)
    return prefix + "';}" + script + ";function __harness_resume_" + probe_id + "(){var _='"


def _script(case_id: str, probe_id: str) -> str:
    variable = f"window.{probe_id}"
    if case_id.startswith("syntax_"):
        return variable + "=1"
    if case_id == "dom_read":
        return (
            variable + "=!!document.documentElement&&"
            "typeof document.documentElement.textContent==='string'"
        )
    if case_id == "script_visible_cookie_present":
        return (
            variable + "=(function(){try{return document.cookie.length>0}catch(e){return false}})()"
        )
    if case_id == "same_origin_response_read":
        # The only fetch is the current, operator-declared repeat-safe GET.  The
        # response body is discarded in the page; only a Boolean is observed.
        return (
            variable + "=false;fetch(location.href,{credentials:'same-origin',redirect:'error'})"
            ".then(r=>r.ok?r.text():Promise.reject()).then(t=>{"
            + variable
            + "=typeof t==='string'})"
            ".catch(()=>{" + variable + "=false})"
        )
    raise ValueError("unsupported capability case")


def _original_value(
    template_id: str,
    probe_id: str,
    mode: str,
    location: str,
    prefix: str = "",
    observed_value: str | None = None,
) -> str:
    context_kind, delivery, quote = _context(template_id, mode, location, observed_value)
    if template := _portfolio_template(template_id, context_kind):
        return template.render(probe_id, quote=quote)
    if template_id in _SCRIPT_TEMPLATES:
        return _script_string_value(prefix, probe_id, f"window.{probe_id}=1", template_id)
    if template_id in _NUMERIC_SCRIPT_TEMPLATES:
        expression = {
            "script_numeric_function_breakout_variable_v1": f"window.{probe_id}=1",
            "script_numeric_function_breakout_bracket_v1": f"window['{probe_id}']=1",
            "script_numeric_function_breakout_global_v1": f"globalThis['{probe_id}']=1",
        }[template_id]
        return prefix + ";}" + expression + ";{"
    # The original planner uses an unquoted SVG handler in these three
    # contexts. Keep that exact form when checking the verified HTTP record.
    if template_id in _UNQUOTED_SVG_TEMPLATES:
        return f"<svg onload=window.{probe_id}=1>"
    return _wrap(delivery, quote, f"window.{probe_id}=1")


def _observed_after_http(observation: dict[str, Any], record: dict[str, Any]) -> bool:
    sent = _sent_at(record)
    try:
        observed = datetime.fromisoformat(observation.get("observed_at", ""))
    except (TypeError, ValueError):
        return False
    return sent is not None and observed.tzinfo is not None and observed >= sent


def _observation_windows_valid(observation: dict[str, Any]) -> bool:
    baseline = observation.get("baseline_observation_window_ms")
    probe = observation.get("observation_window_ms")
    return (
        type(baseline) is int
        and 1000 <= baseline <= 10000
        and type(probe) is int
        and 1000 <= probe <= 10000
    )


def _validated_original(
    store: TransactionStore,
    observations: XssObservationStore,
    context: ToolContext,
    arguments: dict[str, Any],
    repeat_safe_targets: frozenset[str],
) -> tuple[str, str, str, str, str, str, str]:
    baseline_id = arguments["baseline_call_id"]
    probe_call_id = arguments["probe_call_id"]
    browser_call_id = arguments["observation_call_id"]
    mode = arguments["mode"]
    location = arguments.get("input_location") or (
        "query" if mode == "reflected" else "fragment_query"
    )
    parameter, template_id, probe_id = (
        arguments["parameter"],
        arguments["template_id"],
        arguments["probe_id"],
    )
    if (
        len({baseline_id, probe_call_id, browser_call_id}) != 3
        or any(
            id_ not in context.evidence_ids for id_ in (baseline_id, probe_call_id, browser_call_id)
        )
        or not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id)
    ):
        raise ValueError("same-run verified evidence is required")
    baseline, probe = (
        store.get(context.run_id, baseline_id),
        store.get(context.run_id, probe_call_id),
    )
    observation = observations.get(context.run_id, browser_call_id)
    if (
        baseline is None
        or probe is None
        or observation is None
        or any(
            record.get("run_id") != context.run_id
            or record.get("transaction_id") != call_id
            or REFERENCE_KEY in record
            for record, call_id in ((baseline, baseline_id), (probe, probe_call_id))
        )
    ):
        raise ValueError("same-run HTTP and browser evidence is required")
    original_url = probe.get("request", {}).get("url")
    baseline_url = baseline.get("request", {}).get("url")
    if (
        not isinstance(original_url, str)
        or not isinstance(baseline_url, str)
        or mask_url(original_url) != original_url
        or mask_url(baseline_url) != baseline_url
        or _target(original_url) not in repeat_safe_targets
        or (context.scan_target and _target(context.scan_target) != _target(original_url))
    ):
        raise ValueError("operator-confirmed repeat-safe target is required")
    try:
        value, missing = _linked(baseline, probe, mode, probe_id, parameter, location)
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("linked XSS HTTP evidence is required") from exc
    context_kind, _, _ = _context(template_id, mode, location, value)
    prefix = ""
    if template_id in _SCRIPT_TEMPLATES | _NUMERIC_SCRIPT_TEMPLATES and isinstance(value, str):
        suffix = _original_value(template_id, probe_id, mode, location)
        if value.endswith(suffix):
            prefix = value[: -len(suffix)]
        valid_prefix = (
            _SCRIPT_PREFIX.fullmatch(prefix)
            if template_id in _SCRIPT_TEMPLATES
            else _NUMERIC_PREFIX.fullmatch(prefix)
        )
        if valid_prefix is None:
            raise ValueError("vetted script prefix does not match HTTP evidence")
    if missing or value != _original_value(template_id, probe_id, mode, location, prefix, value):
        raise ValueError("vetted original probe does not match HTTP evidence")
    script_string_probe = False
    script_numeric_probe = False
    if template_id in _SCRIPT_TEMPLATES:
        baseline_html = baseline.get("response", {}).get("body", {}).get("text")
        probe_html = probe.get("response", {}).get("body", {}).get("text")
        script_string_probe = is_verified_script_string_probe(
            original_value=prefix,
            probe_value=value,
            probe_id=probe_id,
            baseline_html=baseline_html,
            probe_html=probe_html,
            template_id=template_id,
        )
        if not script_string_probe:
            raise ValueError("vetted script-text reflection is required")
    if template_id in _NUMERIC_SCRIPT_TEMPLATES:
        baseline_html = baseline.get("response", {}).get("body", {}).get("text")
        probe_html = probe.get("response", {}).get("body", {}).get("text")
        script_numeric_probe = is_verified_script_numeric_probe(
            original_value=prefix,
            probe_value=value,
            probe_id=probe_id,
            baseline_html=baseline_html,
            probe_html=probe_html,
            template_id=template_id,
        )
        if not script_numeric_probe:
            raise ValueError("vetted numeric script reflection is required")
    if (
        observation.get("source_kind") != "browser_runtime"
        or observation.get("observation_kind") != mode
        or observation.get("input_location") != location
        or observation.get("baseline_transaction_id") != baseline_id
        or observation.get("source_transaction_id") != probe_call_id
        or observation.get("baseline_url") != baseline_url
        or observation.get("display_url") != original_url
        or observation.get("observed_value") != value
        or observation.get("probe_id") != probe_id
        or not _observed_after_http(observation, probe)
        or classify_browser_proof(
            observation,
            baseline_required=True,
            verified_script_string_probe=script_string_probe,
            verified_script_numeric_probe=script_numeric_probe,
        ).verdict
        is not Verdict.FAIL
    ):
        raise ValueError("verified browser XSS execution is required")
    assert value is not None
    return context_kind, mode, location, original_url, baseline_id, value, prefix


def build_xss_capability_plan(
    store: TransactionStore,
    observations: XssObservationStore,
    context: ToolContext,
    arguments: dict[str, Any],
    *,
    repeat_safe_targets: tuple[str, ...],
    max_cases: int = 3,
    id_factory: Callable[[], str] = lambda: uuid4().hex,
) -> CapabilityPlan:
    """Build at most five fixed cases from a trusted same-run FAIL observation."""
    if type(max_cases) is not int or not 1 <= max_cases <= MAX_CAPABILITY_CASES:
        raise ValueError("invalid capability case budget")
    safe_targets = frozenset(filter(None, (_target(url) for url in repeat_safe_targets)))
    kind, mode, location, original_url, baseline_id, original_payload, prefix = _validated_original(
        store, observations, context, arguments, safe_targets
    )
    template_id = arguments["template_id"]
    original_delivery, quote = _context(template_id, mode, location, original_payload)[1:]
    expanded_original = _portfolio_template(template_id, kind) is not None
    auth_id = store.get(context.run_id, arguments["probe_call_id"])["request"].get(
        "auth_context_id", ""
    )
    if not isinstance(auth_id, str):
        raise ValueError("invalid authentication context")
    replace = _replace_fragment_marker if location == "fragment_query" else _replace_marker
    cases: list[CapabilityCase] = []
    seen_ids: set[str] = set()
    for definition in _CATALOG:
        if len(cases) >= max_cases:
            break
        if kind not in definition.contexts:
            continue
        if definition.category == "syntax" and definition.delivery == original_delivery:
            continue
        token = id_factory()[:12]
        if _TOKEN.fullmatch(token) is None or token in seen_ids:
            raise ValueError("invalid or duplicate case ID token")
        seen_ids.add(token)
        new_probe_id = "__xss_cap_" + token
        delivery = original_delivery if definition.delivery == "same" else definition.delivery
        script = _script(definition.case_id, new_probe_id)
        if delivery == "script_string":
            payload = _script_string_value(prefix, new_probe_id, script, template_id)
        elif definition.delivery == "same" and expanded_original:
            payload = _wrap_portfolio(template_id, kind, quote, script)
        else:
            payload = _wrap(delivery, quote, script)
        url = replace(original_url, arguments["parameter"], original_payload, payload)
        if url is None or _target(url) not in safe_targets or mask_url(url) != url:
            raise ValueError("capability URL changed outside confirmed input")
        cases.append(
            CapabilityCase(
                case_id=definition.case_id,
                category=definition.category,
                template_id=f"capability_{kind}_{delivery}_v1",
                probe_id=new_probe_id,
                payload=payload,
                request_url=url,
                http_call_id=f"cap_http_{token}",
                browser_call_id=f"cap_browser_{token}",
                baseline_call_id=baseline_id,
                mode=mode,
                input_location=location,
                parameter=arguments["parameter"],
                auth_context_id=auth_id,
            )
        )
    if not cases or len(cases) > max_cases:
        raise ValueError("capability case budget exceeded")
    return CapabilityPlan(
        plan_call_id=context.call_id,
        target=_target(original_url) or "",
        mode=mode,
        original_probe_call_id=arguments["probe_call_id"],
        original_browser_call_id=arguments["observation_call_id"],
        cases=tuple(cases),
    )


def summarize_xss_capabilities(
    store: TransactionStore,
    observations: XssObservationStore,
    plan: CapabilityPlan,
    context: ToolContext,
) -> dict[str, Any]:
    """Classify only linked runtime facts; false means not observed, not safe."""
    results: list[dict[str, Any]] = []
    for case in plan.cases:
        status = "INCONCLUSIVE"
        evidence_ids: list[str] = []
        record = store.get(context.run_id, case.http_call_id)
        observation = observations.get(context.run_id, case.browser_call_id)
        baseline = store.get(context.run_id, case.baseline_call_id)
        if (
            case.http_call_id in context.evidence_ids
            and record is not None
            and baseline is not None
            and record.get("run_id") == context.run_id
            and record.get("transaction_id") == case.http_call_id
            and REFERENCE_KEY not in record
            and record.get("request", {}).get("url") == case.request_url
        ):
            evidence_ids.append(case.http_call_id)
            try:
                value, missing = _linked(
                    baseline, record, case.mode, case.probe_id, case.parameter, case.input_location
                )
            except (ValueError, TypeError, AttributeError):
                value, missing = None, ["invalid HTTP chain"]
            linked = (
                not missing
                and value == case.payload
                and case.browser_call_id in context.evidence_ids
                and observation is not None
                and observation.get("source_kind") == "browser_runtime"
                and observation.get("observation_kind") == case.mode
                and observation.get("input_location") == case.input_location
                and observation.get("baseline_transaction_id") == case.baseline_call_id
                and observation.get("source_transaction_id") == case.http_call_id
                and observation.get("baseline_url") == baseline["request"]["url"]
                and observation.get("display_url") == case.request_url
                and observation.get("observed_value") == case.payload
                and observation.get("probe_id") == case.probe_id
                and _observed_after_http(observation, record)
                and _observation_windows_valid(observation)
                and observation.get("baseline_probe_executed") is False
                and observation.get("baseline_dom_element_created") is False
                and observation.get("baseline_literal_value_visible") is False
                and observation.get("baseline_reproduced_after_reload") is True
                and observation.get("baseline_observation_complete") is True
                and observation.get("observation_complete") is True
                and observation.get("blocked_requests") == 0
                and observation.get("response_modified") is False
                and observation.get("devtools_injected") is False
                and observation.get("reproduced_after_reload") is True
                and observation.get("probe_before_render") is None
            )
            if linked:
                after = observation.get("probe_after_render")
                reload_value = observation.get("probe_after_reload")
                executed = observation.get("probe_executed") is True
                expected_shape = (
                    observation.get("dom_element_created") is False
                    if case.template_id == "capability_script_text_script_string_v1"
                    else observation.get("dom_element_created") is True
                )
                if case.category == "syntax":
                    if (
                        executed
                        and expected_shape
                        and type(after) is int
                        and after == 1
                        and type(reload_value) is int
                        and reload_value == 1
                    ):
                        status = "OBSERVED"
                    elif (
                        observation.get("probe_executed") is False
                        and after is None
                        and reload_value is None
                    ):
                        status = "NOT_OBSERVED"
                elif (
                    executed
                    and expected_shape
                    and type(after) is bool
                    and type(reload_value) is bool
                    and after == reload_value
                ):
                    status = "OBSERVED" if after else "NOT_OBSERVED"
                evidence_ids.append(case.browser_call_id)
        results.append(
            {
                "case_id": case.case_id,
                "category": case.category,
                "status": status,
                "evidence_call_ids": evidence_ids,
            }
        )
    return {
        "xss_verdict": "FAIL",
        "assessment": "bounded_browser_capabilities",
        "target": plan.target,
        "cases": results,
        "limitations": [
            (
                "NOT_OBSERVED means this single syntax or capability was not observed; "
                "it is not a PASS verdict."
            ),
            (
                "A script-visible cookie check reports only whether document.cookie "
                "was nonempty; it does not prove session theft or expose values."
            ),
            (
                "The same-origin read check fetches only a successful response from "
                "the current repeat-safe page, discards its body, and does not "
                "establish access to protected data."
            ),
        ],
    }


def xss_capability_tools(
    store: TransactionStore,
    observations: XssObservationStore,
    *,
    repeat_safe_targets: tuple[str, ...] = (),
    id_factory: Callable[[], str] = lambda: uuid4().hex,
) -> tuple[ToolSpec, ToolSpec]:
    """Create plan/summary ToolSpecs sharing bounded per-run plan state."""
    plans: OrderedDict[str, CapabilityPlan] = OrderedDict()
    lock = RLock()

    def plan_handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        try:
            plan = build_xss_capability_plan(
                store,
                observations,
                context,
                arguments,
                repeat_safe_targets=repeat_safe_targets,
                max_cases=arguments.get("max_cases", 3),
                id_factory=id_factory,
            )
        except (ValueError, TypeError, KeyError, AttributeError):
            return ToolOutput(
                json.dumps(
                    {
                        "plan_status": "REVIEW",
                        "reason_code": "XSS_CAPABILITY_PROOF_INCOMPLETE",
                        "cases": [],
                    }
                ),
            )
        with lock:
            if context.run_id in plans:
                return ToolOutput(
                    json.dumps(
                        {
                            "plan_status": "REVIEW",
                            "reason_code": "XSS_CAPABILITY_PLAN_LIMIT",
                            "cases": [],
                        }
                    ),
                )
            if len(plans) >= 32:
                plans.popitem(last=False)
            plans[context.run_id] = plan
        return ToolOutput(
            json.dumps(
                {
                    "plan_status": "ready",
                    "reason_code": "XSS_CAPABILITY_PLAN_READY",
                    "plan_call_id": context.call_id,
                    "target": plan.target,
                    "mode": plan.mode,
                    "max_cases": len(plan.cases),
                    "cases": [case.public() for case in plan.cases],
                },
                ensure_ascii=False,
            )
        )

    def summary_handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        with lock:
            plan = plans.get(context.run_id)
            if (
                plan is None
                or plan.plan_call_id != arguments["plan_call_id"]
                or plan.plan_call_id not in context.evidence_ids
            ):
                return ToolOutput("same-run capability plan missing", is_error=True)
            del plans[context.run_id]
        summary = summarize_xss_capabilities(store, observations, plan, context)
        return ToolOutput(json.dumps(summary, ensure_ascii=False))

    schema = {
        "type": "object",
        "properties": {
            "baseline_call_id": {"type": "string", "minLength": 1},
            "probe_call_id": {"type": "string", "minLength": 1},
            "observation_call_id": {"type": "string", "minLength": 1},
            "mode": {"type": "string", "enum": ["reflected", "dom"]},
            "input_location": {"type": "string", "enum": ["query", "fragment_query"]},
            "parameter": {"type": "string", "minLength": 1},
            "template_id": {"type": "string", "minLength": 1},
            "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
            "max_cases": {"type": "integer", "minimum": 1, "maximum": MAX_CAPABILITY_CASES},
        },
        "required": [
            "baseline_call_id",
            "probe_call_id",
            "observation_call_id",
            "mode",
            "parameter",
            "template_id",
            "probe_id",
        ],
        "additionalProperties": False,
    }
    return (
        ToolSpec(
            name="xss_capability_plan",
            description=(
                "Plan at most five fixed same-path XSS syntax and Boolean browser "
                "capability checks after a verified reflected/DOM XSS FAIL. "
                "No requests are sent."
            ),
            parameters=schema,
            handler=plan_handler,
            compaction=CompactionPolicy(
                mode="structured",
                preserve_paths=(
                    "/plan_status",
                    "/reason_code",
                    "/plan_call_id",
                    "/target",
                    "/mode",
                    "/cases/*/case_id",
                    "/cases/*/template_id",
                    "/cases/*/probe_id",
                    "/cases/*/http_call_id",
                    "/cases/*/browser_call_id",
                    "/cases/*/http_request",
                    "/cases/*/xss_browser_probe",
                ),
            ),
        ),
        ToolSpec(
            name="xss_capability_summary",
            description=(
                "Summarize same-run linked HTTP and browser observations for the "
                "fixed capability plan without returning secrets or raw browser values."
            ),
            parameters={
                "type": "object",
                "properties": {"plan_call_id": {"type": "string", "minLength": 1}},
                "required": ["plan_call_id"],
                "additionalProperties": False,
            },
            handler=summary_handler,
        ),
    )
