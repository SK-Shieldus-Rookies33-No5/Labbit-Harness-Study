"""Shared XSS workflow checks and managed fire contracts.

This checks plans and aggregate fitting; it never enlarges a permission or a budget.
Discovery-only workers remain valid with a single approved GET.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import replace
from typing import Any, Protocol
from urllib.parse import urlsplit, urlunsplit

from base_harness.types import (
    PERMISSION_REQUEST_TOOLS,
    ExplorationState,
    IntentTask,
    ObjectiveSpec,
    PlannerDecision,
)

XSS_FIRE_PROBE_RE = re.compile(r"__xss_fire_[0-9a-f]{32}\Z")


class XssFireError(ValueError):
    """A bounded, public-safe error from a probe or fire operation."""

    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


class XssFireStoreProtocol(Protocol):
    """Operations that managed XSS tools need from durable fire storage."""

    def issue_probe(
        self, *, run_id: str, worker_run_id: str, candidate_id: str = "",
        template_id: str = "", ttl_seconds: int = 30 * 86_400,
    ) -> dict[str, Any]: ...

    def get_probe(self, probe_id: str) -> dict[str, Any] | None: ...

    def bind_request(
        self, probe_id: str, *, request_call_id: str, method: str, url: str,
        location: str, parameter: str, request_sha256: str | None = None,
        delivery_state: str = "sent", request_snapshot: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]: ...

    def list_fires(
        self, run_id: str | None = None, probe_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]: ...


def public_xss_fire_base_url(raw: str) -> str:
    """Validate and normalize the externally reachable collector URL."""
    if (
        not isinstance(raw, str)
        or not raw
        or len(raw) > 2048
        or any(character.isspace() or ord(character) < 32 for character in raw)
    ):
        raise XssFireError("invalid_public_base_url", "collector public URL is required")
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise XssFireError("invalid_public_base_url", "invalid collector URL") from exc
    if (
        parts.scheme not in {"http", "https"}
        or not host
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or port == 0
    ):
        raise XssFireError("invalid_public_base_url", "invalid collector URL")
    if parts.scheme == "http":
        try:
            local = ipaddress.ip_address(host).is_loopback
        except ValueError:
            local = host.lower() in {"localhost", "localhost."}
        if not local:
            raise XssFireError(
                "collector_https_required", "non-local collector URL must use HTTPS"
            )
    return urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"), "", ""))


def probe_script_url(probe_id: str, public_base_url: str) -> str:
    if not isinstance(probe_id, str) or XSS_FIRE_PROBE_RE.fullmatch(probe_id) is None:
        raise XssFireError("invalid_probe_id", "invalid probe ID")
    return f"{public_xss_fire_base_url(public_base_url)}/probe/{probe_id}.js"


_VERIFICATION_TOOLS = frozenset({
    "xss_browser_probe", "xss_browser_probe_post", "xss_verify_reflected",
    "xss_verify_dom", "xss_browser_observe_stored_generic",
    "xss_verify_stored_generic", "xss_browser_observe", "xss_verify_stored",
    "xss_browser_observe_admin_stored", "xss_verify_admin_stored",
})
_REQUIRED_TOOLS = frozenset({"http_request", "xss_probe_plan", "xss_browser_probe"})
_POST_REFLECTED_CORE = frozenset({
    "xss_probe_plan", "xss_send_planned_post", "xss_browser_probe_post", "xss_verify_reflected",
})
# Reflected form POST with a tool-built marker, or with an approved raw http_send marker.
_POST_FORM_REQUIRED = _POST_REFLECTED_CORE | {"http_request", "xss_send_marker_post"}
_POST_RAW_REQUIRED = _POST_REFLECTED_CORE | {"http_send"}
# Stored POST writes with the plain approved http_send request that xss_probe_plan(mode=stored)
# returns as its probe's request_tool (BUG-32). xss_send_marker_post / xss_send_planned_post are
# reflected POST replay tools: they need a same-worker text/html POST response that reflects the
# marker, so they can never carry a stored write and stay in _REFLECTED_DOM_PROOF_TOOLS.
STORED_POST_WRITE_TOOL = "http_send"
_POST_STORED_REQUIRED = frozenset({
    "http_request", STORED_POST_WRITE_TOOL, "xss_probe_plan",
    "xss_browser_observe_stored_generic", "xss_verify_stored_generic",
})
_NICKNAME_STORED_REQUIRED = frozenset({
    "http_request", "http_send", "xss_browser_observe", "xss_verify_stored",
})
_VERIFIERS = frozenset({"xss_verify_reflected", "xss_verify_dom"})
# Tools each planner-declared xss_chain needs. The planner only names the chain; the harness
# stamps these (plus support tools) on the intent. Keys mirror planner.iterative.XSS_CHAINS
# (a test pins the equality; this module may import only base_harness.types).
# delayed_fire maps to nothing: the worker keeps the whole xss_proof profile (xss_fire_*).
CHAIN_TOOLS: dict[str, frozenset[str]] = {
    "reflected_get": _REQUIRED_TOOLS | {"xss_verify_reflected"},
    "dom_get": _REQUIRED_TOOLS | {"xss_verify_dom"},
    "reflected_form_post": _POST_FORM_REQUIRED,
    "reflected_raw_post": _POST_RAW_REQUIRED,
    "stored_post": _POST_STORED_REQUIRED,
    "stored_nickname_post": _NICKNAME_STORED_REQUIRED,
    "stored_get": _POST_STORED_REQUIRED - {"http_send"},
    # JSON API input displayed by a separate SPA hash screen (xss-prove skill). None of these
    # is a _VERIFICATION_TOOLS member, so the reflected/DOM plan checks do not apply; the
    # chain's own verifier (xss_api_spa_verify) links the API GET, the JSON and the screen.
    "api_spa_get": frozenset({
        "http_request", "xss_spa_inspect", "xss_api_spa_plan", "xss_api_spa_verify",
    }),
    "delayed_fire": frozenset(),
}
# A stored write usually runs as a logged-in user: without auth_context_handoff a stamped stored
# worker cannot acquire the account context the planner names (run 0acb0156 r11/r15/r16 each
# ended REVIEW "no means to acquire the auth context"). Optional, so an anonymous stored write
# still runs where the profile lacks it.
_STORED_AUTH_TOOLS = frozenset({"auth_context_handoff"})
STORED_CHAINS = frozenset({"stored_post", "stored_nickname_post", "stored_get"})
# Tools a chain uses when the run registered them but can run without. Stamped next to the
# chain's own set; never part of the availability check.
CHAIN_OPTIONAL_TOOLS: dict[str, frozenset[str]] = {
    "api_spa_get": frozenset({"xss_js_discover_inputs"}),
    **{chain: _STORED_AUTH_TOOLS for chain in sorted(STORED_CHAINS)},
}
# delayed_fire stamps no tools (the worker keeps the whole xss_proof profile), but it can only
# run when the managed fire collector registered these tools for the run.
DELAYED_FIRE_TOOLS = frozenset({"xss_fire_issue", "xss_fire_bind", "xss_fire_poll"})
_UNDECLARED_POST_TOOLS = frozenset({
    "xss_send_marker_post", "xss_send_planned_post", "xss_browser_probe_post",
})
_REFLECTED_DOM_PROOF_TOOLS = frozenset({
    "xss_browser_probe", "xss_browser_probe_post", "xss_verify_reflected",
    "xss_verify_dom", "xss_send_marker_post", "xss_send_planned_post",
})
MIN_XSS_STEPS = 6  # marker, plan, probe, browser, verifier, final response
MIN_XSS_TOOL_CALLS = 5
MIN_POST_XSS_STEPS = 7
MIN_POST_XSS_TOOL_CALLS = 6


def _same_get_path(request_url: str, target: str) -> bool:
    if not _same_origin_queryless(request_url, target):
        return False
    return urlsplit(request_url).path == urlsplit(target).path


def _http_origin(value: str) -> tuple[str, str, int] | None:
    try:
        url = urlsplit(value)
        if (
            url.scheme not in {"http", "https"}
            or not url.hostname
            or "*" in url.netloc
            or url.username is not None
            or url.password is not None
            or url.port == 0
        ):
            return None
        return url.scheme, url.hostname.lower(), url.port or (
            443 if url.scheme == "https" else 80
        )
    except (TypeError, ValueError):
        return None


def _same_origin(left: str, right: str) -> bool:
    origin = _http_origin(left)
    return origin is not None and origin == _http_origin(right)


def _same_origin_queryless(request_url: str, target: str) -> bool:
    try:
        request = urlsplit(request_url)
    except (TypeError, ValueError):
        return False
    return bool(
        _same_origin(request_url, target)
        and not request.query
        and not request.fragment
        and "*" not in request.path
    )


def _post_approval_matches(request_url: str, candidate_url: str) -> bool:
    try:
        candidate = urlsplit(candidate_url)
    except (TypeError, ValueError):
        return False
    if candidate.query:
        return (
            _same_origin(request_url, candidate_url)
            and request_url == candidate_url
            and "*" not in request_url
            and not candidate.fragment
        )
    return _same_get_path(request_url, candidate_url)


def _nickname_read_url(write_url: str) -> str | None:
    write = urlsplit(write_url)
    route = write.path.rstrip("/").rsplit("/", 2)
    if (
        write.scheme not in {"http", "https"}
        or not write.netloc
        or write.fragment
        or len(route) != 3
        or not route[1]
        or route[2] != "nickname"
    ):
        return None
    return urlunsplit((write.scheme, write.netloc, route[0] or "/", "", ""))


def xss_chain_availability_issue(
    decision: PlannerDecision, available_tools: Collection[str] | None = None
) -> tuple[str, str, str] | None:
    """Return (intent ID, reason, detail) when a declared xss_chain lacks a registered tool.

    A chain whose browser or fire tools are not registered in this run (no opt-in browser
    observer, no fire collector) can only end unassessed, so it must not be dispatched. The
    stamped intent tools are already narrowed to the run catalog; when the caller also knows
    the catalog (`available_tools`), it is used as well. delayed_fire carries
    no stamped tools, so it is accepted only against a known catalog that holds the fire tools.
    """
    available = frozenset(available_tools) if available_tools is not None else None
    for intent in decision.intents:
        chain = intent.xss_chain
        if not chain or chain not in CHAIN_TOOLS:
            continue
        required = CHAIN_TOOLS[chain] or (DELAYED_FIRE_TOOLS if chain == "delayed_fire" else ())
        if chain == "delayed_fire" and available is None:
            # It stamps no tools, so only the run catalog can show the collector exists.
            return intent.id, "xss_chain_unavailable", (
                "xss_chain delayed_fire cannot be accepted: the run's tool availability is "
                "unknown, so the managed XSS fire collector cannot be confirmed. Do not "
                "dispatch this chain; record the candidate as unassessed with this reason."
            )
        present: set[str] | None = None
        if intent.tools and CHAIN_TOOLS[chain]:
            present = set(intent.tools)
        if available is not None:
            present = (present & available) if present is not None else set(available)
        if present is None:
            continue
        missing = sorted(set(required) - present)
        if missing:
            return intent.id, "xss_chain_unavailable", (
                f"xss_chain {chain} cannot run in this run: {', '.join(missing)} "
                + ("is" if len(missing) == 1 else "are")
                + " not registered ("
                + (
                    "the managed XSS fire collector is not configured"
                    if chain == "delayed_fire"
                    else "browser observation is not enabled for this run"
                )
                + "). Do not dispatch this chain; record the candidate as unassessed "
                "with this reason."
            )
    return None


def without_unavailable_xss_chains(
    decision: PlannerDecision, available_tools: Collection[str] | None = None
) -> tuple[PlannerDecision, tuple[tuple[str, str], ...]]:
    """Drop intents whose declared xss_chain cannot run as declared; keep every other intent.

    A chain cannot run when a tool it needs is unregistered, or when the intent breaks the
    chain contract (`chain_contract_issue`: an unknown chain name, a listed tool or a mapped
    permission outside the chain). Both are checked here, before permission review, so an
    unusable grant on a declared chain never reaches the operator in any objective (BUG-32).

    For a run whose objective is not `xss_execution`, an unavailable chain is one unschedulable
    intent, not a reason to stop the run: the remaining intents (and permission requests mapped
    only to them) are kept, and (intent ID, detail) is returned for each dropped intent so the
    caller can record it. A permission request shared with a dropped intent keeps its other
    intents; one mapped only to dropped intents is removed and the indexes are renumbered.
    """
    dropped: list[tuple[str, str]] = []
    current = decision
    while True:
        issue = xss_chain_availability_issue(current, available_tools) or next(
            (
                (item.id, "xss_chain_unavailable", detail)
                for item in current.intents
                if (detail := chain_contract_issue(current, item)) is not None
            ),
            None,
        )
        if issue is None:
            break
        intent_id, _reason, detail = issue
        dropped.append((intent_id, detail))
        current = replace(
            current, intents=tuple(item for item in current.intents if item.id != intent_id)
        )
    if not dropped:
        return decision, ()
    gone = {intent_id for intent_id, _ in dropped}
    requests: list[dict[str, Any]] = []
    mapping: dict[int, tuple[str, ...]] = {}
    for index, request in enumerate(decision.permission_requests):
        owners = decision.permission_intents.get(index)
        if owners is not None:
            kept = tuple(owner for owner in owners if owner not in gone)
            if not kept:
                continue
            mapping[len(requests)] = kept
        requests.append(request)
    return (
        replace(current, permission_requests=tuple(requests), permission_intents=mapping),
        tuple(dropped),
    )


class UnknownXssChainError(ValueError):
    """A non-empty xss_chain that names no known chain reached dispatch (fail closed)."""


# Support tools every stamped chain worker keeps next to its chain set. xss_capability_plan /
# xss_capability_summary are deliberately excluded: that is a separate bounded capability flow
# (xss-prove skill), not part of any verification chain; a planner wanting it leaves xss_chain
# undeclared and the worker receives the whole xss_proof profile. http_request (read-only,
# approval-gated) lets a chain worker make the GET reads the planner maps to it.
CHAIN_SUPPORT_TOOLS = frozenset({
    "xss_probe_feedback", "http_extract", "report_finding", "http_request",
})


def chain_allowed_tools(chain: str) -> frozenset[str] | None:
    """Every tool a declared chain's worker may ever hold; None when nothing is stamped.

    None for an undeclared chain and for delayed_fire, whose worker keeps the whole xss_proof
    profile. Otherwise the chain's own, optional and support tools: the closed set that
    stamping, dispatch and validation all use, so a stored chain never reaches a
    reflected/DOM proof tool whatever an intent lists (BUG-32).

    An unknown non-empty name is never unrestricted: it allows nothing (empty set), and
    `chain_worker_tools` refuses to dispatch it.
    """
    if not chain:
        return None
    if chain not in CHAIN_TOOLS:
        return frozenset()
    chain_tools = CHAIN_TOOLS[chain]
    if not chain_tools:
        return None
    return chain_tools | CHAIN_OPTIONAL_TOOLS.get(chain, frozenset()) | CHAIN_SUPPORT_TOOLS


def chain_worker_tools(chain: str, tools: Sequence[str]) -> tuple[str, ...]:
    """The tool list a declared chain intent is dispatched with (fail-closed).

    An empty list would hand the worker its whole profile (`effective_tools`), so a declared
    chain never dispatches empty: an unstamped (directly built or replayed) intent gets the
    chain's allowed set, and a supplied list keeps only the tools inside that set. The profile
    and the run registry narrow the result further. Without a stamped chain `tools` is
    returned unchanged. An unknown non-empty chain raises `UnknownXssChainError`: there is no
    tool list that keeps it off the whole profile, so it is never dispatched.
    """
    if chain and chain not in CHAIN_TOOLS:
        raise UnknownXssChainError(f"unknown xss_chain {chain!r}")
    allowed = chain_allowed_tools(chain)
    if allowed is None:
        return tuple(tools)
    kept = tuple(name for name in tools if name in allowed)
    return kept or tuple(sorted(allowed))


def chain_permission_tools(chain: str, tools: Sequence[str] = ()) -> tuple[str, ...]:
    """The permission tools a declared chain's worker holds, sorted (empty for delayed_fire).

    Empty for an unknown chain as well: its worker holds nothing.
    """
    if not chain_allowed_tools(chain):
        return ()
    held = set(chain_worker_tools(chain, tuple(tools)))
    return tuple(sorted(held & PERMISSION_REQUEST_TOOLS))


def chain_contract_issue(decision: PlannerDecision, intent: IntentTask) -> str | None:
    """Why a declared-chain intent lists, or is granted, a tool outside its chain.

    The planner parser stamps and checks the live path; this holds a decision built without the
    parser (or replayed) to the same contract. A listed tool outside `chain_allowed_tools`
    would be silently dropped at dispatch, and a grant mapped for it is unusable, so both are
    rejected rather than trusted. None when the intent keeps to its chain.
    """
    if intent.xss_chain and intent.xss_chain not in CHAIN_TOOLS:
        return (
            f"unknown xss_chain {intent.xss_chain!r}; declare one of "
            f"{', '.join(CHAIN_TOOLS)} or omit xss_chain"
        )
    allowed = chain_allowed_tools(intent.xss_chain)
    if allowed is None:
        return None
    hint = (
        " (a stored write is the http_send request xss_probe_plan returns; "
        "xss_send_marker_post, xss_send_planned_post and xss_browser_probe_post are "
        "reflected POST tools)"
        if intent.xss_chain in STORED_CHAINS else ""
    )
    extra = sorted(set(intent.tools) - allowed)
    if extra:
        return (
            f"intent tools {', '.join(extra)} are outside xss_chain {intent.xss_chain}; "
            "the harness stamps a chain's tools, so list none" + hint
        )
    permitted = chain_permission_tools(intent.xss_chain, intent.tools)
    for index, request in enumerate(decision.permission_requests):
        tool = request.get("tool")
        if intent.id in decision.permission_intents.get(index, ()) and tool not in permitted:
            return (
                f"permission request {index} ({tool}) is outside the tools of xss_chain "
                f"{intent.xss_chain}; that chain's permission tools are {', '.join(permitted)}"
                + hint
            )
    return None


def xss_workflow_issue(
    spec: ObjectiveSpec,
    decision: PlannerDecision,
    *,
    fitted_intents: Sequence[IntentTask] | None = None,
    state: ExplorationState | None = None,
    available_tools: Collection[str] | None = None,
) -> tuple[str, str, str] | None:
    """Return (intent ID, reason, detail) when an XSS verifier cannot run honestly.

    Only for an `xss_execution` objective, where any issue ends the run as XSS review after one
    replan. Other runs remove an unavailable chain with `without_unavailable_xss_chains`
    instead, so one unschedulable intent never stops unrelated work.
    """
    if spec.metadata.get("goal_kind") != "xss_execution":
        return None
    unavailable = xss_chain_availability_issue(decision, available_tools)
    if unavailable is not None:
        return unavailable
    fitted = {item.id: item for item in fitted_intents} if fitted_intents is not None else None
    for original in decision.intents:
        selected = set(original.tools) or set(CHAIN_TOOLS.get(original.xss_chain, ()))
        if (
            not selected and not original.xss_chain and original.profile_id == "xss_proof"
            and any(
                request.get("tool") in _UNDECLARED_POST_TOOLS
                and original.id in decision.permission_intents.get(index, ())
                for index, request in enumerate(decision.permission_requests)
            )
        ):
            return original.id, "xss_workflow_plan", (
                "XSS POST permissions are mapped to this intent but it has no xss_chain; "
                "declare xss_chain (reflected_form_post, reflected_raw_post, stored_post, "
                "or stored_nickname_post) so the worker receives that chain's tools."
            )
        if not selected.intersection(_VERIFICATION_TOOLS):
            continue
        if original.profile_id != "xss_proof":
            return original.id, "xss_profile_required", (
                "XSS proof intent requires the xss_proof worker profile."
            )
        candidate = next(
            (
                value for value in state.input_candidates
                if value.candidate_id == original.candidate_id
            ), None,
        ) if state is not None and original.candidate_id else None
        admin_stored = bool(selected.intersection({
            "xss_browser_observe_admin_stored", "xss_verify_admin_stored",
        }))
        if admin_stored:
            send_tools = selected.intersection({"http_send", "xss_send_png_attachment"})
            required = {
                "http_request", "xss_cookie_session_handoff",
                "xss_admin_stored_probe_plan", "xss_browser_observe_admin_stored",
                "xss_verify_admin_stored",
            }
            if (len(send_tools) != 1 or "auth_context_handoff" not in selected
                or not required.issubset(selected) or selected.intersection(
                _VERIFICATION_TOOLS - {
                    "xss_browser_observe_admin_stored", "xss_verify_admin_stored",
                }
            )):
                return original.id, "xss_workflow_plan", (
                    "Administrator stored proof needs one complete customer write, "
                    "administrator read, browser action, and verifier chain."
                )
            if candidate is not None and (
                candidate.method != "POST" or candidate.location not in {
                    "form_body", "json_body", "multipart_filename",
                } or _same_origin(candidate.url, original.target)
                or (candidate.location == "multipart_filename")
                != ("xss_send_png_attachment" in send_tools)
            ):
                return original.id, "xss_post_surface_unsupported", (
                    "Administrator stored proof needs an observed customer POST "
                    "on a different origin."
                )
            item = original if fitted is None else fitted.get(original.id)
            if item is None or item.max_steps < 9 or item.max_tool_calls < 8:
                return original.id, "xss_workflow_budget", (
                    "Administrator stored proof needs at least 9 steps and 8 tool calls."
                )
            mapped = [
                request for index, request in enumerate(decision.permission_requests)
                if decision.permission_intents.get(index, ()) == (original.id,)
            ]
            writes = [
                request for request in mapped
                if request.get("tool") in send_tools
                and request.get("method") == "POST"
                and request.get("max_calls") == 1
                and _same_origin_queryless(request.get("url", ""), request.get("url", ""))
                and not _same_origin(request.get("url", ""), original.target)
                and (candidate is None or _post_approval_matches(
                    request.get("url", ""), candidate.url,
                ))
            ]
            reads = [
                request for request in mapped
                if request.get("tool") == "http_request"
                and request.get("method") == "GET"
                and type(request.get("max_calls")) is int
                and request["max_calls"] >= 2
                and _same_origin_queryless(request.get("url", ""), original.target)
            ]
            if len(writes) != 1 or len(reads) != 1:
                return original.id, "xss_post_approval_missing", (
                    "One customer POST approval and one administrator GET approval "
                    "for baseline and follow-up are required."
                )
            continue
        nickname_stored = bool(selected.intersection({
            "xss_browser_observe", "xss_verify_stored",
        }))
        generic_stored = bool(selected.intersection({
            "xss_browser_observe_stored_generic", "xss_verify_stored_generic",
        }))
        if nickname_stored and generic_stored:
            return original.id, "xss_workflow_plan", (
                "Use one stored XSS observer and verifier chain per worker."
            )
        if (nickname_stored or generic_stored) and selected.intersection(
            _REFLECTED_DOM_PROOF_TOOLS
        ):
            return original.id, "xss_workflow_plan", (
                "Use separate workers for stored and reflected/DOM XSS proof chains."
            )
        post_intent = (
            candidate is not None and candidate.method == "POST"
            or bool(selected.intersection({
                "xss_send_marker_post", "xss_send_planned_post", "xss_browser_probe_post",
            }))
            or nickname_stored
            or (generic_stored and "http_send" in selected)
        )
        if post_intent:
            if candidate is not None and candidate.method != "POST":
                return original.id, "xss_post_surface_unsupported", (
                    "POST XSS verification requires an observed POST input."
                )
            if candidate is not None and candidate.location not in {"form_body", "json_body"}:
                return original.id, "xss_post_surface_unsupported", (
                    "POST XSS verification requires an observed form or JSON body input."
                )
            if "xss_verify_dom" in selected:
                return original.id, "xss_post_dom_unlinked", (
                    "A POST response alone does not prove a DOM source-to-sink path."
                )
            if nickname_stored and candidate is not None and (
                candidate.location != "json_body" or candidate.parameter != "nickname"
            ):
                return original.id, "xss_post_surface_unsupported", (
                    "Stored nickname verification requires the observed nickname JSON field."
                )
            stored = nickname_stored or generic_stored
            if stored and candidate is not None and original.target and not _same_origin(
                candidate.url, original.target
            ):
                return original.id, "xss_workflow_plan", (
                    "Stored XSS write and display paths must share an origin."
                )
            if not stored and candidate is not None and "?" in candidate.url:
                return original.id, "xss_post_surface_unsupported", (
                    "Reflected POST proof tools require a queryless submit URL."
                )
            form_marker = "xss_send_marker_post" in selected
            if nickname_stored:
                required = _NICKNAME_STORED_REQUIRED
            elif generic_stored:
                required = _POST_STORED_REQUIRED
            else:
                required = _POST_FORM_REQUIRED if form_marker else _POST_RAW_REQUIRED
                if candidate is not None and candidate.location != "form_body":
                    return original.id, "xss_post_browser_unsupported", (
                        "JSON POST cannot be replayed as an original browser document."
                    )
            if not required.issubset(selected):
                return original.id, "xss_workflow_plan", (
                    "POST XSS verification needs a complete same-worker HTTP, browser, "
                    "and verifier chain."
                )
            item = original if fitted is None else fitted.get(original.id)
            min_steps = (MIN_XSS_STEPS if nickname_stored else MIN_POST_XSS_STEPS)
            min_calls = (MIN_XSS_TOOL_CALLS if nickname_stored else MIN_POST_XSS_TOOL_CALLS)
            min_steps += int(form_marker and not stored)
            min_calls += int(form_marker and not stored)
            if item is None or item.max_steps < min_steps or item.max_tool_calls < min_calls:
                return original.id, "xss_workflow_budget", (
                    f"POST XSS verification needs {min_steps} steps and {min_calls} "
                    "tool calls in one worker."
                )
            write_target = candidate.url if candidate is not None else original.target
            post_indexes = [
                index for index, request in enumerate(decision.permission_requests)
                if decision.permission_intents.get(index, ()) == (original.id,)
                and request.get("method") == "POST"
                and type(request.get("max_calls")) is int
                and request["max_calls"] == 1
                and (
                    _post_approval_matches(request.get("url", ""), write_target)
                    if candidate is not None or not stored
                    else _same_origin_queryless(
                        request.get("url", ""), original.target or request.get("url", "")
                    )
                )
            ]
            permissions = [decision.permission_requests[index] for index in post_indexes]
            write_permissions = [
                request for request in permissions if request.get("tool") == "http_send"
            ]
            required_post = (
                {"http_send": 1} if stored
                else {
                    "xss_send_marker_post" if form_marker else "http_send": 1,
                    "xss_send_planned_post": 1,
                    "xss_browser_probe_post": 2,
                }
            )
            if any(
                sum(request.get("tool") == tool for request in permissions) < count
                for tool, count in required_post.items()
            ):
                return original.id, "xss_post_approval_missing", (
                    "Each POST send and browser navigation needs its own mapped one-call "
                    "approval for the exact path."
                )
            if stored and candidate is None and len(write_permissions) != 1:
                return original.id, "xss_workflow_plan", (
                    "Stored verification without a selected input candidate needs "
                    "exactly one mapped POST write path."
                )
            stored_origin = original.target or (
                candidate.url if candidate is not None else write_permissions[0].get("url", "")
            ) if stored else ""
            if form_marker and not stored:
                source_indexes = tuple(
                    index for index, request in enumerate(decision.permission_requests)
                    if request.get("tool") == "http_request"
                    and request.get("method") == "GET"
                    and type(request.get("max_calls")) is int
                    and request["max_calls"] >= 1
                    and decision.permission_intents.get(index, ()) == (original.id,)
                    and _same_origin_queryless(
                        request.get("url", ""),
                        candidate.url if candidate is not None else original.target,
                    )
                )
                if not source_indexes:
                    return original.id, "xss_post_form_source_missing", (
                        "An observed HTML form needs one approved source GET in the same worker."
                    )
            if stored:
                read_urls = {
                    read_url for write in permissions if write.get("tool") == "http_send"
                    if (read_url := _nickname_read_url(write.get("url", ""))) is not None
                } if nickname_stored else set()
                read_indexes = tuple(
                    index for index, request in enumerate(decision.permission_requests)
                    if request.get("tool") == "http_request"
                    and request.get("method") == "GET"
                    and type(request.get("max_calls")) is int
                    and request["max_calls"] >= 2
                    and decision.permission_intents.get(index, ()) == (original.id,)
                    and _same_origin_queryless(request.get("url", ""), stored_origin)
                    and (
                        not nickname_stored or any(
                            _same_get_path(request.get("url", ""), read_url)
                            for read_url in read_urls
                        )
                    )
                )
                if not read_indexes:
                    return original.id, "xss_stored_read_unapproved", (
                        "Stored POST verification needs approved baseline and follow-up "
                        "GET reads of the same source path."
                    )
            continue
        if generic_stored:
            # Existing stored GET writes use a separate exact write/read guard.
            continue
        if not _REQUIRED_TOOLS.issubset(selected) or not selected.intersection(_VERIFIERS):
            return (
                original.id,
                "xss_workflow_plan",
                "Reflected/DOM XSS verification needs HTTP marker, probe plan, browser probe, "
                "and a matching verifier in one worker",
            )
        item = original if fitted is None else fitted.get(original.id)
        if item is None:
            return (
                original.id,
                "xss_workflow_budget",
                "XSS verification intent was dropped by budget fitting",
            )
        if item.max_steps < MIN_XSS_STEPS or item.max_tool_calls < MIN_XSS_TOOL_CALLS:
            return (
                original.id,
                "xss_workflow_budget",
                f"XSS verification needs at least {MIN_XSS_STEPS} worker steps and "
                f"{MIN_XSS_TOOL_CALLS} tool calls; fitted {item.max_steps} steps and "
                f"{item.max_tool_calls} calls",
            )
        approved_indexes = tuple(
            index for index, request in enumerate(decision.permission_requests)
            if request.get("tool") == "http_request"
            and request.get("method") == "GET"
            and type(request.get("max_calls")) is int
            and request["max_calls"] >= 2
            and decision.permission_intents.get(index, ()) == (original.id,)
            and _same_get_path(request.get("url", ""), original.target)
        )
        if not approved_indexes:
            return (
                original.id,
                "xss_workflow_plan",
                "XSS verification needs a mapped, queryless GET permission for the exact "
                "target path with max_calls >= 2 (marker and probe)",
            )
    # Last, so a chain's more specific reason above wins: a grant mapped to a declared chain
    # and its intent tools must stay inside that chain (the planner parser's rule, BUG-32).
    for original in decision.intents:
        outside = chain_contract_issue(decision, original)
        if outside is not None:
            return original.id, "xss_workflow_plan", outside
    return None
