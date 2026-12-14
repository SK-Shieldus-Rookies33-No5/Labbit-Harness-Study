"""Live coverage frontier of an iterative run, derived from the accumulated planner state.

The frontier is a pure function of `ExplorationState`: it is rebuilt every round from the
recorded worker summaries, so it needs no storage of its own and replays identically after a
resume. Its node identity follows the detached archive review
(`base_harness.report.archive_coverage`): authentication context partition, HTTP method and a
normalized path template inside the scoped origins. The planner module cannot import the report
module, so the few normalization rules are restated here.

Differences from the archive review, on purpose. The live frontier is a work queue rather than
an evidence ledger: it groups every numeric, UUID and 32/40/64-digit hexadecimal path segment as
`{id}`, it leaves static assets out, and its states come from planner-visible worker summaries
(tool activity, captured HTML documents, inventories and their released API routes, verifier
records and findings) instead of archived responses. A tool activity carries no HTTP status, so
a received response counts as a visit and only a policy refusal counts as blocked.

Only a compact projection ever reaches a model: disjoint state counts plus a prioritized top-K of
unvisited and unassessed templates (`frontier_summary`).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

from base_harness.redaction import is_sensitive_name
from base_harness.types import ExplorationState, ScopeSpec, ToolStatus, released_discoveries

STATES = ("discovered", "visited", "assessed", "blocked")
DEFAULT_TOP_K = 20
MAX_TOP_K = 50
MAX_STAGNANT_ROUNDS = 20
# A gate reason string is recorded in the decision summary and the report.
GATE_REASONS = (
    "frontier_exhausted",
    "saturated",
    "budget_exhausted",
    "planner_retry_exhausted",
    "frontier_remaining",
)

_HTTP_TOOLS = frozenset({"http_request", "http_send", "http_compare"})
# Tools whose successful call on a URL target is a bounded assessment of that endpoint.
_ASSESS_TOOLS = frozenset({
    "sqlmap_sqli_scan",
    "file_download_verify",
    "xss_browser_probe",
    "xss_browser_probe_post",
    "xss_verify_stored",
    "xss_verify_stored_generic",
    "xss_verify_admin_stored",
    "xss_api_spa_verify",
})
_STATIC = re.compile(
    r".*\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|otf|eot|mp4|webm)$",
    re.IGNORECASE,
)
_IDENTIFIER = re.compile(
    r"[0-9]+|[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|"
    r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}"
)
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{4,}")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")
_MARKERS = ("[masked]", "[redacted]", "[path]")
_DEFAULT_PORTS = {"http": 80, "https": 443}
_ANY_METHOD = "*"


@dataclass(frozen=True, slots=True)
class FrontierCoverageGate:
    """Opt-in experiment setting `frontier_coverage_gate`. Absent means disabled."""

    enabled: bool = True
    max_stagnant_rounds: int = 2
    top_k: int = DEFAULT_TOP_K

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ValueError("enabled must be a boolean")
        for name, hi in (("max_stagnant_rounds", MAX_STAGNANT_ROUNDS), ("top_k", MAX_TOP_K)):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= hi:
                raise ValueError(f"{name} must be an integer in [1, {hi}]")


@dataclass(frozen=True, slots=True)
class FrontierNode:
    context: str
    method: str
    template: str
    kind: str
    state: str
    first_seen: int
    parameters: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Frontier:
    nodes: tuple[FrontierNode, ...] = ()

    def counts(self) -> dict[str, int]:
        result = dict.fromkeys(STATES, 0)
        for node in self.nodes:
            result[node.state] += 1
        return result

    @property
    def unvisited(self) -> int:
        return sum(node.state == "discovered" for node in self.nodes)

    @property
    def unassessed(self) -> int:
        return sum(node.state == "visited" for node in self.nodes)

    @property
    def remaining(self) -> int:
        return self.unvisited + self.unassessed

    def signature(self) -> frozenset[tuple[str, str, str, str]]:
        return frozenset((n.context, n.method, n.template, n.state) for n in self.nodes)

    def top(self, k: int) -> list[FrontierNode]:
        """Remaining nodes, most useful first: unassessed before unvisited, APIs and forms
        before pages, parameterized before bare, then first-seen order."""
        kind_rank = {"api_endpoint": 0, "form_action": 1, "page_route": 2}
        remaining = [n for n in self.nodes if n.state in {"discovered", "visited"}]
        remaining.sort(key=lambda n: (
            0 if n.state == "visited" else 1,
            kind_rank.get(n.kind, 3),
            0 if n.parameters else 1,
            n.first_seen,
            n.template,
            n.method,
            n.context,
        ))
        return remaining[:k]

    def summary(self, top_k: int, *, stagnant_rounds: int | None = None) -> dict[str, Any]:
        """Compact planner projection; never the raw graph."""
        items = self.top(top_k)
        result: dict[str, Any] = {
            "scope": "templates observed in this run; the application total is unknown",
            "counts": self.counts(),
            "unvisited": self.unvisited,
            "unassessed": self.unassessed,
            "top_remaining": [
                {
                    "state": "unassessed" if n.state == "visited" else "unvisited",
                    "kind": n.kind,
                    "method": n.method,
                    "template": n.template,
                    "context": n.context,
                    **({"parameters": list(n.parameters)} if n.parameters else {}),
                }
                for n in items
            ],
            "top_remaining_omitted_count": self.remaining - len(items),
        }
        if stagnant_rounds is not None:
            result["stagnant_rounds"] = stagnant_rounds
        return result


@dataclass(frozen=True, slots=True)
class GateVerdict:
    reject: bool
    reason: str
    unvisited: int
    unassessed: int
    blocked: int
    stagnant_rounds: int

    def note(self, *, overrides: int, declined: bool = False) -> str:
        reason = "planner_retry_exhausted" if declined else self.reason
        return (
            f"frontier_coverage_gate: stop_reason={reason}; remaining unvisited="
            f"{self.unvisited} unassessed={self.unassessed} blocked={self.blocked}; "
            f"stagnant_rounds={self.stagnant_rounds}; overrides={overrides}"
        )


def gate_verdict(
    gate: FrontierCoverageGate, frontier: Frontier, stagnant_rounds: int, *, budget_left: bool
) -> GateVerdict:
    """Deterministic decision on a proposed COMPLETE. ABORT never reaches this function."""
    counts = frontier.counts()
    if frontier.remaining == 0:
        reason = "frontier_exhausted"
    elif stagnant_rounds >= gate.max_stagnant_rounds:
        reason = "saturated"
    elif not budget_left:
        reason = "budget_exhausted"
    else:
        reason = "frontier_remaining"
    return GateVerdict(
        reason == "frontier_remaining",
        reason,
        frontier.unvisited,
        frontier.unassessed,
        counts["blocked"],
        stagnant_rounds,
    )


def reprompt_text(verdict: GateVerdict, frontier: Frontier, top_k: int) -> str:
    lines = [
        f"{n.method} {n.template} ({'unassessed' if n.state == 'visited' else 'unvisited'} "
        f"{n.kind}, context {n.context})"
        for n in frontier.top(top_k)
    ]
    return (
        "The frontier coverage gate rejected this early completion: "
        f"{verdict.unvisited} unvisited and {verdict.unassessed} unassessed templates remain, "
        "budgets remain, and the frontier has stalled for "
        f"{verdict.stagnant_rounds} round(s). Continue with intents for these remaining "
        "templates, highest priority first:\n- " + "\n- ".join(lines) + "\n"
        "Return a CONTINUE decision for this same round with new intent IDs. Return ABORT "
        "only if continuation is impossible (for example the target is unreachable)."
    )


# --------------------------------------------------------------------------- normalization


def _origins(scope: ScopeSpec) -> tuple[frozenset[str], frozenset[str]]:
    origins = set()
    for url in scope.target_urls:
        parts = _split(url)
        if parts is not None:
            origins.add(parts[0])
    hosts = {h.lower().rstrip(".") for h in scope.allowed_hosts}
    return frozenset(origins), frozenset(hosts)


def _split(url: str) -> tuple[str, str, str, str] | None:
    """(origin, host, path, fragment) of an absolute http(s) URL, or None."""
    if not isinstance(url, str) or len(url) > 2048:
        return None
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".")
    if scheme not in _DEFAULT_PORTS or not host or parts.username or parts.password:
        return None
    netloc = host if port in (None, _DEFAULT_PORTS[scheme]) else f"{host}:{port}"
    return f"{scheme}://{netloc}", host, parts.path or "/", parts.fragment


def _segment(segment: str) -> str | None:
    if _IDENTIFIER.fullmatch(segment):
        return "{id}"
    if segment in {".", ".."} or _JWT.match(segment) or any(
        len(piece) >= 16 and re.search(r"[0-9]", piece) and re.search(r"[A-Za-z]", piece)
        for piece in re.split(r"[-_.~+]", segment)
    ):
        return None
    return segment


def normalize(url: str, scope: ScopeSpec) -> tuple[str, tuple[str, ...]] | None:
    """Path template and non-sensitive query names of an in-scope URL, or None."""
    parts = _split(url)
    if parts is None:
        return None
    origin, host, path, fragment = parts
    origins, hosts = _origins(scope)
    if (origins or hosts) and origin not in origins and host not in hosts:
        return None
    decoded = unquote(path)
    if any(m in decoded.lower() for m in _MARKERS) or re.search(r"[\x00-\x20\x7f\\]", decoded):
        return None
    if _STATIC.fullmatch(decoded):
        return None
    segments = []
    for raw in path.split("/")[1:]:
        if not raw:
            segments.append(raw)
            continue
        value = _segment(unquote(raw) if "%2f" not in raw.lower() else raw)
        if value is None:
            return None
        segments.append(raw if value == unquote(raw) else value)
    template = "/" + "/".join(segments)
    route = fragment.removeprefix("!")
    if route.startswith("/") and not route.startswith("//"):
        route_segments = []
        for raw in route.partition("?")[0].split("/")[1:]:
            value = _segment(raw) if raw else raw
            if value is None:
                return None
            route_segments.append(value)
        template += "#/" + "/".join(route_segments)
    query = urlsplit(url).query
    names = tuple(sorted({
        name for pair in query.split("&")
        if safe_parameter_name(name := unquote(pair.partition("=")[0]))
    }))[:8]
    return template, names


def safe_parameter_name(name: str) -> bool:
    """An identifier-shaped name of at most 64 characters that is not a sensitive name."""
    return bool(_NAME.fullmatch(name)) and not is_sensitive_name(name)


def _kind(template: str, hint: str) -> str:
    if hint in {"api_endpoint", "form_action"}:
        return hint
    path = template.partition("#")[0].lower()
    if path == "/api" or path.startswith("/api/") or "/api/" in path or "graphql" in path:
        return "api_endpoint"
    return "page_route"


# --------------------------------------------------------------------------- accumulation


@dataclass(slots=True)
class _Builder:
    scope: ScopeSpec
    seq: int = 0
    nodes: dict[tuple[str, str, str], dict[str, Any]] = field(default_factory=dict)
    # Events without a method (tool activity, SQLi records, findings) apply to every method of
    # the template in that context; a template seen only this way becomes a GET node.
    any_method: list[tuple[str, str, str, int, tuple[str, ...]]] = field(default_factory=list)

    def add(self, context: str, method: str, url: str, event: str, hint: str = "") -> None:
        normalized = normalize(url, self.scope)
        if normalized is None:
            return
        template, names = normalized
        self.seq += 1
        if method == _ANY_METHOD:
            self.any_method.append((context, template, event, self.seq, names))
            return
        node = self._node(context, (method or "GET").upper(), template, hint)
        node["params"].update(names)
        self._apply(node, event, self.seq)

    def _node(self, context: str, method: str, template: str, hint: str) -> dict[str, Any]:
        node = self.nodes.setdefault((context, method, template), {
            "kind": _kind(template, hint), "first": self.seq, "params": set(),
            "assessed": False, "visit": 0, "block": 0,
        })
        if hint in {"api_endpoint", "form_action"} and node["kind"] == "page_route":
            node["kind"] = hint
        return node

    @staticmethod
    def _apply(node: dict[str, Any], event: str, seq: int) -> None:
        if event == "assessed":
            node["assessed"] = True
        elif event == "visited":
            node["visit"] = max(node["visit"], seq)
        elif event == "blocked":
            node["block"] = max(node["block"], seq)

    def build(self) -> Frontier:
        for context, template, event, seq, names in self.any_method:
            matching = [
                node for (ctx, _, tpl), node in self.nodes.items()
                if ctx == context and tpl == template
            ]
            if not matching:
                saved, self.seq = self.seq, seq
                matching = [self._node(context, "GET", template, "")]
                self.seq = saved
            for node in matching:
                node["params"].update(names)
                self._apply(node, event, seq)
        result = []
        for (context, method, template), node in self.nodes.items():
            if node["assessed"]:
                state = "assessed"
            elif node["block"] and node["block"] >= node["visit"]:
                state = "blocked"
            elif node["visit"]:
                state = "visited"
            else:
                state = "discovered"
            result.append(FrontierNode(
                context, method, template, node["kind"], state, node["first"],
                tuple(sorted(node["params"]))[:8],
            ))
        result.sort(key=lambda n: (n.first_seen, n.template, n.method, n.context))
        return Frontier(tuple(result))


def summary_context(summary: Any) -> str:
    """Workers that logged in or received a handed-off context are 'authenticated'."""
    if any(result.ok for result in summary.login_results) or any(
        activity.tool_name in {"browser_login", "auth_context_handoff",
                               "xss_browser_cookie_login", "xss_cookie_session_handoff"}
        and activity.status is ToolStatus.OK
        for activity in summary.tool_activities
    ):
        return "authenticated"
    return "anonymous"


def build_frontier(
    state: ExplorationState, scope: ScopeSpec, *, through_round: int | None = None
) -> Frontier:
    """Fold the recorded observations of rounds <= `through_round` into a frontier."""
    builder = _Builder(scope)
    for url in scope.target_urls:
        builder.add("anonymous", "GET", url, "discovered", "page_route")
    contexts: dict[str, str] = {}
    rounds: dict[str, int] = {}
    summaries = [
        s for s in state.summaries if through_round is None or s.round_index <= through_round
    ]
    for summary in summaries:
        contexts[summary.intent_id] = summary_context(summary)
        rounds[summary.intent_id] = summary.round_index
    candidates: dict[str, Any] = {}
    for summary in summaries:
        context = contexts[summary.intent_id]
        add = builder.add
        # Released records only (Iter43 H4): an unreleased value never reaches the planner.
        for item in released_discoveries(state, summary):
            if item.in_scope is not False:
                add(context, "GET", item.value, "discovered")
        for value in summary.discovered_assets:
            add(context, "GET", value, "discovered")
        for candidate in summary.discovered_input_candidates:
            candidates[candidate.candidate_id] = candidate
            hint = "form_action" if candidate.method.upper() == "POST" else ""
            add(context, candidate.method, candidate.url, "discovered", hint)
        for lead in summary.document_link_input_leads:
            add(context, "GET", lead.document_url, "discovered")
        for candidate in summary.discovered_bola_candidates:
            add(context, candidate.method, candidate.url, "discovered", "api_endpoint")
        # Iter64b: routes an inventory tool released. Query names travel as a bare query so
        # `normalize` applies scope, static-asset, marker and `safe_parameter_name` filters.
        for endpoint in summary.discovered_api_endpoints:
            url = endpoint.url
            if endpoint.parameters:
                url += "?" + "&".join(endpoint.parameters)
            add(context, endpoint.method, url, "discovered", "api_endpoint")
            if endpoint.visited:
                add(context, endpoint.method, url, "visited", "api_endpoint")
        for document in (*summary.observed_html_documents, *summary.inventoried_html_documents):
            add(context, "GET", document.url, "visited", "page_route")
        for activity in summary.tool_activities:
            if activity.tool_name in _HTTP_TOOLS and activity.target:
                event = {
                    ToolStatus.OK: "visited", ToolStatus.BLOCKED: "blocked",
                }.get(activity.status, "discovered")
                add(context, _ANY_METHOD, activity.target, event)
            elif activity.tool_name in _ASSESS_TOOLS and activity.status is ToolStatus.OK:
                add(context, _ANY_METHOD, activity.target, "assessed")
        for record in summary.bola_read_verifications:
            for url in record.request_urls:
                add(context, "GET", url, "assessed")
        for record in summary.bola_post_verifications:
            if record.source_url:
                add(context, "POST", record.source_url, "assessed")
        for record in (*summary.sqli_chain_records, *summary.sqli_review_records):
            add(context, _ANY_METHOD, record.origin + record.path, "assessed")
        for finding in summary.findings:
            add(context, _ANY_METHOD, finding.target, "assessed")
    for candidate in state.input_candidates:
        if candidate.source_intent_id in contexts or (
            through_round is None and not candidate.source_intent_id
        ):
            candidates.setdefault(candidate.candidate_id, candidate)
    for assessment in state.candidate_assessments:
        candidate = candidates.get(assessment.candidate_id)
        if candidate is not None and assessment.intent_id in contexts:
            builder.add(
                contexts[assessment.intent_id], candidate.method, candidate.url, "assessed",
                "form_action" if candidate.method.upper() == "POST" else "",
            )
    return builder.build()


def stagnant_rounds(state: ExplorationState, scope: ScopeSpec) -> int:
    """Consecutive most recent completed rounds whose frontier did not change."""
    previous = build_frontier(state, scope, through_round=0).signature()
    history = []
    for index in range(1, state.round_index + 1):
        current = build_frontier(state, scope, through_round=index).signature()
        history.append(current == previous)
        previous = current
    count = 0
    for unchanged in reversed(history):
        if not unchanged:
            break
        count += 1
    return count


def budget_left(budgets: Iterable[int]) -> bool:
    """compute_budgets() -> (intents, steps, tool calls, max intents this round)."""
    return all(value >= 1 for value in budgets)
