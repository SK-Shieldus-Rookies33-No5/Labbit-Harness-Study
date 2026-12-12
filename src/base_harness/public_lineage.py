"""Public projection of intent lineage for the read APIs (jobs UI and read-only archive server).

Both servers publish a run's exploration graph as objective and intent nodes only. This module
derives the intent-to-intent `followed_by` edges those nodes can carry without exposing any
other node kind, and the `prior_intent_refs` of an `intent_scheduled` event. Callers pass their
own public-ID check, so each server keeps its established ID grammar.

Engine shapes read here (`engine/run_state.py`):

* `intent:<parent> --recorded--> discovery:<id>`: the parent's worker recorded a discovery;
* `discovery:<id> --followed_by--> intent:<child>`: the child was scheduled from it;
* `intent:<parent> --followed_by--> intent:<child>`: a direct link, accepted as is.

Discovery IDs never leave this module: a two-hop chain is collapsed into one intent edge.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from base_harness.types import ExplorationState, StopReason

FOLLOWED_BY = "followed_by"
SCHEDULED = "scheduled"
MAX_PRIOR_INTENT_REFS = 64
MAX_SAFE_INTEGER = 9_007_199_254_740_991
_RECORDED = "recorded"
_DISCOVERY_PREFIX = "discovery:"
_INTENT_PREFIX = "intent:"


class _Edge(Protocol):
    source_id: str
    target_id: str
    relation: str


def public_number(value: Any) -> int:
    return value if type(value) is int and 0 <= value <= MAX_SAFE_INTEGER else 0


def project_state_rows(
    state: ExplorationState,
    *,
    public_id: Callable[[Any], str],
    stop_reason: Callable[[StopReason], str],
) -> tuple[list[dict[str, str]], list[dict[str, str]], list[dict[str, Any]]]:
    """Project a caller-validated state, retaining the first position of each node ID."""
    objective = f"objective:{state.run_id}"
    nodes: dict[str, dict[str, str]] = {}
    for node in state.nodes:
        is_objective = node.kind == "objective" and node.node_id == objective
        is_intent = (
            node.kind == "intent"
            and node.node_id.startswith(_INTENT_PREFIX)
            and bool(public_id(node.node_id.removeprefix(_INTENT_PREFIX)))
        )
        if is_objective or is_intent:
            nodes[node.node_id] = {"node_id": node.node_id, "kind": node.kind}
    edges = project_public_edges(state.edges, nodes, objective)
    summaries: list[dict[str, Any]] = []
    for summary in state.summaries:
        intent = public_id(summary.intent_id)
        worker = public_id(summary.worker_run_id)
        if intent or worker:
            summaries.append(
                {
                    "intent_id": intent,
                    "worker_run_id": worker,
                    "round_index": public_number(summary.round_index),
                    "stop_reason": stop_reason(summary.stop_reason),
                }
            )
    return list(nodes.values()), edges, summaries


def project_public_edges(
    edges: Iterable[_Edge], nodes: Mapping[str, Mapping[str, str]], objective: str
) -> list[dict[str, str]]:
    """Scheduled edges (objective -> intent), then derived `followed_by` edges (intent -> intent).

    `nodes` is the caller's already-public node map (node_id -> {"node_id", "kind"}); only its
    intents can appear in a derived edge. Scheduled edges keep their established shape and
    order (one per intent). Derived edges are deduplicated and never self-loops.
    """
    edges = list(edges)

    def is_intent(node_id: Any) -> bool:
        return isinstance(node_id, str) and nodes.get(node_id, {}).get("kind") == "intent"

    scheduled: dict[str, dict[str, str]] = {}
    for edge in edges:
        if (
            edge.relation == SCHEDULED
            and edge.source_id == objective
            and objective in nodes
            and is_intent(edge.target_id)
        ):
            scheduled[edge.target_id] = {
                "source_id": objective,
                "target_id": edge.target_id,
                "relation": SCHEDULED,
            }

    # discovery node -> intents that recorded it, in archive order
    recorders: dict[str, list[str]] = {}
    for edge in edges:
        if (
            edge.relation == _RECORDED
            and is_intent(edge.source_id)
            and isinstance(edge.target_id, str)
            and edge.target_id.startswith(_DISCOVERY_PREFIX)
        ):
            parents = recorders.setdefault(edge.target_id, [])
            if edge.source_id not in parents:
                parents.append(edge.source_id)

    followed: dict[tuple[str, str], dict[str, str]] = {}

    def link(parent: str, child: str) -> None:
        if parent != child and (parent, child) not in followed:
            followed[(parent, child)] = {
                "source_id": parent,
                "target_id": child,
                "relation": FOLLOWED_BY,
            }

    for edge in edges:
        if edge.relation != FOLLOWED_BY or not is_intent(edge.target_id):
            continue
        if is_intent(edge.source_id):
            link(edge.source_id, edge.target_id)
        elif isinstance(edge.source_id, str) and edge.source_id.startswith(_DISCOVERY_PREFIX):
            for parent in recorders.get(edge.source_id, ()):
                link(parent, edge.target_id)
    return [*scheduled.values(), *followed.values()]


def public_prior_intent_refs(data: Any, public_id: Callable[[Any], str]) -> list[str]:
    """Validated, distinct `prior_intent_refs` of an event body, at most 64; [] otherwise."""
    if not isinstance(data, Mapping):
        return []
    raw = data.get("prior_intent_refs")
    if not isinstance(raw, (list, tuple)):
        return []
    refs: list[str] = []
    for item in raw:
        ref = public_id(item)
        if ref and ref not in refs:
            refs.append(ref)
            if len(refs) >= MAX_PRIOR_INTENT_REFS:
                break
    return refs


def public_event_data(name: str, data: Any, public_id: Callable[[Any], str]) -> dict[str, Any]:
    """The public `data` member of an event payload: {} unless an intent_scheduled names refs."""
    if name != "intent_scheduled":
        return {}
    refs = public_prior_intent_refs(data, public_id)
    return {"data": {"prior_intent_refs": refs}} if refs else {}
