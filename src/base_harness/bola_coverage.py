"""Account for BOLA route leads without treating a plan as an executed probe."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from base_harness.types import (
    BolaApiCandidate,
    BolaJsCapture,
    ExplorationState,
    IntentExecutionSummary,
    ToolStatus,
    Verdict,
)


def observed_post_candidate_id(
    url: str, source_transaction_id: str, source_request_sha256: str,
    location: str, selector_json: str, original_id: str,
) -> str:
    material = json.dumps(
        ["POST", url, source_transaction_id, source_request_sha256,
         location, selector_json, original_id],
        ensure_ascii=False, separators=(",", ":"),
    )
    return "bola_" + hashlib.sha256(material.encode()).hexdigest()[:16]


def observed_get_candidate_id(
    url: str, source_transaction_id: str, source_request_sha256: str,
    location: str, selector_json: str, original_id: str,
) -> str:
    """Bind one normal GET object's selector to its actual saved request."""
    material = json.dumps(
        ["GET", url, source_transaction_id, source_request_sha256,
         location, selector_json, original_id],
        ensure_ascii=False, separators=(",", ":"),
    )
    return "bola_" + hashlib.sha256(material.encode()).hexdigest()[:16]


_NON_MUTATING_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def bola_case_mutates(
    intent_id: str,
    intent_tools: tuple[str, ...],
    candidate: BolaApiCandidate,
    permission_requests: tuple[Mapping[str, Any], ...] | list[Mapping[str, Any]],
    permission_intents: Mapping[int, tuple[str, ...]],
) -> bool:
    """Whether a BOLA intent bound to `candidate` is a mutating POST case.

    The planner no longer selects tools, so this reads the candidate and the permissions
    mapped to the intent: a POST candidate that is an observed POST (authorised through the
    operator registry, not necessarily a planner permission) or that has a mapped non-read
    permission. Harness-stamped tools (http_send, bola_observed_post_case) still count.
    """
    if candidate.method != "POST":
        return False
    if "http_send" in intent_tools or "bola_observed_post_case" in intent_tools:
        return True
    if candidate.source_kind == "observed_post":
        return True
    return any(
        intent_id in ids
        and index < len(permission_requests)
        and str(permission_requests[index].get("method", "")).upper()
        not in _NON_MUTATING_METHODS
        for index, ids in permission_intents.items()
    )


def observed_get_source_ready(candidate: BolaApiCandidate) -> bool:
    """A script route or browser preview cannot become a read-case source."""
    return bool(
        candidate.method == "GET"
        and candidate.source_kind == "observed_get"
        and candidate.source_transaction_id
        and candidate.source_worker_run_id
        and candidate.location == "path"
        and candidate.selector_json
        and candidate.original_id
        and re.fullmatch(r"[0-9a-f]{64}", candidate.source_request_sha256)
        and candidate.candidate_id == observed_get_candidate_id(
            candidate.url, candidate.source_transaction_id,
            candidate.source_request_sha256, candidate.location,
            candidate.selector_json, candidate.original_id,
        )
    )


def approved_discovery_get_source_ready(candidate: BolaApiCandidate, registry: object) -> bool:
    """A discovery GET is actionable only while its private attested marker exists."""
    if candidate.source_kind != "approved_discovery_get" or registry is None:
        return False
    if not (
        candidate.method == "GET"
        and candidate.source_transaction_id
        and candidate.source_worker_run_id
        and candidate.location == "path"
        and candidate.selector_json
        and candidate.original_id
        and re.fullmatch(r"[0-9a-f]{64}", candidate.source_request_sha256)
        and candidate.candidate_id == observed_get_candidate_id(
            candidate.url, candidate.source_transaction_id,
            candidate.source_request_sha256, candidate.location,
            candidate.selector_json, candidate.original_id,
        )
    ):
        return False
    try:
        marker = registry.eligible(
            candidate.source_worker_run_id, candidate.source_transaction_id
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        return False
    return bool(
        marker is not None
        and getattr(marker, "transaction_id", None)
        == candidate.source_transaction_id
        and getattr(marker, "object_id", None) == candidate.original_id
    )


def get_read_investigated(
    candidate: BolaApiCandidate, state: ExplorationState,
) -> bool:
    """A bound object GET can end scheduling without completing coverage.

    Tool availability, list-only traffic, and worker prose are not attempts.
    The response may have been 403 or inconclusive; the result remains REVIEW.
    """
    if candidate.method != "GET":
        return False
    template = urlsplit(candidate.url)
    route = re.escape(template.path).replace(r"\{object\}", r"[^/]+")
    summaries = {summary.intent_id: summary for summary in state.summaries}
    for decision in state.decisions:
        for intent in decision.intents:
            # Harness-stamped read stages carry bola_verify_case; an unstamped bola_idor
            # intent (a first free selection no stage branch stamped) gets the whole
            # profile, which includes it.
            if (intent.bola_candidate_id != candidate.candidate_id
                    or ("bola_verify_case" not in intent.tools
                        and not (not intent.tools and intent.profile_id == "bola_idor"))):
                continue
            summary = summaries.get(intent.id)
            if summary is None:
                continue
            for activity in summary.tool_activities:
                if (activity.tool_name != "http_request"
                        or activity.status is not ToolStatus.OK
                        or activity.call_id not in summary.transaction_ids):
                    continue
                try:
                    actual = urlsplit(activity.target)
                except ValueError:
                    continue
                if (actual.scheme == template.scheme
                        and actual.netloc == template.netloc
                        and re.fullmatch(route, actual.path) is not None
                        and actual.query == template.query):
                    return True
    return False


def post_lead_matches_source(lead: BolaApiCandidate, source: BolaApiCandidate) -> bool:
    """Match a script route to a separately captured, complete normal POST source."""
    if (lead.method != "POST" or lead.source_kind != "javascript"
            or source.method != "POST" or source.source_kind != "observed_post"
            or not source.source_transaction_id or not source.source_worker_run_id
            or not source.location or not source.selector_json or not source.original_id
            or re.fullmatch(r"[0-9a-f]{64}", source.source_request_sha256) is None):
        return False
    template = urlsplit(lead.url)
    observed = urlsplit(source.url)
    route = re.escape(template.path).replace(r"\{object\}", r"[^/]+")
    # The raw query is part of the route: distinct actions and parameter order
    # can select different handlers. Expand only an explicit object placeholder.
    query = re.escape(template.query).replace(r"\{object\}", r"[^&#]+")
    return (
        observed.scheme == template.scheme
        and observed.netloc == template.netloc
        and re.fullmatch(route, observed.path) is not None
        and re.fullmatch(query, observed.query) is not None
    )


def get_lead_matches_source(lead: BolaApiCandidate, source: BolaApiCandidate) -> bool:
    """A captured object GET can discharge an equivalent script route lead."""
    if (lead.method != "GET" or lead.source_kind != "javascript"
            or source.method != "GET"
            or source.source_kind not in {"observed_get", "approved_discovery_get"}
            or lead.url.count("{object}") != 1
            or not _bound_get_source(source)):
        return False
    template = urlsplit(lead.url)
    observed = urlsplit(source.url)
    path = re.escape(template.path).replace(r"\{object\}", r"[^/]+")
    query = re.escape(template.query).replace(r"\{object\}", r"[^&#]+")
    return bool(
        observed.scheme == template.scheme
        and observed.netloc == template.netloc
        and re.fullmatch(path, observed.path)
        and re.fullmatch(query, observed.query)
    )


def _bound_get_source(candidate: BolaApiCandidate) -> bool:
    try:
        selector = json.loads(candidate.selector_json)
        parts = urlsplit(candidate.url)
        segments = [part for part in parts.path.split("/") if part]
    except (TypeError, ValueError):
        return False
    return bool(
        candidate.method == "GET"
        and candidate.source_transaction_id
        and candidate.source_worker_run_id
        and candidate.location == "path"
        and candidate.selector_json
        and candidate.original_id
        and parts.path.count("{object}") == 1
        and "{object}" not in parts.query
        and isinstance(selector, dict)
        and isinstance(selector.get("path_index"), int)
        and not isinstance(selector["path_index"], bool)
        and 0 <= selector["path_index"] < len(segments)
        and segments[selector["path_index"]] == "{object}"
        and re.fullmatch(r"[0-9a-f]{64}", candidate.source_request_sha256)
        and candidate.candidate_id == observed_get_candidate_id(
            candidate.url, candidate.source_transaction_id,
            candidate.source_request_sha256, candidate.location,
            candidate.selector_json, candidate.original_id,
        )
    )


def candidate_attempted(candidate: BolaApiCandidate, summary: IntentExecutionSummary) -> bool:
    """Require a verifier-cited transmission bound to the exact source candidate."""
    if candidate.method == "POST" and candidate.source_kind == "javascript":
        return False  # a script has no transmitted source, body, selector, or hash
    if candidate.method == "POST":
        if (
            candidate.candidate_id.startswith("bola_")
            and candidate.candidate_id != observed_post_candidate_id(
                candidate.url, candidate.source_transaction_id,
                candidate.source_request_sha256, candidate.location,
                candidate.selector_json, candidate.original_id,
            )
        ):
            return False
        return any(
            verification.case_id == candidate.candidate_id
            and verification.source_transaction_id == candidate.source_transaction_id
            and verification.verdict in {Verdict.PASS, Verdict.FAIL, Verdict.REVIEW}
            and verification.source_worker_run_id == candidate.source_worker_run_id
            and verification.source_request_sha256 == candidate.source_request_sha256
            and verification.source_url == candidate.url
            and (verification.verdict is Verdict.REVIEW or verification.final_state_confirmed)
            and len(verification.transaction_ids) in {7, 8}
            and verification.cross_transaction_id == verification.transaction_ids[2]
            and verification.cross_transaction_id in summary.transaction_ids
            and all(tx_id in summary.transaction_ids for tx_id in verification.transaction_ids)
            for verification in summary.bola_post_verifications
        )
    if candidate.method != "GET":
        return False
    if candidate.source_kind == "javascript" and candidate.url.count("{object}") != 1:
        return False
    if (candidate.source_kind in {"observed_get", "approved_discovery_get"}
            and not _bound_get_source(candidate)):
        return False
    template = urlsplit(candidate.url)
    route = re.escape(template.path).replace(r"\{object\}", r"[^/]+")
    query = re.escape(template.query).replace(r"\{object\}", r"[^&#]+")
    for verification in summary.bola_read_verifications:
        if verification.case_id != candidate.candidate_id:
            continue
        if not 3 <= len(verification.transaction_ids) <= 4:
            continue
        if len(verification.request_urls) != len(verification.transaction_ids):
            continue
        if len(set(verification.transaction_ids)) != len(verification.transaction_ids):
            continue
        if any(item not in summary.transaction_ids for item in verification.transaction_ids):
            continue
        try:
            urls = [urlsplit(url) for url in verification.request_urls]
        except ValueError:
            continue
        if all(
            url.scheme == template.scheme
            and url.netloc == template.netloc
            and re.fullmatch(route, url.path) is not None
            and re.fullmatch(query, url.query) is not None
            for url in urls
        ):
            if urls[0] != urls[2] or urls[1] == urls[0]:
                continue
            if (candidate.source_kind in {"observed_get", "approved_discovery_get"}
                    and candidate.url.replace("{object}", candidate.original_id)
                    not in verification.request_urls[:2]):
                continue
            return True
    return False


def candidate_attempts(state: ExplorationState) -> dict[str, IntentExecutionSummary]:
    summaries = {summary.intent_id: summary for summary in state.summaries}
    candidates = {candidate.candidate_id: candidate for candidate in state.bola_candidates}
    attempts: dict[str, IntentExecutionSummary] = {}
    for decision in state.decisions:
        for intent in decision.intents:
            candidate = candidates.get(intent.bola_candidate_id)
            summary = summaries.get(intent.id)
            if (
                candidate is not None
                and summary is not None
                and candidate_attempted(candidate, summary)
            ):
                attempts[candidate.candidate_id] = summary
    for candidate in candidates.values():
        if candidate.method != "POST" and candidate.source_kind != "javascript":
            continue
        for summary in state.summaries:
            if candidate.method == "POST" and candidate.source_kind == "javascript":
                verified = any(
                    post_lead_matches_source(candidate, observed)
                    and candidate_attempted(observed, summary)
                    for observed in candidates.values()
                )
            elif candidate.method == "POST":
                verified = candidate_attempted(candidate, summary)
            elif candidate.method == "GET":
                verified = any(
                    get_lead_matches_source(candidate, observed)
                    and candidate_attempted(observed, summary)
                    for observed in candidates.values()
                )
            else:
                verified = False
            if verified:
                attempts[candidate.candidate_id] = summary
                break
    return attempts


def post_lead_skip_reason(candidate: BolaApiCandidate) -> str:
    """Classify script-only POST routes that must not prompt a mutation attempt."""
    if candidate.method != "POST" or candidate.source_kind != "javascript":
        return ""
    parts = {segment.lower() for segment in urlsplit(candidate.url).path.split("/")}
    if any("password" in part for part in parts):
        return "password mutation is outside the objective and prohibited"
    if parts & {"auth", "login", "logout", "session", "sessions", "token", "tokens"}:
        return "authentication route is not an object authorization case"
    if parts & {"credential", "credentials", "secret", "secrets", "key", "keys",
                 "api-key", "api-keys", "api_key", "api_keys"}:
        return "credential, secret, or key mutation is not a safe object authorization case"
    return ""


def post_lead_investigated(candidate: BolaApiCandidate, state: ExplorationState) -> bool:
    """One completed selected worker is the bounded non-write investigation attempt."""
    if candidate.method != "POST" or candidate.source_kind != "javascript":
        return False
    executed = {summary.intent_id for summary in state.summaries}
    return any(
        intent.bola_candidate_id == candidate.candidate_id and intent.id in executed
        for decision in state.decisions for intent in decision.intents
    )


def candidate_route_mismatches(state: ExplorationState) -> dict[str, int]:
    """Count selected leads whose successful verifier captured a different route.

    The mismatch is a coverage blocker, never a BOLA verdict. Count workers rather
    than verifier calls so one worker cannot consume the retry allowance alone.
    """
    summaries = {summary.intent_id: summary for summary in state.summaries}
    candidates = {candidate.candidate_id: candidate for candidate in state.bola_candidates}
    counts: dict[str, int] = {}
    for decision in state.decisions:
        for intent in decision.intents:
            candidate = candidates.get(intent.bola_candidate_id)
            summary = summaries.get(intent.id)
            if candidate is None or summary is None or candidate_attempted(candidate, summary):
                continue
            if candidate.method == "POST":
                if any(
                    v.case_id == candidate.candidate_id
                    and v.source_transaction_id == candidate.source_transaction_id
                    for v in summary.bola_post_verifications
                ):
                    counts[candidate.candidate_id] = counts.get(candidate.candidate_id, 0) + 1
                continue
            if any(
                verification.case_id == candidate.candidate_id
                and
                3 <= len(verification.transaction_ids) <= 4
                and len(verification.request_urls) == len(verification.transaction_ids)
                and all(item in summary.transaction_ids for item in verification.transaction_ids)
                for verification in summary.bola_read_verifications
            ):
                counts[candidate.candidate_id] = counts.get(candidate.candidate_id, 0) + 1
    attempted = candidate_attempts(state)
    return {
        candidate_id: count for candidate_id, count in counts.items()
        if candidate_id not in attempted
    }


def bola_assessment_active(state: ExplorationState) -> bool:
    """Whether earlier work of this run scheduled or ran BOLA work (run state only).

    The objective text is never read: a word in it cannot start or veto BOLA work."""
    return bool(
        any(
            intent.profile_id == "bola_idor"
            for decision in state.decisions
            for intent in decision.intents
        )
        or any(
            activity.tool_name.startswith("bola_")
            for summary in state.summaries
            for activity in summary.tool_activities
        )
    )


_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def inventoried_js_bodies(state: ExplorationState) -> frozenset[tuple[str, str]]:
    """Canonical (url, body_sha256) of every JavaScript capture a worker completely inventoried.

    The URL is the capture's query-less scheme://host/path, so the origin is part of the key.
    A capture without a well-formed digest contributes nothing."""
    bodies: set[tuple[str, str]] = set()
    for summary in state.summaries:
        completed = set(summary.completed_js_inventories)
        for capture in summary.observed_js_captures:
            if (
                capture.transaction_id in completed
                and _SHA256_HEX.fullmatch(capture.body_sha256) is not None
            ):
                bodies.add((capture.url, capture.body_sha256))
    return frozenset(bodies)


def js_capture_inventoried(
    capture: BolaJsCapture, completed: set[str] | frozenset[str],
    inventoried: frozenset[tuple[str, str]],
) -> bool:
    """A capture is inventoried in its own worker, or its exact bytes at the same URL were.

    Identical bytes yield identical route leads, so a sibling capture of an already inventoried
    bundle is no further discovery lead. A different body at the same URL, or a capture whose
    digest is unknown, still needs its own worker's inventory."""
    if capture.transaction_id in completed:
        return True
    return (
        _SHA256_HEX.fullmatch(capture.body_sha256) is not None
        and (capture.url, capture.body_sha256) in inventoried
    )


def inventory_gaps(
    state: ExplorationState, *, declared: bool = False,
) -> tuple[tuple[str, str, str, str], ...]:
    """A successful JavaScript fetch is a discovery lead until inventoried.

    It is inventoried by a completed inventory in that worker, or by any worker's completed
    inventory of the same canonical URL and body SHA-256 (`js_capture_inventoried`).

    `declared` is true for a run that requests BOLA work through a structured signal (the
    planner_guidance declaration, a scan selection or a coverage ledger); otherwise the gaps
    count only once earlier work of the run engaged BOLA."""
    if not declared and not bola_assessment_active(state):
        return ()
    inventoried = inventoried_js_bodies(state)
    gaps: list[tuple[str, str, str, str]] = []
    for summary in state.summaries:
        completed = set(summary.completed_js_inventories)
        for capture in summary.observed_js_captures:
            if not js_capture_inventoried(capture, completed, inventoried):
                gaps.append((
                    summary.intent_id, summary.worker_run_id,
                    capture.transaction_id, capture.url,
                ))
    return tuple(gaps)


def effective_inventory_partial_counts(
    state: ExplorationState,
) -> tuple[int, ...]:
    """Resolve pending-script-only attempts against later completed JS inventories.

    The summary metadata comes from retained tool output and validated transaction
    bodies. A matching origin alone does not discharge a pending script URL.
    """
    counts = []
    for summary in state.summaries:
        later_completed = {
            url
            for later in state.summaries
            if later.round_index > summary.round_index
            for url in later.bola_completed_script_urls
        }
        resolved = sum(
            bool(fetches) and set(fetches) <= later_completed
            for fetches in summary.bola_inventory_pending_fetches
        )
        counts.append(max(0, summary.bola_inventory_partial_count - resolved))
    return tuple(counts)
