"""Chronological links between host-assessed finding occurrences in a report."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, parse_qsl, unquote, urlsplit, urlunsplit

from base_harness.redaction import (
    _SECRET_HEADERS,
    MASK,
    _collect_body_secrets,
    harvest_record_secrets,
    is_sensitive_name,
    mask_url,
    sanitize_output_text,
)
from base_harness.types import (
    IntentTask,
    SupersessionLink,
    VerifierSubjectRejection,
    VulnerabilityRecord,
)
from base_harness.verdict_tiers import _words, host_family_for_intent, resolve_family
from base_harness.worker_profiles import (
    AUTH_TOKEN_TAMPER_TOOL,
    PASSIVE_HTTP_VERIFY_TOOL,
    PENTEST_ORACLE_TOOL,
    SQLMAP_SCAN_TOOL,
    XSS_STORED_FLOW_TOOL,
)

SUPERSESSION_RULE = "supersession-1"
# A verifier's explicit refusal of its subject (`types.VerifierSubjectRejection`): unlike None,
# `subject_key` never replaces it with the row's target.
REJECTED_SUBJECT = VerifierSubjectRejection()
# An observed credential at least this long matches anywhere in a component (substring); a
# shorter one matches only as a whole token, so a one-character cookie value does not drop
# every route that merely contains that letter.
_SUBSTRING_SECRET = 4
_STAMP_TOOLS = frozenset(
    {
        PENTEST_ORACLE_TOOL,
        SQLMAP_SCAN_TOOL,
        "bola_verify_case",
        XSS_STORED_FLOW_TOOL,
        "xss_verify_reflected",
        "xss_verify_dom",
        "xss_verify_stored",
        "xss_verify_stored_generic",
        PASSIVE_HTTP_VERIFY_TOOL,
        AUTH_TOKEN_TAMPER_TOOL,
    }
)


@dataclass(frozen=True, slots=True)
class SubjectKey:
    family: str
    origin: str
    route: str
    parameters: frozenset[str] | None
    authenticated: bool | None


@dataclass(frozen=True, slots=True)
class Occurrence:
    index: int
    vulnerability_id: str
    intent_id: str
    worker_run_id: str
    verdict: str
    assurance_tier: str
    producer_kind: str
    proposed_verdict: str | None
    disputed: bool
    subject: SubjectKey | None
    claim_key: tuple[str, str] | None
    retry_chain: tuple[str, ...]


def _url(target: str) -> SplitResult | None:
    if not isinstance(target, str) or not target:
        return None
    if any(c.isspace() or ord(c) < 32 or c in '\\<>"' for c in target):
        return None
    if target.lower().count("://") != 1:
        return None
    try:
        parts = urlsplit(target)
        if (
            parts.scheme not in ("https", "http")
            or not parts.hostname
            or parts.username is not None
        ):
            return None
        # Reading port rejects malformed and out-of-range values.
        if parts.port == 0:
            return None
    except ValueError:
        return None
    return parts._replace(netloc=parts.netloc.lower(), path=parts.path.rstrip("/"), fragment="")


def _observed_in(folded: str, secret: str) -> bool:
    if len(secret) >= _SUBSTRING_SECRET:
        return secret in folded
    # A short value counts only where no letter or digit touches it on either side.
    return re.search(rf"(?<![^\W_]){re.escape(secret)}(?![^\W_])", folded) is not None


def carries_credential(text: object, secrets: Iterable[str] = ()) -> bool:
    """Whether a subject component (origin, route, parameter name) or the raw URL it came from
    holds a credential.

    Fail closed: a non-string, text the shared redactor (`redaction.sanitize_output_text`,
    `redaction.mask_url` for matrix session segments and credential query values) would change,
    text already holding the redaction marker, and text containing one of `secrets` (values the
    caller observed, such as harvested credential headers, of any length) all count, both as
    written and percent-decoded. The marker and `secrets` match case-insensitively: a host is
    case-insensitive, so `AbC.example` and `abc.example` carry the same value. A secret shorter
    than four characters matches only as a whole token (not touching a letter or digit). A
    subject with such a component is dropped whole, never masked: a masked route would let two
    different credentials share one subject and link unrelated rows."""
    if not isinstance(text, str):
        return True
    known = {
        s.casefold() for s in secrets if isinstance(s, str) and s and s.casefold().strip()
    }
    marker = MASK.casefold()
    for form in dict.fromkeys((text, unquote(text))):
        folded = form.casefold()
        if (
            marker in folded
            or sanitize_output_text(form, redact_paths=False) != form
            or mask_url("https://subject.invalid" + form) != "https://subject.invalid" + form
            or ("://" in form and mask_url(form) != form)
            or any(_observed_in(folded, secret) for secret in known)
        ):
            return True
    return False


def _record_values(record: Mapping[str, Any]) -> list[str]:
    """Every credential value `redaction.harvest_record_secrets` would collect from one record,
    without its four-character floor (`redaction._harvest_secrets` applies one regardless of
    `min_length`). The locations are the same structural ones: credential headers, cookie and
    set-cookie values, sensitive body/query fields, URL userinfo. Nothing is guessed."""
    found: list[str] = []

    def add(value: Any) -> None:
        if isinstance(value, str) and value and value != MASK:
            found.append(value)

    def add_cookie(value: str) -> None:
        # A quoted cookie value (`sid="abc"`, RFC 6265 cookie-value) is sent and echoed bare
        # too: harvest it as written and without its double quotes.
        add(value)
        if len(value) >= 2 and value[0] == value[-1] == '"':
            add(value[1:-1].strip())

    for section_name in ("request", "response"):
        section = record.get(section_name)
        if not isinstance(section, Mapping):
            continue
        for header in section.get("headers") or ():
            if not isinstance(header, Mapping):
                continue
            name = str(header.get("name", "")).lower()
            value = str(header.get("value", ""))
            if not value:
                continue
            if name == "cookie":
                for pair in value.split(";"):
                    add_cookie(pair.strip().partition("=")[2].strip())
                add(value)
            elif name == "set-cookie":
                add_cookie(value.split(";", 1)[0].partition("=")[2].strip())
            elif name in _SECRET_HEADERS or is_sensitive_name(name):
                if value.lower().startswith(("bearer ", "basic ")):
                    add(value.partition(" ")[2].strip())
                add(value)
        body = section.get("body")
        if isinstance(body, Mapping) and isinstance(body.get("text"), str):
            _collect_body_secrets(body["text"], add)
    request = record.get("request")
    if isinstance(request, Mapping):
        raw_url = request.get("url")
        if isinstance(raw_url, str) and raw_url:
            with suppress(ValueError):
                parts = urlsplit(raw_url)
                add(parts.password)
                add(parts.username)
                for name, value in parse_qsl(parts.query, keep_blank_values=True):
                    if is_sensitive_name(name):
                        add(value)
        for item in request.get("query") or ():
            if isinstance(item, Mapping) and is_sensitive_name(str(item.get("name", ""))):
                add(str(item.get("value", "")))
    return found


def record_secrets(records: Iterable[Mapping[str, Any]]) -> tuple[str, ...] | None:
    """Credential values the verifier's own records carry, of any length, for
    `verifier_subject(secrets=...)`: `redaction.harvest_record_secrets` plus the shorter values
    its floor drops (`_record_values`). An exact observed credential of one to three characters
    still drops a subject (`carries_credential` matches it as a whole token). None when the
    records cannot be read (a body nested too deep to parse, say): the caller then rejects its
    subject rather than give an unchecked one."""
    try:
        readable = [record for record in records if isinstance(record, Mapping)]
        found = dict.fromkeys(harvest_record_secrets(readable, min_length=1))
        for record in readable:
            found.update(dict.fromkeys(_record_values(record)))
    except (RecursionError, ValueError, TypeError):
        return None
    return tuple(sorted(found, key=len, reverse=True))


def verifier_subject(
    url: object,
    parameters: Iterable[str] | None,
    *,
    authenticated: bool | None,
    secrets: Iterable[str] = (),
) -> dict[str, Any] | VerifierSubjectRejection:
    """The supersession subject a registered host verifier returns beside its finding.

    The verifier hands it to the host as `ToolOutput.verifier_subject`, an in-process channel
    (the executor and the agent loop carry it to `RunResult.verifier_subjects`, the engine
    keeps it in private run state). It is never written to `Finding.collection`, the tool
    content, an event or a report, so a run's public bytes are what they were before stamps.

    `url` is the (masked) URL the verifier tested; only its origin and path are kept.
    `parameters` names the inputs the verifier tested: None when the call does not identify
    them (a path segment, a whole request), an empty iterable for the whole route. Pass
    `authenticated=True` only when the verifier's requests carried a host auth context and
    False otherwise; a PASS stamped False never closes a REVIEW that may be authenticated.

    `REJECTED_SUBJECT` (never None) when the URL is not one absolute http(s) URL, a parameter
    name is not a non-empty string, or the raw URL as given, the origin, the route or a
    parameter name carries a credential (`carries_credential` with the caller's `secrets`,
    case-insensitive). A rejected finding has no subject at all: `subject_key` does not fall
    back to its target, which usually names the same credential-bearing route."""
    parts = _url(url) if isinstance(url, str) else None
    if parts is None:
        return REJECTED_SUBJECT
    names = None
    if parameters is not None:
        given = list(parameters)
        if not all(isinstance(p, str) and p for p in given):
            return REJECTED_SUBJECT
        names = sorted(set(given))
    origin, route = f"{parts.scheme}://{parts.netloc}", parts.path or "/"
    secrets = tuple(secrets)
    if any(carries_credential(part, secrets) for part in (url, origin, route, *(names or ()))):
        return REJECTED_SUBJECT
    return {
        "origin": origin,
        "route": route,
        "parameters": names,
        "authenticated": authenticated if type(authenticated) is bool else None,
    }


def reproducible_from_public_rows(records: Iterable[VulnerabilityRecord]) -> bool:
    """Whether public rows alone recompute a run's links. Not when a row came from a registered
    stamping verifier: its subject was host-private (never published), so a reader of public
    rows falls back to the row's target and may link differently, though nothing is wrong."""
    return not any(
        row.assessment is not None
        and row.assessment.producer_kind == "verifier"
        and row.assessment.producer_tool in _STAMP_TOOLS
        for row in records
    )


def settled_superseded_ids(links: Iterable[SupersessionLink]) -> frozenset[str]:
    """Occurrence IDs a later host-settled result superseded. `restated` links are display
    only and never leave this function: a restated REVIEW is still open work."""
    return frozenset(link.superseded_id for link in links if link.relation == "settled")


def subject_key(
    record: VulnerabilityRecord,
    *,
    host_family: str,
    stamp: Mapping[str, Any] | VerifierSubjectRejection | None = None,
) -> SubjectKey | None:
    """The row's subject. `stamp` is the host-private verifier subject the engine kept for
    this occurrence (`verifier_subject`); it is trusted only on a verifier row of a registered
    stamping tool. A `VerifierSubjectRejection` stamp means the producer refused its subject:
    the row has none, and its target never stands in. Only an absent stamp (None) falls back to
    the target URL. `Finding.collection` is never read: a `subject` there is model or legacy
    data. No key carries a credential (`carries_credential` on the raw target or stamp and on
    each kept component): such a row has no subject."""
    finding, assessment = record.finding, record.assessment
    if isinstance(stamp, VerifierSubjectRejection):
        return None
    if assessment is None or not isinstance(finding.check, str):
        return None
    family, ambiguous = resolve_family(finding.check, host_family=host_family)
    if ambiguous or not _words(finding.check):
        return None
    if family is None:
        family = (
            finding.check.strip().lower()
            if assessment.producer_kind == "verifier"
            else "check:" + "".join(_words(finding.check))
        )
    if (
        stamp is not None
        and assessment.producer_kind == "verifier"
        and assessment.producer_tool in _STAMP_TOOLS
    ):
        if not isinstance(stamp, Mapping):
            return None
        origin, route = stamp.get("origin"), stamp.get("route")
        parts = _url(origin) if isinstance(origin, str) else None
        params, auth = stamp.get("parameters"), stamp.get("authenticated")
        if (
            not parts
            or origin.lower().rstrip("/") != f"{parts.scheme}://{parts.netloc}"
            or not isinstance(route, str)
            or not route.startswith("/")
            or any(c in route for c in "?#")
            or _url(origin.rstrip("/") + route) is None
            or (auth is not None and type(auth) is not bool)
            or (
                params is not None
                and (
                    not isinstance(params, (list, tuple, frozenset))
                    or not all(isinstance(p, str) and p for p in params)
                )
            )
            or any(
                carries_credential(part)
                for part in (origin + route, origin, route, *(params or ()))
            )
        ):
            return None
        return SubjectKey(
            family,
            f"{parts.scheme}://{parts.netloc}",
            route.rstrip("/"),
            None if params is None else frozenset(params),
            auth,
        )
    parts = _url(finding.target)
    if not parts:
        return None
    names = frozenset(k for k, _ in parse_qsl(parts.query, keep_blank_values=True))
    origin = f"{parts.scheme}://{parts.netloc}"
    # The raw target first: `_url` lowercases the host and drops the fragment, and the query
    # values it does not keep still name what the row was about.
    if any(carries_credential(part) for part in (finding.target, origin, parts.path, *names)):
        return None
    return SubjectKey(family, origin, parts.path, names or None, None)


def occurrence(
    index: int,
    record: VulnerabilityRecord,
    *,
    host_family: str,
    retry_chain: tuple[str, ...],
    stamp: Mapping[str, Any] | VerifierSubjectRejection | None = None,
) -> Occurrence | None:
    assessment = record.assessment
    if assessment is None:
        return None
    parts = _url(record.finding.target)
    return Occurrence(
        index,
        record.vulnerability_id,
        record.intent_id,
        record.worker_run_id,
        record.finding.verdict.value,
        assessment.assurance_tier,
        assessment.producer_kind,
        assessment.proposed_verdict,
        record.revalidation_status in ("refuted", "inconclusive"),
        subject_key(record, host_family=host_family, stamp=stamp),
        (urlunsplit(parts), record.finding.check.strip().lower())
        if parts and isinstance(record.finding.check, str) else None,
        retry_chain,
    )


def _match(source: Occurrence, later: Occurrence, *, restated: bool) -> str | None:
    left, right = source.subject, later.subject
    if left is None or right is None:
        return None
    if (left.origin, left.route) != (right.origin, right.route):
        return None
    exact = source.claim_key is not None and source.claim_key == later.claim_key
    same_family = left.family == right.family
    # A general model claim and a non-specialist verifier check have distinct family
    # namespaces. Only their identical URL and check (M3) can match across those namespaces.
    if not same_family and (
        not exact
        or {left.family, right.family}
        != {
            source.claim_key[1],
            "check:" + "".join(_words(source.claim_key[1])),
        }
    ):
        return None
    if later.verdict == "PASS" and left.authenticated is not False and right.authenticated is False:
        return None
    if left.parameters is not None and right.parameters is not None:
        matches = (
            left.parameters == right.parameters if restated else left.parameters <= right.parameters
        )
        # Exact URL and a retry reference cannot override contradictory host parameters.
        if not matches:
            return None
        if same_family:
            return "host_subject"
    if same_family and not restated and source.intent_id in later.retry_chain:
        return "answered_retry"
    if exact:
        return "exact_claim"
    return None


def build_links(occurrences: Sequence[Occurrence]) -> tuple[SupersessionLink, ...]:
    """First eligible settlement wins. Fold remaining open reviews toward the newest one."""
    # Walk backwards so that all later eligible rows are known. Keep separate subject buckets
    # and do not fold an open concern under a review which has itself been settled.
    settled = defaultdict(list)
    reviews = defaultdict(list)
    links = []
    for row in reversed(occurrences):
        subject = row.subject
        if subject is None:
            continue
        key = (subject.origin, subject.route)
        if row.verdict != "REVIEW":
            if not row.disputed and (
                (
                    row.verdict == "FAIL"
                    and row.assurance_tier in ("llm_assessed", "specialist_verifier")
                )
                or (row.verdict == "PASS" and row.assurance_tier == "specialist_verifier")
            ):
                settled[key].append(row)
            continue
        if row.assurance_tier != "unassessed":
            continue
        for later in reversed(settled[key]):
            if later.index <= row.index or (
                row.proposed_verdict == "FAIL" and later.verdict != "FAIL"
            ):
                continue
            if match := _match(row, later, restated=False):
                links.append(
                    SupersessionLink(row.vulnerability_id, later.vulnerability_id, "settled", match)
                )
                break
        else:
            for later in reviews[key]:
                if later.index > row.index and (match := _match(row, later, restated=True)):
                    links.append(
                        SupersessionLink(
                            row.vulnerability_id, later.vulnerability_id, "restated", match
                        )
                    )
                    break
            else:
                reviews[key].append(row)
    return tuple(reversed(links))


def links_for_records(
    records: Sequence[VulnerabilityRecord],
    tasks: Mapping[str, IntentTask],
    subjects: Mapping[str, Mapping[str, Any] | VerifierSubjectRejection] | None = None,
) -> tuple[SupersessionLink, ...]:
    """Read reviewed occurrences in recording order, using the supplied host task identities.

    `subjects` maps a vulnerability ID to the host-private verifier subject (or rejection) the
    engine kept for it. A reader of public rows (restore) has none and passes nothing."""
    subjects = subjects or {}
    occurrences = []
    for index, row in enumerate(records):
        task = tasks.get(row.intent_id)
        family = ""
        chain = []
        if task is not None:
            family = host_family_for_intent(
                profile_id=task.profile_id,
                candidate_id=task.candidate_id,
                bola_candidate_id=task.bola_candidate_id,
                xss_chain=task.xss_chain,
            )
            parent = task.retry_of
            while isinstance(parent, str) and parent in tasks and parent not in chain:
                chain.append(parent)
                parent = tasks[parent].retry_of
        item = occurrence(
            index, row, host_family=family, retry_chain=tuple(chain),
            stamp=subjects.get(row.vulnerability_id),
        )
        if item is not None:
            occurrences.append(item)
    return build_links(occurrences)


def validate_report_links(
    doc: Mapping[str, Any],
    rows: Sequence[Mapping[str, Any]],
    summary: Mapping[str, Any],
) -> None:
    """Validate link grammar, ordering, verdict direction and raw/open tallies on archive reads."""
    objective = doc.get("objective")
    constraints = objective.get("constraints") if isinstance(objective, Mapping) else None
    if (
        "supersession" in doc
        or doc.get("assurance_policy") is None
        or doc.get("finding_detail")
        or not isinstance(constraints, Mapping)
        or constraints.get("context_mode") != "intent_lineage"
    ):
        raise ValueError("supersession outside a detailed tier-aware intent_lineage report")
    positions = {}
    for i, row in enumerate(rows):
        identifier = row.get("vulnerability_id") if isinstance(row, Mapping) else None
        if not isinstance(identifier, str) or not identifier or identifier in positions:
            raise ValueError("invalid supersession occurrence ID")
        if (
            row.get("run_id") != doc.get("run_id")
            or not isinstance(row.get("assessment"), Mapping)
            or not isinstance(row.get("finding"), Mapping)
        ):
            raise ValueError("invalid supersession occurrence owner or assessment")
        positions[identifier] = i
    settled = restated = reviews = 0
    for i, row in enumerate(rows):
        review = row["finding"].get("verdict") == "REVIEW"
        reviews += review
        if "supersession" not in row:
            continue
        link = row["supersession"]
        if (
            not review
            or not isinstance(link, Mapping)
            or set(link) != {"by", "relation", "match", "rule"}
            or link["rule"] != SUPERSESSION_RULE
            or not isinstance(link["by"], str)
            or positions.get(link["by"], -1) <= i
        ):
            raise ValueError("invalid supersession link")
        target = rows[positions[link["by"]]]
        verdict = target["finding"].get("verdict")
        if link["relation"] == "restated":
            if (
                verdict != "REVIEW"
                or "supersession" in target
                or link["match"] not in ("host_subject", "exact_claim")
            ):
                raise ValueError("invalid restated supersession link")
            restated += 1
        elif link["relation"] == "settled":
            if (
                verdict not in ("PASS", "FAIL")
                or target.get("revalidation_status") in ("refuted", "inconclusive")
                or link["match"] not in ("host_subject", "answered_retry", "exact_claim")
                or verdict == "PASS"
                and (
                    target["assessment"].get("assurance_tier") != "specialist_verifier"
                    or row["assessment"].get("proposed_verdict") == "FAIL"
                )
            ):
                raise ValueError("invalid settled supersession link")
            settled += 1
        else:
            raise ValueError("invalid supersession relation")
    expected = {
        "rule": SUPERSESSION_RULE,
        "superseded_review_findings": settled,
        "restated_review_findings": restated,
        "open_review_findings": reviews - settled,
    }
    actual = summary.get("supersession")
    if (
        not (settled or restated)
        or actual != expected
        or any(type(actual[k]) is not int for k in expected if k != "rule")
        or type(summary.get("review_findings")) is not int
        or summary["review_findings"] != reviews
        or type(summary.get("open_review_findings")) is not int
        or summary["open_review_findings"] != reviews - settled
    ):
        raise ValueError("supersession counts do not match finding rows")
