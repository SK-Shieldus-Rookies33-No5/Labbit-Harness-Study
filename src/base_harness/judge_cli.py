"""Publish a detached review of one closed run revision using an explicit judge provider."""

import argparse
import json
import math
import re
import sqlite3
import sys
import time
import unicodedata
from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import asdict, replace
from datetime import UTC, datetime
from pathlib import Path
from threading import Event, Lock, get_ident
from urllib.parse import unquote, urlsplit
from uuid import uuid4

from .check_families import specialist_check
from .config import load_model_config, read_experiment_env
from .deadline import Deadline, DeadlineExceeded, current_deadline, deadline_scope
from .errors import HarnessError
from .judge import (
    _CHAIN_FAULTS,
    _LEGACY_POLICY,
    CLAIM_KINDS,
    INPUT_TOO_LARGE,
    MAX_HANDLES,
    NO_ADMISSIBLE_EVIDENCE,
    OMISSION_REASONS,
    JudgeCandidate,
    build_judge_packet,
    canonical,
    claim_kind_required,
    evaluate_judge_packet,
    packet_reaches_model,
    parse_judge_response,
    public_omission_counts,
)
from .model import build_model_client
from .model.exchanges import ExchangeCapture
from .protocols import observe_model_sends
from .redaction import mask_text, sanitize_output_text
from .report.assessment_projection import harvest_selected_secrets, project_selected_evidence
from .report.assessment_source import AssessmentSourceError, read_assessment_source
from .types import FinishReason, Message

CAVEAT = (
    "Judge findings are llm_assessed for cited samples only. They do not modify "
    "deterministic settlement, coverage, contract results, or confirmations."
)

# Display order of the top verdict table; anything outside the closed verdict set sorts last.
_VERDICT_ORDER = {"FAIL": 0, "REVIEW": 1, "PASS": 2}
_CELL_LIMIT = 96
_CELL_TOKEN = re.compile(r"[A-Za-z0-9_]{1,64}")
_CELL_MARKUP = re.compile(r"([\\`*_\[\]#|~!])")


# ENH-07: what a strict-parse failure tells the model on its one repair attempt. Fixed texts only:
# neither the rejected answer nor any evidence is ever echoed back.
_FORMAT_PROBLEMS = {
    "invalid response size": "the answer exceeds 8192 UTF-8 bytes",
    "duplicate key": "a key appears twice",
    "invalid fields": "the object does not have exactly the required keys",
    "invalid enum": "verdict or confidence is outside its allowed values",
    "invalid text": "rationale or missing_evidence is not a string within its byte limit",
    "invalid claim_kind": "claim_kind is not a short string",
    "invalid citations": "rationale is empty or citations is not a list within its limit",
    "invalid citation": (
        "a citation does not have exactly handle, field and quote as strings, or a handle "
        "is not like E1"
    ),
}


def _format_problem(response, packet):
    """Why a judge answer would be graded JUDGE_INVALID_FORMAT, or None.

    Mirrors evaluate_judge_packet branch for branch, so every answer it grades
    JUDGE_INVALID_FORMAT (and only those) gets the retry: a tool call or a refusal is graded
    otherwise and never retried; a cut-off answer (length), an answer that ended for another
    reason (other) or under another role, and a STOP answer that the strict parser (or the
    judge-policy-5 claim_kind vocabulary) rejects are format failures."""
    message = response.message
    if message.tool_calls or response.finish_reason == FinishReason.TOOL_CALLS:
        return None
    if response.finish_reason == FinishReason.REFUSAL:
        return None
    if response.finish_reason == FinishReason.LENGTH:
        return "the answer was cut off at the output limit; keep it much shorter"
    if response.finish_reason != FinishReason.STOP or message.role != "assistant":
        return "the answer did not end normally; reply with only the JSON object as plain text"
    try:
        proposal = parse_judge_response(message.content, policy=packet.policy_version)
    except json.JSONDecodeError:
        return "the answer is not one raw JSON object (no prose, no markdown code fences)"
    except (ValueError, RecursionError) as exc:
        return _FORMAT_PROBLEMS.get(str(exc), "the answer does not match the required schema")
    if claim_kind_required(packet) and proposal.claim_kind not in CLAIM_KINDS:
        return "claim_kind is not weakness, control_held or observation_only"
    return None


def _format_reminder(packet, problem):
    keys = (
        "verdict, confidence, citations, rationale, missing_evidence"
        if packet.policy_version == _LEGACY_POLICY
        else "verdict, claim_kind, confidence, citations, rationale, missing_evidence"
    )
    return (
        f"[host format check] Your previous answer was rejected before grading: {problem}. "
        f"Answer again with only one raw JSON object with exactly these keys: {keys}. Follow "
        "the system instructions and byte limits; keep rationale to a few short sentences. "
        "This is the only retry."
    )


class _RetryNotSent(DeadlineExceeded):
    """The retry's window closed before its request was handed to the provider's transport."""


class _FormatRetryModel:
    """One judge item's model: at most one bounded format-repair retry (ENH-07).

    The retry has its own capture-bound client and call ID within the same item deadline.
    After preparation, the lock protects retry admission, each observed SDK send and the
    final handoff check inside ExchangeHTTPClient's selected transport. Clients without
    that hook still use the send gate if observable, otherwise only preflight checks apply.

    Under the same lock close() freezes retry_call_id and expires the retry window. It
    then waits for other threads' gated sends until the item deadline, indefinitely if
    there is none. Closing cannot cancel an admitted handoff. A refusal preserves the
    first answer only if no attempt was sent.
    """

    def __init__(self, first, bind_retry, packet):
        self._first = first
        self._bind_retry = bind_retry
        self._packet = packet
        self._lock = Lock()
        self._closed = False
        self._window = None
        self._item_deadline = None
        self._sent = 0
        self._in_flight = 0
        self._sender = None
        self._settled = Event()
        self._settled.set()
        self.retry_call_id = None

    def close(self):
        with self._lock:
            self._closed = True
            if self._window is not None:
                self._window.expire()
            wait = self._in_flight and self._sender != get_ident()
            item_deadline = self._item_deadline
        if wait:
            remaining = None if item_deadline is None else item_deadline.remaining()
            self._settled.wait(None if remaining is None else max(0.0, remaining))

    def _refuse_unless_open(self, when):
        """Under the lock: raise unless the retry's window is open."""
        if self._closed or self._window is None or self._window.expired():
            raise _RetryNotSent(f"judge-retry window closed before the retry {when}")

    def _admit_send(self):
        """The provider client is about to send a retry request: its gate, or a refusal."""
        with self._lock:
            self._refuse_unless_open("was sent")
        return self._send_gate()

    @contextmanager
    def _send_gate(self):
        with self._lock:
            self._refuse_unless_open("was sent")
            self._in_flight += 1
            self._sender = get_ident()
            self._settled.clear()
            # Clients without a handoff hook count as sent at gate entry.
            self._sent += 1
        handed = False

        def hand_off():
            nonlocal handed
            with self._lock:
                if self._closed or self._window.expired():
                    # Undo only this attempt's provisional count, before its first handoff.
                    if not handed:
                        self._sent -= 1
                    raise _RetryNotSent(
                        "judge-retry window closed before the retry reached the transport"
                    )
                handed = True

        try:
            yield hand_off
        finally:
            with self._lock:
                self._in_flight -= 1
                if not self._in_flight:
                    self._sender = None
                    self._settled.set()

    def _not_sent(self, response):
        """The retry sent nothing: the first answer keeps the outcome."""
        with self._lock:
            if not self._closed:
                self.retry_call_id = None
        return response

    def _may_start(self, deadline):
        return not self._closed and self.retry_call_id is None and not (
            deadline is not None and deadline.expired()
        )

    def complete_phase(self, phase, messages, tools):
        response = self._first.complete_phase(phase=phase, messages=messages, tools=tools)
        problem = _format_problem(response, self._packet)
        deadline = current_deadline()
        if problem is None:
            return response
        with self._lock:
            if not self._may_start(deadline):
                return response
        # Prepared outside the lock so close() never waits on it; nothing is sent yet.
        call_id = uuid4().hex
        retry = self._bind_retry(call_id)
        retry_messages = [*messages, Message("user", _format_reminder(self._packet, problem))]
        with self._lock:
            # Checked again after the preparation: the window may have closed or the deadline
            # passed meanwhile. The unsent client is dropped.
            if not self._may_start(deadline):
                return response
            # The retry's own window follows the item deadline (linked) and close() (expire).
            window = (
                deadline.child(None, label="judge-retry", linked=True)
                if deadline is not None
                else Deadline(None, label="judge-retry")
            )
            self._window = window
            self._item_deadline = deadline
            self.retry_call_id = call_id
        with deadline_scope(window):
            # close() or the item deadline may land between the lock and this call.
            if window.expired():
                return self._not_sent(response)
            try:
                with observe_model_sends(retry, self._admit_send):
                    return retry.complete_phase(phase=phase, messages=retry_messages, tools=tools)
            except _RetryNotSent:
                with self._lock:
                    sent = self._sent
                if sent:
                    raise  # an earlier attempt of this retry was sent: it failed in its window
                return self._not_sent(response)


class JudgeSummaryUnavailable(ValueError):
    """Selected worker summaries are missing or exceed the public projection limit after pruning."""


class _ProviderSecrets(dict):
    def get(self, name, default=None):
        return read_experiment_env(name) or default


VERIFIER_REASONS = {
    "INCOMPLETE_TEST",
    "NOT_OBSERVABLE",
    "CONFLICTING",
    "SUSPECTED_UNCONFIRMED",
    "BOOLEAN_BLIND_SQLI_INSUFFICIENT_OR_CONFLICTING_EVIDENCE",
    "PRODUCER_NOT_ADMITTED",
}


def _call_id(value):
    """A usable evidence reference: a non-empty string. Anything else names no call."""
    return isinstance(value, str) and bool(value)


def _http_parent_call_id(call):
    match = re.fullmatch(r"(.+)\.http\.[0-9]+", call)
    return match.group(1) if match else None


def _activity_statuses(summary):
    statuses = {}
    for activity in summary["tool_activities"]:
        statuses.setdefault(activity["call_id"], []).append(activity.get("status"))
    return statuses


def _fault(reason):
    """A chain-fault omission reason, checked against judge.py's closed vocabulary."""
    if reason not in _CHAIN_FAULTS:
        raise ValueError(f"unknown chain fault {reason!r}")
    return reason


def _summary_slice(data):
    summary = {
        k: data[k] for k in ("worker_run_id", "intent_id", "intent", "stop_reason") if k in data
    }
    summary["findings"] = []
    calls = set()
    for f in data.get("findings", []):
        finding = {
            k: f[k] for k in ("verdict", "check", "target", "title", "reason_code") if k in f
        }
        # Every reference is kept, a malformed one (not a non-empty string, or not an object)
        # included: _packets turns it into a blocking missing_anchor, so the loss stays visible.
        finding["evidence"] = [
            {"call_id": r.get("call_id") if isinstance(r, dict) else None}
            for r in f.get("evidence", [])
        ]
        calls.update(r["call_id"] for r in finding["evidence"] if _call_id(r["call_id"]))
        summary["findings"].append(finding)
    # HTTP subtransactions may have only their enclosing tool call in the activity log.
    activities = [
        a for a in data.get("tool_activities", [])
        if isinstance(a, dict) and _call_id(a.get("call_id"))
    ]
    missing = calls.difference(a["call_id"] for a in activities)
    activity_ids = calls.union(_http_parent_call_id(call) for call in missing)
    summary["tool_activities"] = [
        {"call_id": a["call_id"], "status": a.get("status")}
        for a in activities if a["call_id"] in activity_ids
    ]
    return summary


# Rows projected per call. A judged item needs a handful; a wider selection is
# split so that no run size reaches the projection's whole-selection cap.
_SLICE = 64


class _ItemProjection:
    """Project one item's evidence at a time, masked with the secrets of the whole run."""

    def __init__(self, source, rows, declared):
        self._source = replace(source, evidence=())
        self._declared = declared
        self._observed = harvest_selected_secrets(
            replace(source, evidence=rows), declared_secrets=declared
        )
        if self._observed is None:
            raise AssessmentSourceError()
        self.rows = rows
        self.registry = self._project(())[1]
        # (private row, public copy) of each summary that survives its own projection.
        self.summaries = tuple(
            (row, copy)
            for row in rows
            if row.kind == "worker_summary"
            for copy in self.items((row,))
        )

    def _project(self, rows):
        projection, registry = project_selected_evidence(
            replace(self._source, evidence=tuple(rows)),
            declared_secrets=self._declared,
            observed_secrets=self._observed,
        )
        if registry is None:
            raise AssessmentSourceError()
        return projection.items, registry

    def items(self, rows):
        rows = list(rows)
        return [
            copy
            for start in range(0, len(rows), _SLICE)
            for copy in self._project(rows[start : start + _SLICE])[0]
        ]


def _chain_keys(config):
    """Every non-empty API key of the judge's failover chain, the primary first.

    The fallbacks' keys are as secret as the primary's: any of them can be echoed in the
    archived evidence or by the provider that ends up serving the request.
    """
    keys = []
    for member in (config, *config.fallbacks):
        if member.api_key and member.api_key not in keys:
            keys.append(member.api_key)
    return tuple(keys)


def _project(source, *api_keys):
    # The verified reader permits a worker ID in the inner run field. Bind that
    # legacy shape to its verified outer owner for projection only.
    rows = []
    for row in source.evidence:
        if row.kind == "traffic":
            if not (row.source and row.intent_id):
                raise AssessmentSourceError()
            data = json.loads(row.data)
            if data.get("run_id") == row.worker_run_id:
                data["run_id"] = source.run_id
                row = replace(row, data=canonical(data).encode())
        elif row.kind == "worker_summary":
            row = replace(row, data=canonical(_summary_slice(json.loads(row.data))).encode())
        rows.append(row)
    declared = tuple(key for key in api_keys if len(key) >= 8)
    projection = _ItemProjection(source, tuple(rows), declared)
    return projection, tuple(sorted(projection.registry | set(api_keys), key=len, reverse=True))


def _request_url(row):
    data = json.loads(row.data)
    request = data.get("request") if isinstance(data, dict) else None
    return request.get("url") if isinstance(request, dict) else None


# A route-template placeholder ("{id}"). It binds only as a whole path segment; anywhere else
# (host, part of a segment) it binds nothing.
_PLACEHOLDER = r"\{[A-Za-z0-9_.-]{1,64}\}"
_PLACEHOLDER_SEGMENT = re.compile(_PLACEHOLDER)

# --- Finding targets (judge-binding-3) ------------------------------------------------------
# A worker writes a finding target as free text: a URL with a method, a note, a query or
# several URLs and paths ("GET https://h/a?x=1 (JSON)", "https://h /a, /b"), or a route
# template ("https://h/items/{id}/detail"). _target_bindings reads it under these rules:
#
# 1. Header values are hidden (_header_spans, one pass). A header name ("Origin:", '"Link"=',
#    "Cookie:", any hyphenated name) hides the rest of its line ("\n" only ends a line: any
#    other line break hides more). It hides less, only the rest of its group, when it was
#    written inside a parenthesis or bracket and no quote character precedes it on its line (a
#    quote could make that group's opener text). A quoted string inside the value never ends
#    it. Nothing a header value holds is ever a subject.
# 2. Every other whitespace-delimited token names at most one subject, and only at its start,
#    after opening punctuation (_token_subject). A URL or path inside a token ("?next=/a",
#    "{id}/a") is never a subject. A subject must be followed only by closing punctuation;
#    anything else ("/a;v=1", "/items(1)", "/a,/b", "/a?x=1") means the text was cut short at
#    a delimiter, and the token binds nothing. So does a subject ending in ".", ":" or "!" (that
#    character may be its own or the sentence's), a token with a brace that is not a whole
#    "{name}" placeholder, and a token holding a control, format or space character.
# 3. A token naming an authority that is not a bindable HTTP(S) origin (a network-path
#    reference "//h/a", any other "://" in the token, an unparsable or non-HTTP URL, a port 0,
#    user info, a bad IPv6 literal) names an unknown origin. A cut-short URL still names its
#    origin. URLs bind as written (query and fragment ignored); bare paths bind only when the
#    text names exactly one origin and it is known.
# 4. When the text names no origin, a caller's default origin stands in only for a target that
#    is exactly "[METHOD] /path [(note)]" on one line, the note words from _NOTE_WORDS
#    (_DEFAULT_TARGET); any other text keeps the default out.
# 5. A route template binds only with at least one literal path segment: "/{a}/{b}" names no
#    endpoint.
_URL_SUBJECT = re.compile(
    rf"https?://(?:\[[0-9A-Za-z:.%]*\])?(?:[^\s,;<>\"'`()\[\]{{}}|\\^]|{_PLACEHOLDER})*",
    re.I,
)
_PATH_SUBJECT = re.compile(rf"/(?:[^\s,;<>\"'`()\[\]{{}}|\\^?#]|{_PLACEHOLDER})*")
_OPENERS = "([<\"'`"
_CLOSERS = re.compile(r"[)\]}>,;?'\"`.:!]*")
_AMBIGUOUS_END = frozenset(".:!")
_HEADER_NAME = re.compile(
    r"(?<![\w-])[\"']?(?:origin|referr?er|location|link|refresh|host|forwarded|destination"
    r"|cookie|authorization|accept|via|allow|vary|range|upgrade|prefer|warning|server"
    r"|sourcemap|date|etag|pragma|expect|from|te|trailer|expires|age|connection|digest"
    r"|priority|purpose|dnt|tk"
    r"|:(?:authority|path|scheme|method)"
    r"|[a-z][a-z0-9]*(?:-[a-z0-9]+)+)[\"']?\s*[:=]",
    re.I,
)
# A numeric port on a standalone absolute URL, including a short host like "api-gw:8443".
# Its authority colon cannot introduce a header value. Header syntax elsewhere still wins.
_URL_PORT = re.compile(
    r"(?<!\S)https?://[a-z0-9.-]+:(?P<port>[0-9]{1,5})(?=[/?#\s]|$)\S*", re.I | re.ASCII
)
_GROUPS = {"(": ")", "[": "]"}
_QUOTES = "\"'"
_DEFAULT_TARGET = re.compile(
    r"[ \t]*(?:(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)[ \t]+)?(?P<path>/(?!/)[^\s]*)"
    r"(?:[ \t]+\((?P<note>[A-Za-z0-9 _-]{0,64})\))?[ \t]*",
    re.I,
)
# Notes that describe the request, never where it went ("port 8443", "host evil", "on
# staging2" and every other word keep the default origin out).
_NOTE_WORDS = frozenset(
    (
        *("json", "xml", "html", "text", "form", "multipart", "body", "query", "params"),
        *("payload", "request", "response", "no", "with", "without", "as", "and", "or"),
        *("auth", "authenticated", "unauthenticated", "anonymous", "token", "header"),
        *("session", "cookie", "admin", "user", "guest", "other", "another", "own"),
        *("valid", "invalid", "expired", "missing", "read", "write", "create", "update"),
        *("delete", "list", "id", "object"),
    )
)
# An origin the text names but that never binds: bare paths beside it bind nothing.
_UNKNOWN_ORIGIN = ("", "", 0)
# Characters no target token or captured URL may hold: C0, space, DEL and C1 controls, and
# Unicode format, separator, surrogate, private-use and unassigned characters. urlsplit drops
# some of them (tab, CR, LF) silently, so they are refused before it runs.
_UNSAFE_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Co", "Cn", "Zs", "Zl", "Zp"))
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _unsafe_text(text):
    """Whether the text holds a character of _UNSAFE_CATEGORIES."""
    return any(
        char <= " " or "\x7f" <= char <= "\x9f" or unicodedata.category(char) in _UNSAFE_CATEGORIES
        for char in text
    )


def _url_binding(url):
    """(scheme, host, port, path) of an absolute HTTP(S) URL, or None.

    The query and fragment never take part: they vary between captures of one subject.
    Scheme and host compare case-insensitively and a default port equals its absence; the
    path compares exactly ("" is "/"). A URL holding an unsafe character is refused before it
    is parsed, never normalized."""
    if not isinstance(url, str) or _unsafe_text(url):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if (
        scheme not in _DEFAULT_PORTS
        or not parts.hostname
        # Any user info, empty ("https://@h/a") included, may name another host to a reader.
        or "@" in parts.netloc
        or port == 0
    ):
        return None
    return scheme, parts.hostname.lower(), port or _DEFAULT_PORTS[scheme], parts.path or "/"


def _template_ok(binding):
    """Whether a binding's braces, if any, are only whole-segment placeholders of its path, and
    a template has at least one literal segment (rule 5)."""
    if binding is None or "{" in binding[1] or "}" in binding[1]:
        return False
    segments = binding[3].split("/")
    placeholders = [bool(_PLACEHOLDER_SEGMENT.fullmatch(segment)) for segment in segments]
    return all(
        placeholder or not ({"{", "}"} & set(segment))
        for segment, placeholder in zip(segments, placeholders, strict=True)
    ) and (
        not any(placeholders)
        or any(
            segment and not placeholder
            for segment, placeholder in zip(segments, placeholders, strict=True)
        )
    )


def _origin_of(url):
    """(scheme, host, port) of an absolute HTTP(S) URL, or None."""
    bound = _url_binding(url)
    return None if bound is None else bound[:3]


def _next_index(text, chars, skip=None):
    """For each position i (and len(text)), the first j >= i with text[j] in chars (and not
    skip[j]), else len(text); one pass from the right."""
    following = [len(text)] * (len(text) + 1)
    for index in range(len(text) - 1, -1, -1):
        hit = text[index] in chars and not (skip and skip[index])
        following[index] = index if hit else following[index + 1]
    return following


def _escaped(text):
    """For each position, whether an odd run of backslashes precedes it; one pass."""
    flags, run = [], 0
    for char in text:
        flags.append(run % 2 == 1)
        run = run + 1 if char == "\\" else 0
    return flags


def _header_spans(text):
    """(start, end) of every header name and value in the text (rule 1), in one pass."""
    matches = list(_HEADER_NAME.finditer(text))
    if not matches:
        return []
    port_colons = {
        match.start("port") - 1 for match in _URL_PORT.finditer(text)
        if 0 < int(match["port"]) <= 65535
        and match[0].count("://") == 1
        and _token_subject(match[0]) == ("url", match[0], True)
    }
    line_end = _next_index(text, "\n")
    escaped = _escaped(text)
    # A backslash-escaped quote never closes a quoted string.
    next_quote = {quote: _next_index(text, quote, escaped) for quote in _QUOTES}
    # Where the line holding each position starts, and the last quote character before it
    # (escaped or not): one pass from the left, so a quote inside an earlier header's value
    # counts too.
    line_start, last_quote, start, quote_at = [], [], 0, -1
    for index, char in enumerate(text):
        line_start.append(start)
        last_quote.append(quote_at)
        if char == "\n":
            start = index + 1
        elif char in _QUOTES:
            quote_at = index
    spans, stack, position = [], [], 0
    for match in matches:
        if match.start() < position or match.end() - 1 in port_colons:
            continue
        # The groups still open where the header starts, carried from the previous one.
        for char in text[position : match.start()]:
            if char == "\n":
                stack.clear()
            elif char in _GROUPS:
                stack.append(_GROUPS[char])
            elif stack and char == stack[-1]:
                stack.pop()
        quoted = last_quote[match.start()] >= line_start[match.start()]
        closer = stack[-1] if stack and not quoted else None
        depth, index, end = 0, match.end(), line_end[match.end()]
        while index < end:
            char = text[index]
            if char in _QUOTES and not escaped[index]:
                if next_quote[char][index + 1] >= end:
                    # An unterminated quoted string hides the rest of the line.
                    index = end
                    break
                index = next_quote[char][index + 1] + 1
                continue
            if char in _GROUPS:
                depth += 1
            elif char in _GROUPS.values():
                if depth:
                    depth -= 1
                elif char == closer:
                    break
            index += 1
        spans.append((match.start(), index))
        position = index
    return spans


def _token_subject(token):
    """(kind, subject, exact) of what a token starts with, or None (rules 2 and 3).

    kind is "url", "path" or "authority" (an authority that never binds); exact is False when
    the token was cut short, ends ambiguously, holds a malformed brace or an unsafe
    character, and such a subject binds nothing."""
    body = token.lstrip(_OPENERS)
    if body.startswith("//") or ("://" in body and not _URL_SUBJECT.match(body)):
        return "authority", None, False
    match = _URL_SUBJECT.match(body)
    kind = "url"
    if match is None:
        match, kind = _PATH_SUBJECT.match(body), "path"
    if match is None:
        return None
    subject = match.group()
    exact = (
        _CLOSERS.fullmatch(body, match.end()) is not None
        and subject[-1] not in _AMBIGUOUS_END
        and not ({"{", "}"} & set(_PLACEHOLDER_SEGMENT.sub("", body)))
        and not _unsafe_text(token)
    )
    if kind == "url" and "://" in body[match.end() :]:
        exact = False
    return kind, subject, exact


def _default_form(target):
    """Whether the whole target is "[METHOD] /path [(note)]" with known note words (rule 4)."""
    match = _DEFAULT_TARGET.fullmatch(target)
    return match is not None and all(
        word.lower() in _NOTE_WORDS for word in (match.group("note") or "").split()
    )


def _target_bindings(target, default_origin=None):
    """Every origin+path the free-text finding target names (rules 1-5 above).

    default_origin, (scheme, host, port), stands in for the origin only when the whole target
    is "[METHOD] /path [(note)]"; without it such a bare path binds nothing."""
    if not isinstance(target, str):
        return frozenset()
    hidden = _header_spans(target)
    bindings, origins, paths = set(), set(), []
    span = 0
    for token in re.finditer(r"\S+", target):
        while span < len(hidden) and hidden[span][1] <= token.start():
            span += 1
        if span < len(hidden) and hidden[span][0] <= token.start():
            continue
        named = _token_subject(token.group())
        if named is None:
            continue
        kind, subject, exact = named
        if token.group().count("://") > 1:
            # A second authority inside the token ("https://h/a,https://x/b", a URL in a
            # query value) is never bound, so it names an unknown origin (rule 3).
            origins.add(_UNKNOWN_ORIGIN)
        if kind == "authority":
            origins.add(_UNKNOWN_ORIGIN)
            continue
        if kind == "path":
            if exact and len(subject) > 1:
                paths.append(subject)
            continue
        bound = _url_binding(subject)
        authority = subject.split("://", 1)[1]
        if bound is None or (not exact and not {"/", "?", "#"} & set(authority)):
            # A URL cut short before its path ("https://h:443;x", "https://h:844;3") names
            # an authority the text never wrote out: an unknown origin, not its prefix.
            origins.add(_UNKNOWN_ORIGIN)
            continue
        # A cut-short URL or a malformed template still names its origin.
        origins.add(bound[:3])
        if exact and _template_ok(bound):
            bindings.add(bound)
    if not origins and default_origin is not None and _default_form(target):
        origins.add(tuple(default_origin))
    if len(origins) == 1 and _UNKNOWN_ORIGIN not in origins:
        (origin,) = origins
        bindings.update((*origin, path) for path in paths if _template_ok((*origin, path)))
    return frozenset(bindings)


# What a placeholder never stands for, raw, decoded once, or NFKC-folded ("．．" is
# ".."): an empty or dot segment, a separator, a query or fragment delimiter, a brace, a "%"
# left after one decoding (multi-encoded text, whatever it would decode to), or a character of
# _UNSAFE_CATEGORIES (controls, bidi and other format characters, spaces).
_UNSAFE_SEGMENTS = frozenset(("", ".", ".."))
_UNSAFE_IN_SEGMENT = re.compile(r"[/\\?#%{}]")


def _fills_placeholder(segment):
    """Whether one concrete path segment may stand for a placeholder."""
    try:
        decoded = unquote(segment, errors="strict")
    except UnicodeDecodeError:
        return False
    folded = unicodedata.normalize("NFKC", decoded)
    return not (
        segment in _UNSAFE_SEGMENTS
        or "\\" in segment
        or _unsafe_text(segment)
        or _unsafe_text(decoded)
        or _unsafe_text(folded)
        or any(
            form in _UNSAFE_SEGMENTS or _UNSAFE_IN_SEGMENT.search(form)
            for form in (decoded, folded)
        )
    )


def _template_matches(template, segments):
    """Whether concrete path segments fill a route template's segments one for one."""
    return len(template) == len(segments) and all(
        literal == segment
        if not _PLACEHOLDER_SEGMENT.fullmatch(literal)
        else _fills_placeholder(segment)
        for literal, segment in zip(template, segments, strict=True)
    )


def _bound(url, bindings):
    """Whether a captured URL has the same origin and path as one the target names.

    A route-template binding matches only its own origin and only a path of exactly as many
    segments, every literal segment equal and every placeholder one safe, non-empty segment."""
    bound = _url_binding(url)
    if bound is None:
        return False
    if bound in bindings and "{" not in bound[3]:
        return True
    segments = bound[3].split("/")
    return any(
        binding[:3] == bound[:3] and _template_matches(binding[3].split("/"), segments)
        for binding in bindings
        if "{" in binding[3]
    )


def _writer_sized(body):
    """Whether a stored body's bytes is the size of its stored text, not a captured size.

    The durable traffic writer (redaction.redact_traffic_record with a body bound) stores the
    UTF-8 length of the text it kept: redaction changes that length, and a withheld binary
    body is stored as empty text with 0. Only a complete, uncut body qualifies."""
    return (
        isinstance(body, dict)
        and body.get("state") == "captured"
        and body.get("truncated") is False
        and isinstance(body.get("text"), str)
        and type(body.get("bytes")) is int
        and body["bytes"] == len(body["text"].encode("utf-8"))
    )


def _invalid_body_metadata(section):
    """Check present fields before dict equality can equate False, 0 and 0.0."""
    body = section.get("body") if isinstance(section, dict) else None
    if not isinstance(body, dict):
        return False
    if "bytes" in body and (type(body["bytes"]) is not int or body["bytes"] < 0):
        return True
    return "truncated" in body and type(body["truncated"]) is not bool


def _section_conflicts(witness, captured, stored):
    """Whether one section (request or response) of a snapshot disagrees with its capture.

    Everything must be equal. The one tolerated difference is body.bytes when the stored
    capture's own value is writer-sized (see _writer_sized): the snapshot, redacted without
    a bound (mask_record), keeps the captured size while the traffic row keeps the stored
    text's size, so the two honest copies of one capture differ in that number alone.
    The snapshot's value must still be a non-negative integer of an uncut body;
    status, headers, body state, truncation flags and body text are compared as before.

    A legacy snapshot archived before Iter58b may have no body.bytes key at all where the
    capture recorded none (the tool client's request body) and only the bounded traffic
    writer added one. That absence is tolerated under the same writer-sized condition;
    a present but non-integer or negative value is still a conflict."""
    if _invalid_body_metadata(witness) or _invalid_body_metadata(captured):
        return True
    if witness == captured:
        return False
    if not all(isinstance(part, dict) for part in (witness, captured, stored)):
        return True
    seen, held = witness.get("body"), captured.get("body")
    if not (
        isinstance(seen, dict)
        and isinstance(held, dict)
        and _writer_sized(stored.get("body"))
        and "bytes" in held
        and seen.get("truncated") is False
        and held.get("truncated") is False
    ):
        return True
    return {**witness, "body": {**seen, "bytes": held["bytes"]}} != captured


def _snapshot_conflicts(snap, traffic, raw, run_id, worker, call):
    """Whether one snapshot of a reference disagrees with the captured transaction it names.

    Its field, quote, note and snapshot_id are citation metadata, not captured bytes."""
    key = worker, snap["transaction_id"]
    captured = json.loads(traffic[key].data)
    witness = snap.get("masked_transaction") or {}
    if (
        snap.get("run_id") != run_id
        or snap.get("worker_run_id") != worker
        or snap["transaction_id"] != call
        or not isinstance(witness, dict)
        or not isinstance(captured, dict)
    ):
        return True
    try:
        stored = json.loads(raw[key].data) if key in raw else {}
    except (TypeError, ValueError):
        stored = {}
    stored = stored if isinstance(stored, dict) else {}
    stored_exec = stored.get("execution")
    verified_proxy = (
        isinstance(stored_exec, dict) and stored_exec.get("sender_binding_verified") is True
    )
    witness_exec = witness.get("execution")
    captured_exec = captured.get("execution")
    if verified_proxy and isinstance(witness_exec, dict) and isinstance(captured_exec, dict):
        exec_conflict = (
            witness_exec.get("error") != captured_exec.get("error")
            or witness_exec.get("timeout") != captured_exec.get("timeout")
        )
    else:
        exec_conflict = witness_exec != captured_exec
    if exec_conflict:
        return True
    return any(
        _section_conflicts(witness.get(k), captured.get(k), stored.get(k))
        for k in ("request", "response")
    )


def _snapshot_key(row, snap):
    key = (
        row.worker_run_id, snap.get("intent_id"), snap.get("finding_check"),
        snap.get("finding_target"), snap.get("call_id"),
    )
    return key if all(isinstance(part, str) for part in key) else None


def _packets(source, projection, limit):
    if source.contract_run:
        return
    raw = {(r.worker_run_id, r.id): r for r in source.evidence if r.kind == "traffic"}
    owned, anchors, archive_snapshots = {}, {}, {}
    for row in projection.rows:
        if row.kind == "traffic":
            owned.setdefault(row.worker_run_id, []).append(row)
        elif row.kind == "snapshot":
            snap = json.loads(row.data)
            if isinstance(snap, dict) and _call_id(snap.get("call_id")):
                anchors.setdefault((row.worker_run_id, snap["call_id"]), []).append(
                    (row, snap.get("transaction_id"))
                )
                key = _snapshot_key(row, snap)
                if key is not None:
                    archive_snapshots.setdefault(key, set()).add(row.id)
    for private, row in projection.summaries:
        summary = json.loads(row.data)
        archive_summary = json.loads(private.data)
        private_findings = archive_summary["findings"]
        cited = [
            {ref["call_id"] for ref in finding["evidence"] if _call_id(ref["call_id"])}
            for finding in private_findings
        ]
        worker, intent = row.worker_run_id, summary.get("intent_id")
        # The engine persists its assigned intent in the execution summary. If
        # planner history survives, require a single consistent host assignment.
        assignments = [
            (label, profile) for iid, label, profile in source.intent_assignments if iid == intent
        ]
        if assignments and (
            len(assignments) != 1
            or assignments[0][0] != summary.get("intent")
            or specialist_check(assignments[0][1])
        ):
            continue
        if (
            not worker
            or not intent
            or not isinstance(summary.get("intent"), str)
            or not summary["intent"].strip()
            or "[masked]" in summary["intent"].casefold()
            or specialist_check(summary["intent"])
            or worker != summary.get("worker_run_id")
            or summary.get("stop_reason") != "completed"
        ):
            continue
        # The one origin every capture of this owner shares, if any: a target that is exactly
        # "[METHOD] /path [(note)]" binds to it. An unparsable URL or a second origin leaves it
        # unset, and the bare path binds nothing. So does any capture the source did not load:
        # an archive omission (source.omitted_kinds: a referenced capture not stored, a summary
        # without its transaction list, a snapshot without an owner, a historical revision) or
        # a row of this owner no summary or snapshot names (unlisted).
        # source.unlisted_traffic_owners is read with the evidence in the reader's one verified
        # transaction; None (unknown: not a provenance read, or a non-text row) gives no owner
        # a default origin.
        unlisted = source.unlisted_traffic_owners
        captured_origins = {
            _origin_of(_request_url(raw[worker, r.id])) for r in owned.get(worker, [])
        }
        default_origin = (
            next(iter(captured_origins))
            if not source.omitted_kinds
            and unlisted is not None
            and worker not in unlisted
            and len(captured_origins) == 1
            and None not in captured_origins
            else None
        )
        archived_activities = _activity_statuses(archive_summary)
        public_activities = _activity_statuses(summary)
        for ordinal, finding in enumerate(summary.get("findings", [])):
            if finding.get("verdict") != "REVIEW":
                continue
            check, target = finding.get("check"), finding.get("target")
            # Both copies of the target must name a subject: the public projection may clean
            # or mask the text (a raw control, a secret), so only what both bind binds.
            archive_finding = private_findings[ordinal] if ordinal < len(private_findings) else {}
            archive_refs = archive_finding.get("evidence", [])
            raw_target = archive_finding.get("target")
            bindings = _target_bindings(target, default_origin=default_origin) & (
                _target_bindings(raw_target, default_origin=default_origin)
            )
            if (
                not check
                or not target
                or specialist_check(check)
                or finding.get("reason_code", "").upper() in VERIFIER_REASONS
                or "VERIFIER" in finding.get("reason_code", "").upper()
            ):
                continue
            # Project only this finding's rows: the snapshots its references name,
            # their transactions, and the owner's other traffic to the same target.
            calls = cited[ordinal] if ordinal < len(cited) else set()
            pinned = [entry for call in calls for entry in anchors.get((worker, call), [])]
            wanted = calls | {transaction for _, transaction in pinned}
            same_target = {
                r.id
                for r in owned.get(worker, [])
                if r.intent_id == intent and _bound(_request_url(raw[worker, r.id]), bindings)
            }
            public = projection.items(
                [r for r, _ in pinned]
                + [r for r in owned.get(worker, []) if r.id in wanted or r.id in same_target]
            )
            traffic = {(r.worker_run_id, r.id): r for r in public if r.kind == "traffic"}
            snapshots = {}
            for copy in public:
                if copy.kind == "snapshot":
                    snap = json.loads(copy.data)
                    if not isinstance(snap, dict) or not _call_id(snap.get("call_id")):
                        continue
                    key = _snapshot_key(copy, snap)
                    if key is not None:
                        snapshots.setdefault(key, {})[copy.id] = snap
            # Unknown archive omissions (including historical cutoff) remain global.
            # A known projection loss is relevant only to the same owner and target.
            # partial_traffic, partial_snapshot and partial_worker_summary are coverage reasons
            # in judge.py; a kind outside that vocabulary blocks every verdict there.
            reasons = ["partial_" + k for k in source.omitted_kinds]
            reasons += [
                _fault("partial_item_traffic")
                for transaction in same_target
                if (worker, transaction) not in traffic
            ]
            candidates = []
            # One call cited several times (different field, quote or note) is one reference:
            # the first citation admits it, the rest add nothing. Each citation stored its own
            # snapshot, so one reference may have several; every one must name the same
            # captured bytes.
            admitted = set()
            if not finding.get("evidence"):
                reasons.append(_fault("missing_anchor"))
            for ref_index, ref in enumerate(finding.get("evidence", [])):
                call = ref.get("call_id") if isinstance(ref, dict) else None
                if (
                    not _call_id(call)
                    or ref_index >= len(archive_refs)
                    or call != archive_refs[ref_index]["call_id"]
                ):
                    reasons.append(_fault("missing_anchor"))
                    continue
                if call in admitted:
                    continue
                admitted.add(call)
                # Public projection can erase a distinction between subjects, or drop one
                # of several snapshots. Every archived anchor of this exact reference must
                # survive with its own ID. Still check all matching public witnesses below.
                archive_key = (
                    worker, archive_summary.get("intent_id"), archive_finding.get("check"),
                    raw_target, call,
                )
                expected = archive_snapshots.get(archive_key)
                matches = snapshots.get((worker, intent, check, target, call), {})
                if not expected or not expected.issubset(matches) or not all(
                    isinstance(snap.get("transaction_id"), str)
                    and (worker, snap["transaction_id"]) in traffic
                    for snap in matches.values()
                ):
                    reasons.append(_fault("missing_anchor"))
                    continue
                if any(
                    _snapshot_conflicts(snap, traffic, raw, source.run_id, worker, call)
                    for snap in matches.values()
                ):
                    reasons.append(_fault("snapshot_mismatch"))
                    continue
                key = worker, call
                original, public_copy = raw[key], traffic[key]
                # Both copies must bind: the public projection re-serializes the URL (urlsplit
                # drops tab, CR and LF), so only the captured bytes show a raw control.
                if not (
                    _bound(public_copy.traffic.url, bindings)
                    and _bound(_request_url(original), bindings)
                ):
                    reasons.append(_fault("target_mismatch"))
                    continue
                activity_id = call
                if call not in archived_activities and call not in public_activities:
                    activity_id = _http_parent_call_id(call)
                # Redaction can make a different archived ID look like the expected one.
                if (
                    archived_activities.get(activity_id) != ["ok"]
                    or public_activities.get(activity_id) != ["ok"]
                ):
                    reasons.append(_fault("unaccepted_activity"))
                    continue
                candidates.append(
                    JudgeCandidate(
                        source.run_id,
                        worker,
                        original.intent_id,
                        original.id,
                        original.source,
                        original.data,
                        public_copy.data,
                    )
                )
            yield build_judge_packet(
                run_id=source.run_id,
                source_revision=source.revision,
                owner_worker_run_id=worker,
                owner_intent_id=intent,
                item_id=f"{worker}/finding/{ordinal}",
                check=check,
                subject_summary=f"{finding.get('title', '')} ({target})",
                transactions=candidates,
                max_transactions=limit,
                omitted_reasons=reasons,
            )


# Recorded verbatim in every assessment document (additive key of judge-assessment-2).
SELECTION_POLICY = (
    "judge-selection-8. Each cited reference must retain all its archived anchor IDs under "
    "the same subject in the public projection. "
    "A reference requires one ok activity from its worker. Only when the exact activity is "
    "absent may a .http.<digits> child use its immediate parent (ASCII digits). "
    "Complete zero-byte HTTP captures admit status and header evidence. "
    "An uncited finding has a missing anchor. A snapshot and its capture may differ in "
    "body.bytes alone when the stored capture's value is the size of its stored text, "
    "including a snapshot archived with no body.bytes key. "
    "Finding targets bind under judge-binding-3 (URL authority ports are not headers, "
    "route templates with a "
    "literal segment, and a bare \"[METHOD] /path\" target bound to its owner's one captured "
    "origin only when the owner's whole traffic is loaded): a packet with no admissible entry, "
    "a host-detected chain fault, a "
    "specialist check or evidence above the judge input limit is recorded without a request "
    "and never spends max_items; packets that "
    "reach the model are ordered round-robin across owner workers (each worker's n-th such "
    "finding in source order forms round n, ordered by item_id within a round), and the first "
    "max_items of that order are judged, in that order, under one wall-clock deadline"
)


def _round_robin(packets):
    """Indices of the model-reaching packets in judging order.

    Round n holds the n-th model-reaching packet of every owner worker, in source order;
    within a round, item_id decides and the source index breaks any remaining tie. One
    worker's many findings, or a late round's, therefore never take every slot ahead of
    the others' first findings."""
    seen, keyed = Counter(), []
    for index, packet in enumerate(packets):
        if not packet_reaches_model(packet):
            continue
        keyed.append((seen[packet.owner_worker_run_id], packet.item_id, index))
        seen[packet.owner_worker_run_id] += 1
    return [index for *_, index in sorted(keyed)]


def _selected(packets, max_items):
    """Packets that get an assessment, in source order.

    Every packet that cannot reach the model (no admissible entry, chain fault, specialist
    check, oversized evidence) is kept and spends nothing; of the others, the first max_items
    in round-robin order are kept."""
    packets = list(packets)
    judged = set(_round_robin(packets)[: max(max_items, 0)])
    return [
        packet
        for index, packet in enumerate(packets)
        if index in judged or not packet_reaches_model(packet)
    ]


def _capped(packets, selected):
    """Identity of every packet _selected left out, in source order."""
    kept = Counter(id(packet) for packet in selected)
    capped = []
    for packet in packets:
        if kept[id(packet)]:
            kept[id(packet)] -= 1
            continue
        capped.append(
            {
                "item_id": packet.item_id,
                "check": packet.check,
                "packet_digest": packet.packet_digest,
            }
        )
    return capped


def _limits_error(args):
    """Why a set of judge limits cannot be run, or None when they are coherent."""
    if (
        args.max_items <= 0
        or not 1 <= args.max_transactions_per_item <= MAX_HANDLES
        or not math.isfinite(args.timeout_s)
        or not math.isfinite(args.item_timeout_s)
        or args.item_timeout_s <= 0
        or args.timeout_s <= 0
    ):
        return "invalid judge limit"
    # The pass deadline must leave room for at least one whole item.
    if args.timeout_s < args.item_timeout_s:
        return "invalid judge limit: timeout_s is below item_timeout_s"
    return None


def _cell(value):
    """One inert table cell: no line break, fence, heading, pipe, HTML or credential survives."""
    text = sanitize_output_text("" if value is None else str(value))
    text = "".join(char if char.isprintable() else " " for char in " ".join(text.split()))
    text = " ".join(text.split())
    if len(text) > _CELL_LIMIT:
        text = text[: _CELL_LIMIT - 1] + "…"
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _CELL_MARKUP.sub(r"\\\1", text) or "—"


def _code_cell(value):
    """A host-chosen enumeration (verdict, confidence, reason code) as code; else inert text."""
    if isinstance(value, str) and _CELL_TOKEN.fullmatch(value):
        return f"`{value}`"
    return _cell(value)


def _verdict_summary(document):
    summary = document["summary"]
    verdicts = summary["verdicts"]
    budget = _budget_exceeded(summary)
    return (
        f"- **Judge 판정 요약:** FAIL {int(verdicts['FAIL'])}건 · "
        f"REVIEW {int(verdicts['REVIEW'])}건 · "
        f"PASS {int(verdicts['PASS'])}건 (적격 {int(summary['eligible_items'])}건 · "
        f"상한 제외 {int(summary['capped_items'])}건"
        + (f" · 시간 예산 초과 {budget}건" if budget else "")
        + ")"
    )


def _budget_exceeded(summary):
    """Assessments the wall-clock deadline left unjudged (0 for a document without counts)."""
    codes = summary.get("reason_codes")
    return int(codes.get("JUDGE_BUDGET_EXCEEDED", 0)) if isinstance(codes, dict) else 0


def _omission_text(record):
    return ", ".join(
        f"`{reason}` ×{count}"
        for reason, count in public_omission_counts(record.get("omission_reasons")).items()
    )


def _omission_summary(document):
    totals = _omission_text(document["summary"])
    if not totals:
        return ""
    lines = [f"- 근거 생략 횟수: {totals}"]
    for item in document["assessments"]:
        if reasons := _omission_text(item):
            lines.append(f"  - {_cell(item['item_id'])}: {reasons}")
    return "\n".join(lines)


def _verdict_table(assessments):
    if not assessments:
        return "기록된 심사 결과 없음."

    def order(item):
        return (
            _VERDICT_ORDER.get(item.get("verdict"), len(_VERDICT_ORDER)),
            str(item.get("check", "")),
            str(item.get("item_id", "")),
        )

    lines = [
        "| 점검 항목 | 판정 | 신뢰도 | 사유 코드 | 항목 ID | 근거 요약 |",
        "|---|---|---|---|---|---|",
    ]
    lines.extend(
        f"| {_cell(item.get('check'))} | {_code_cell(item.get('verdict'))} "
        f"| {_code_cell(item.get('confidence'))} | {_code_cell(item.get('reason_code'))} "
        f"| {_cell(item.get('item_id'))} | {_cell(item.get('rationale'))} |"
        for item in sorted(assessments, key=order)
    )
    return "\n".join(lines)


def _markdown(document):
    # Every untrusted string either stays inside a JSON code block, where a JSON string
    # cannot introduce a new line beginning with a closing fence or a decision header,
    # or passes through _cell/_code_cell, which keep it on one escaped table-cell line.
    omissions = _omission_summary(document)
    return (
        "# Detached judge assessment\n\n"
        + CAVEAT
        + "\n\n"
        + _verdict_summary(document)
        + (f"\n{omissions}" if omissions else "")
        + "\n\n## 판정 결과 요약\n\n"
        + _verdict_table(document["assessments"])
        + "\n\n"
        + "\n\n".join(
            f"## {label}\n\n```json\n" + json.dumps(data, ensure_ascii=True, indent=2) + "\n```"
            for label, data in (
                (
                    "Source",
                    {
                        k: document[k]
                        for k in ("assessment_id", "run_id", "source_revision", "snapshot_sha256")
                    },
                ),
                ("Provider and binding", document["provider"]),
                ("Summary", document["summary"]),
                ("Unavailable worker summaries", document["unavailable_worker_summaries"]),
                ("Assessments", document["assessments"]),
                ("Packet manifests", document["packet_manifests"]),
            )
        )
        + "\n"
    )


def run(args):
    # judge_post_run calls this without main's argument parsing; the same limits apply.
    if (error := _limits_error(args)) is not None:
        raise ValueError(error)
    root = args.run_dir.absolute()
    path = root / "run.sqlite3"
    expected = args.expected_snapshot_sha256
    source = read_assessment_source(
        path,
        run_id=root.name,
        revision=args.revision,
        expected_sha256=expected,
        with_provenance=True,
    )
    # UI jobs pin the selected endpoint and its in-memory key at start. The CLI loads its
    # explicit provider file here, after the archive has been verified.
    config = getattr(args, "judge_model", None) or load_model_config(
        args.judge_provider_file, _ProviderSecrets(),
    )
    projection, secrets = _project(source, *_chain_keys(config))
    if "worker_summary" in source.omitted_kinds and not source.contract_run:
        raise JudgeSummaryUnavailable()
    packets = list(_packets(source, projection, args.max_transactions_per_item))
    identifier = uuid4().hex
    out = (args.out_dir or root.with_name(f"{root.name}-judge-{identifier}")).resolve()
    if out.is_relative_to(root.resolve()):
        raise ValueError("output directory must be outside the source run")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    capture = ExchangeCapture(out)
    capture.add_keys(secrets)
    capture.prepare()
    selected = _selected(packets, args.max_items)
    # Packets graded without a request go first (their outcome does not depend on time);
    # the model-reaching ones follow in round-robin order, so the deadline cuts that order.
    reaching = _round_robin(selected)
    order = [i for i, p in enumerate(selected) if not packet_reaches_model(p)] + reaching
    graded = {}
    with closing(build_model_client(config, capture_transport=True, role="judge")) as client:
        end = time.monotonic() + args.timeout_s
        for index in order:
            packet = selected[index]
            call_id = uuid4().hex
            model = _FormatRetryModel(
                capture.bind(client, capture, logical_call_id=call_id),
                lambda retry_id: capture.bind(client, capture, logical_call_id=retry_id),
                packet,
            )
            capture.check()
            try:
                assessment = evaluate_judge_packet(
                    packet,
                    model,
                    model_id=config.model,
                    deadline=end,
                    timeout_s=args.item_timeout_s,
                    redactor=lambda s: sanitize_output_text(mask_text(s, secrets)),
                )
            finally:
                model.close()
            no_attempt = assessment.reason_code in {
                "JUDGE_BUDGET_EXCEEDED",
                "JUDGE_UNAVAILABLE",
                INPUT_TOO_LARGE,
                NO_ADMISSIBLE_EVIDENCE,
            } or (
                # judge-policy-5 grades an undecidable packet without a request. Allowed only
                # when the host itself computed that, never from the reason code alone.
                assessment.reason_code == "JUDGE_INCOMPLETE_EVIDENCE"
                and not packet_reaches_model(packet)
            )
            linked = None
            if model.retry_call_id is not None:
                # The retry's exchange carries the item's outcome; a retry that never reached
                # the capture (the item's window closed first) leaves the outcome on the first.
                linked = capture.finish_judge(
                    model.retry_call_id,
                    assessment.reason_code,
                    assessment.verdict,
                    allow_no_attempt=no_attempt,
                )
            if linked is None:
                linked = capture.finish_judge(
                    call_id,
                    assessment.reason_code,
                    assessment.verdict,
                    allow_no_attempt=no_attempt,
                )
            else:
                # The first answer's own disposition: rejected by the strict parser.
                capture.finish_judge(call_id, "JUDGE_INVALID_FORMAT", "REVIEW")
            graded[index] = asdict(replace(assessment, exchange_call_id=linked))
            omissions = Counter(
                reason if reason in OMISSION_REASONS else "unknown"
                for reason in packet.omitted_reasons
            )
            graded[index]["omission_reasons"] = dict(sorted(omissions.items()))
    # Recorded in source order, index for index with packet_manifests.
    assessments = [graded[index] for index in range(len(selected))]
    if config.base_url:
        endpoint = urlsplit(config.base_url)
        host = endpoint.hostname
        if host and ":" in host:
            host = f"[{host}]"
        origin = f"{endpoint.scheme}://{host}" + (f":{endpoint.port}" if endpoint.port else "")
    else:
        origin = f"{config.api_format}://local"
    counts = Counter(a["verdict"] for a in assessments)
    omission_counts = Counter()
    for assessment in assessments:
        omission_counts.update(assessment["omission_reasons"])
    projected_summary_ids = {copy.id for _, copy in projection.summaries}
    document = {
        "schema_version": "judge-assessment-2",
        "provider": {
            "file": args.judge_provider_file.name,
            "endpoint_origin": origin,
            "snapshot_binding": "caller_supplied_sha256",
        },
        "assessment_id": identifier,
        "created_at": datetime.now(UTC).isoformat(),
        "run_id": source.run_id,
        "source_revision": source.revision,
        "snapshot_sha256": source.snapshot_sha256,
        "unavailable_worker_summaries": [
            {"source_digest": row.sha256, "reason": "summary_unavailable_after_public_projection"}
            for row in source.evidence
            if row.kind == "worker_summary" and row.id not in projected_summary_ids
        ],
        "selection_policy": SELECTION_POLICY,
        "packet_manifests": [asdict(p) for p in selected],
        "assessments": assessments,
        "capped_item_ids": _capped(packets, selected),
        "caveat": CAVEAT,
        "summary": {
            "eligible_items": len(packets),
            "capped_items": len(packets) - len(assessments),
            "verdicts": {k: counts[k] for k in ("PASS", "FAIL", "REVIEW")},
            "reason_codes": dict(sorted(Counter(a["reason_code"] for a in assessments).items())),
            # Occurrences across assessed manifests, including archive coverage reasons.
            "omission_reasons": dict(sorted(omission_counts.items())),
            # Logical calls linked to the exchange capture: one per packet that reached it.
            "model_calls": sum(a["exchange_call_id"] is not None for a in assessments),
        },
    }
    outputs = [
        (out / "judge_assessment.json", json.dumps(document, ensure_ascii=True, indent=2) + "\n"),
        (out / "judge_assessment.md", _markdown(document)),
    ]
    try:
        for dest, content in outputs:
            dest.with_suffix(dest.suffix + ".tmp").write_text(content, encoding="utf-8")
        for dest, _ in outputs:
            dest.with_suffix(dest.suffix + ".tmp").replace(dest)
    except OSError:
        for dest, _ in outputs:
            dest.with_suffix(dest.suffix + ".tmp").unlink(missing_ok=True)
            dest.unlink(missing_ok=True)
        raise
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path, help="closed archive directory named for its run ID")
    parser.add_argument("--judge-provider-file", required=True, type=Path)
    parser.add_argument("--revision", type=int, required=True, help="selected published revision")
    parser.add_argument("--expected-snapshot-sha256", required=True)
    parser.add_argument("--out-dir", type=Path, help="new detached output directory")
    parser.add_argument("--max-items", type=int, default=50)
    parser.add_argument("--max-transactions-per-item", type=int, default=8)
    parser.add_argument("--timeout-s", type=float, default=900)
    parser.add_argument("--item-timeout-s", type=float, default=60)
    args = parser.parse_args(argv)
    if (error := _limits_error(args)) is not None:
        parser.error(error)
    try:
        print(run(args))
    except JudgeSummaryUnavailable:
        print(
            "run-judge failed because the selected revision lacks complete worker summaries",
            file=sys.stderr,
        )
        return 1
    except (ValueError, OSError, HarnessError, sqlite3.Error) as exc:
        print(f"run-judge failed ({type(exc).__name__})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
