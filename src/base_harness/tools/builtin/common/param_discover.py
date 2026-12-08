"""`param_discover`: hidden query-parameter and header discovery over a recorded GET.

The model names a recorded GET (its own, or another worker's by reference); the host replays it
twice to learn what varies by itself, sends one control with junk names, then probes candidate
names in batches and isolates the reacting ones by binary search. Every probe is a request the
worker could have sent with `http_request` under the same grant, so each one spends one call of
that grant (the `authorize` hook); a probe is never sent without a consumed grant. Credentials
enter only through the auth context the baseline was sent with. Before a reacting name is
confirmed the reference request is sent again: if the endpoint itself changed (rate limit,
expired session, new content) the call stops and confirms nothing more. The output is an
observation: a reacting parameter is not a vulnerability.

The engine (`_Session`) is shared with `param_discover_post`.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

import httpx

from base_harness.bola_post_gate import BolaPostGate
from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import ToolLimits
from base_harness.prompts import load_prompt
from base_harness.protocols import OracleAuthorize
from base_harness.redaction import (
    MASK,
    binds_recorded_context,
    is_sensitive_name,
    mask_text,
)
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import PolicyDecision, ToolContext, ToolOutput, ToolSpec

from ..oracle.baseline import (
    BaselineError,
    BaselineRequest,
    is_replayable,
    recorded_request_and_record,
)
from .http import ProxySource, RecordedSendRefused, display_secrets, send_recorded
from .param_discovery import (
    PRIVILEGE_FIELD,
    SIGNALS,
    Candidate,
    Fingerprint,
    Mask,
    Signal,
    canary,
    fingerprint,
    header_candidates,
    header_value,
    junk_name,
    names_in_error,
    query_candidates,
    reflected,
    scrub_forms,
    signals,
    volatile_mask,
)
from .request_budget import NetworkRequestBudget

Record = dict[str, Any]

PARAM_DISCOVER_TOOL = "param_discover"
NOTE = "Observation only. A reactive parameter is not a vulnerability."

AUTH_CONTEXT_UNAVAILABLE = "AUTH_CONTEXT_UNAVAILABLE"
BASELINE_CREDENTIALS_REQUIRED = "BASELINE_CREDENTIALS_REQUIRED"
BASELINE_NOT_REPLAYABLE = "BASELINE_NOT_REPLAYABLE"
BASELINE_DRIFT = "BASELINE_DRIFT"
BASELINE_BLOCKED = "BASELINE_BLOCKED"
BASELINE_UNSTABLE = "BASELINE_UNSTABLE"
BOLA_READ_CLAIM_ACTIVE = "BOLA_READ_CLAIM_ACTIVE"
PARAM_DISCOVER_NOT_APPROVED = "PARAM_DISCOVER_NOT_APPROVED"
PARAM_DISCOVER_GRANT_REQUIRED = "PARAM_DISCOVER_GRANT_REQUIRED"
CANARY_COLLISION = "CANARY_COLLISION"
OUT_OF_SCOPE = "OUT_OF_SCOPE"
MAX_REQUESTS = "MAX_REQUESTS"
DEADLINE = "DEADLINE"
SEND_REFUSED = "SEND_REFUSED"
WRITE_INDETERMINATE = "WRITE_INDETERMINATE"
NO_CANDIDATES = "NO_CANDIDATES"

_BLOCKED_STATUSES = frozenset({401, 403, 407, 429})
_CREDENTIAL_HEADERS = frozenset({"cookie", "authorization", "proxy-authorization", "x-api-key"})
_UPSTREAM_TIMEOUT_S = 15.0
# The most of one response a probe reads (bounded transport read, fingerprint and decode).
MAX_PROBE_RESPONSE_BYTES = 262_144
_JUNK_COUNT = 3
MAX_CANARY_ATTEMPTS = 16


def error(code: str, detail: str) -> ToolOutput:
    return ToolOutput(f"{code}: {detail}", is_error=True)


def blocked_status(status: object) -> bool:
    return status in _BLOCKED_STATUSES or (isinstance(status, int) and status >= 500)


def wire_url(url: str) -> str:
    """The URL exactly as the HTTP client puts it on the wire (dot segments resolved, IDNA
    host, normalised percent-encoding). Scope checks and the grant see this form, so client
    normalisation cannot move a probe to a path the check did not see."""
    return str(httpx.URL(url))


class _Stop(Exception):
    """Ends the probing; what is known so far is returned."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class _Denied(Exception):
    def __init__(self, decision: PolicyDecision) -> None:
        super().__init__(decision.code or decision.rule)
        self.decision = decision


class _NoGrant(Exception):
    """The guard allowed the request without consuming any grant."""


@dataclass(slots=True)
class _Result:
    candidate: Candidate
    signals: tuple[str, ...]
    paths: tuple[str, ...]
    status_code: int
    confirmed: bool
    clean_transaction_id: str
    confirm_transaction_id: str
    url: str
    reflected_in: str = ""


@dataclass(slots=True)
class _Session:
    """One discovery call: the resolved baseline, the guard hook and every record it sent."""

    tool: str
    store: TransactionStore
    limits: ToolLimits
    authorize: OracleAuthorize
    baseline: BaselineRequest
    context: ToolContext
    auth_id: str | None
    max_requests: int
    deadline: float
    auth_store: AuthContextStore | None = None
    transport: httpx.BaseTransport | None = None
    proxy: ProxySource | None = None
    network_budget: NetworkRequestBudget | None = None
    bola_read_gate: BolaReadGate | None = None
    bola_post_gate: BolaPostGate | None = None
    url_check: Callable[[str], bool] | None = None
    write: bool = False  # True: every request repeats the baseline's POST
    attributing_errors: bool = False  # field_named_in_error (body keys)
    known_secrets: tuple[str, ...] = ()
    recorded_response: Record | None = None

    sent: list[Record] = field(default_factory=list)
    approvals_spent: int = 0
    approval_ref: str = ""
    approval_remaining: int | None = None
    counter: int = 0
    mode: str = "batch"
    reference: Fingerprint = field(default_factory=lambda: Fingerprint(usable=False))
    reference_record: Record | None = None  # strict mode: the 1-name junk control
    reference_text: str = ""
    base_mask: Mask = field(default_factory=Mask)
    mask: Mask = field(default_factory=Mask)
    scrub: tuple[str, ...] = ()
    canaries: dict[tuple[str, str], str] = field(default_factory=dict)
    busters: dict[str, str] = field(default_factory=dict)
    junk: tuple[str, ...] = ()
    sentinel: tuple[Candidate, ...] = ()  # what the reference request adds to the baseline
    reflection_meaningful: bool = True
    results: list[_Result] = field(default_factory=list)
    unstable: list[_Result] = field(default_factory=list)
    unresolved: list[tuple[Candidate, ...]] = field(default_factory=list)
    silent: set[Candidate] = field(default_factory=set)
    inconclusive: set[Candidate] = field(default_factory=set)
    stopped: str = ""

    # ------------------------------------------------------------------ sending

    def _transaction_id(self, first: bool) -> str:
        if first:
            return self.context.call_id
        self.counter += 1
        return f"{self.context.call_id}.pd.{self.counter:04d}"

    def send(self, url: str, body: str | None, headers: Mapping[str, str], *,
             first: bool = False) -> Record:
        """Authorise (one consumed grant call) and send one request through send_recorded.
        `url` must already be the wire form (see wire_url)."""
        if len(self.sent) >= self.max_requests:
            raise _Stop(MAX_REQUESTS)
        remaining = self.deadline - time.monotonic()
        if remaining <= 0.5:
            raise _Stop(DEADLINE)
        if self.url_check is not None and not self.url_check(url):
            raise _Stop(OUT_OF_SCOPE)
        decision = self.authorize(self.baseline.method, url, self.context.run_id)
        if not decision.allowed:
            raise _Denied(decision)
        if not decision.approval_ref:
            # Fail closed: a probe is a request under the worker's grant, never one without it.
            raise _NoGrant()
        self.approvals_spent += 1
        self.approval_ref = decision.approval_ref
        self.approval_remaining = decision.approval_remaining
        request: dict[str, Any] = {
            "url": url, "method": self.baseline.method, "headers": dict(headers),
        }
        if self.auth_id is not None:
            request["auth_context_id"] = self.auth_id
        try:
            record = send_recorded(
                request, body,
                ToolContext(
                    run_id=self.context.run_id, call_id=self._transaction_id(first),
                    timeout_s=min(_UPSTREAM_TIMEOUT_S, remaining),
                ),
                store=self.store, limits=self.limits, transport=self.transport,
                proxy=self.proxy, auth_store=self.auth_store,
                network_budget=self.network_budget, producer_call_id=self.context.call_id,
                bola_post_gate=self.bola_post_gate, bola_read_gate=self.bola_read_gate,
            )
        except RecordedSendRefused as exc:
            raise _Stop(SEND_REFUSED) from exc
        self.sent.append(record)
        execution = record.get("execution") or {}
        if self.write and (record.get("response") is None or execution.get("timeout")):
            # A write whose outcome is unknown is never repeated (http_send's rule).
            raise _Stop(WRITE_INDETERMINATE)
        return record

    # ------------------------------------------------------------------ requests

    def value(self, candidate: Candidate) -> str:
        return self.canaries[(candidate.location, candidate.name)]

    def build(
        self, group: Sequence[Candidate], buster: str = "",
    ) -> tuple[str, str | None, dict[str, str]]:
        """Wire URL, body and headers of the baseline request with `group` added."""
        baseline = self.baseline
        headers = dict(baseline.replay_headers)
        query = list(baseline.query)
        body_pairs = list(baseline.body)
        for candidate in group:
            if candidate.location == "query":
                query.append((candidate.name, self.value(candidate)))
            elif candidate.location == "header":
                headers[candidate.name] = self.value(candidate)
            else:
                body_pairs.append((candidate.name, self.value(candidate)
                                   if candidate.location == "form_body"
                                   else json.dumps(self.value(candidate))))
        if buster:
            query.append((self.junk[0], buster))
        url = baseline.url_without_query + (
            "?" + urlencode(query, quote_via=quote, safe="") if query else ""
        )
        body: str | None = None
        if baseline.location == "json_body":
            body = "{" + ",".join(
                f"{json.dumps(name)}:{literal}" for name, literal in body_pairs
            ) + "}"
        elif baseline.location == "form_body":
            body = urlencode(body_pairs, quote_via=quote, safe="")
        return wire_url(url), body, headers

    def compare(
        self, record: Record, names: Sequence[str],
    ) -> tuple[Fingerprint, tuple[Signal, ...]]:
        """The probe fingerprint and its compared signals against the reference.

        Strict mode compares with the 1-name junk control and scrubs every probe name (the
        candidates, the control's junk name, the cache-buster name) the same way on both sides,
        so an error or redirect that repeats the request's own names compares equal."""
        if self.mode == "strict" and self.reference_record is not None:
            scrubbed = tuple({*names, *(item.name for item in self.sentinel)})
            reference = fingerprint(self.reference_record, self.scrub, scrubbed, scrubbed)
            probe = fingerprint(record, self.scrub, scrubbed, scrubbed)
            mask = Mask(
                self.base_mask.paths, frozenset(reference.lines),
                frozenset(reference.lines), self.base_mask.n0,
            )
            return probe, signals(reference, probe, mask)
        probe = fingerprint(record, self.scrub, names)
        return probe, signals(self.reference, probe, self.mask)

    # ------------------------------------------------------------------ calibration

    def calibrate(self, candidates: Sequence[Candidate], *, replays: int) -> None:
        """R1 (and R2) replays, canaries, the volatile mask and the junk control."""
        url, body = self.baseline.rebuilt()
        url = wire_url(url)
        headers = dict(self.baseline.replay_headers)
        first = self.send(url, body, headers, first=True)
        self._check_replay(first, drift=True)
        samples = [first]
        recorded = self.recorded_response
        recorded_print = fingerprint(recorded) if recorded is not None else Fingerprint(False)
        if replays > 1 or not recorded_print.usable:
            second = self.send(url, body, headers)
            self._check_replay(second, drift=False)
            if second["response"]["status"] != first["response"]["status"]:
                raise _Stop(BASELINE_UNSTABLE)
            samples.append(second)
        texts = [_body_text(record) for record in samples]
        if recorded_print.usable:
            texts.append(_body_text(recorded))
        # Canaries that already occur in a calibration body are drawn again, a bounded number
        # of times: a body that contains every draw ends the call.
        self.junk = tuple(junk_name(self.context.call_id, index) for index in range(_JUNK_COUNT))
        keys = [*((self.junk_location(), name) for name in self.junk),
                *((item.location, item.name) for item in candidates),
                *(("buster", item.name) for item in candidates if item.location == "header")]
        for key in keys:
            for attempt in range(MAX_CANARY_ATTEMPTS):
                value = (
                    header_value(self.context.call_id, key[1], attempt) if key[0] == "header"
                    else canary(self.context.call_id, f"{key[0]}:{key[1]}", attempt)
                )
                if not any(value in text for text in texts):
                    break
            else:
                raise _Stop(CANARY_COLLISION)
            if key[0] == "buster":
                self.busters[key[1]] = value
            else:
                self.canaries[key] = value
        self.scrub = scrub_forms([*self.canaries.values(), *self.busters.values(), *self.junk])
        prints = [self.print_of(record) for record in samples]
        if recorded_print.usable:
            prints.append(fingerprint(recorded, self.scrub))
        junk = [Candidate(name, self.junk_location(), "control") for name in self.junk]
        url, body, headers = self.build(junk)
        control = self.send(url, body, headers)
        control_print = self.print_of(control, self.junk)
        if not control_print.usable:
            raise _Stop(BASELINE_UNSTABLE)
        reference = prints[0]
        self.reflection_meaningful = not reflected(
            control, {item.name: self.value(item) for item in junk}
        )
        self.base_mask = volatile_mask(prints)
        if (
            control_print.status != reference.status
            or control_print.location != reference.location
            or control_print.media != reference.media
        ):
            # The endpoint rejects (or redirects on) unknown names: every probe is one name,
            # compared with a control that also carries exactly one (junk) name.
            self.mode = "strict"
            self.sentinel = (junk[0],)
            url, body, headers = self.build(self.sentinel)
            single = self.send(url, body, headers)
            if not fingerprint(single, self.scrub).usable:
                raise _Stop(BASELINE_UNSTABLE)
            self.reference_record = single
            self.reference = fingerprint(single, self.scrub, self.junk[:1], self.junk[:1])
            self.reference_text = _body_text(single)
        else:
            self.mode = "batch"
            self.reference = reference
            self.reference_text = _body_text(first)
            self.mask = volatile_mask([*prints, control_print])

    def print_of(self, record: Record, names: Sequence[str] = ()) -> Fingerprint:
        return fingerprint(record, self.scrub, names)

    def junk_location(self) -> str:
        return "query" if self.baseline.location == "query" else self.baseline.location

    def _check_replay(self, record: Record, *, drift: bool) -> None:
        response = record.get("response")
        execution = record.get("execution") or {}
        if not isinstance(response, Mapping) or execution.get("error") is not None:
            raise _Stop(BASELINE_NOT_REPLAYABLE)
        status = response.get("status")
        if drift and status != self.baseline.status:
            raise _Stop(BASELINE_DRIFT)
        if blocked_status(status):
            raise _Stop(BASELINE_BLOCKED)
        if not fingerprint(record).usable:
            raise _Stop(BASELINE_NOT_REPLAYABLE)

    def revalidate(self) -> None:
        """Send the reference request again (the baseline, or the junk control in strict mode).
        If it no longer answers like the reference, the endpoint changed under the scan (rate
        limit, expired session, new content): stop, and confirm nothing from here on."""
        url, body, headers = (
            self.build(self.sentinel) if self.sentinel
            else (wire_url(self.baseline.rebuilt()[0]), self.baseline.rebuilt()[1],
                  dict(self.baseline.replay_headers))
        )
        record = self.send(url, body, headers)
        probe, compared = self.compare(record, [item.name for item in self.sentinel])
        status = (record.get("response") or {}).get("status")
        if blocked_status(status) and not blocked_status(self.reference.status):
            raise _Stop(BASELINE_BLOCKED)
        if not probe.usable or compared:
            raise _Stop(BASELINE_DRIFT)

    # ------------------------------------------------------------------ probing

    def _attributed(self, record: Record, group: Sequence[Candidate],
                    probe: Fingerprint) -> dict[Candidate, tuple[str, str]]:
        """Names a response points at directly: the canary reflected, or (body keys) the name
        as a whole token in an error that replaced the reference status."""
        found: dict[Candidate, tuple[str, str]] = {}
        if self.reflection_meaningful:
            seen = reflected(record, {item.name: self.value(item) for item in group})
            for item in group:
                if item.name in seen:
                    found[item] = ("reflection", seen[item.name])
        if self.attributing_errors and probe.usable and probe.status != self.reference.status:
            named = names_in_error(_body_text(record), [item.name for item in group])
            already = names_in_error(self.reference_text, list(named))
            for item in group:
                if item not in found and item.name in named and item.name not in already:
                    found[item] = ("field_named_in_error", "body")
        return found

    def _probe(self, group: Sequence[Candidate]) -> tuple[Record, Fingerprint, str,
                                                          tuple[Signal, ...]]:
        buster = ""
        if any(item.location == "header" for item in group):
            buster = self.busters[group[0].name]
        url, body, headers = self.build(group, buster)
        record = self.send(url, body, headers)
        names = [item.name for item in group] + ([self.junk[0]] if buster else [])
        probe, compared = self.compare(record, names)
        return record, probe, url, compared

    def test(self, group: Sequence[Candidate]) -> bool:
        """Probe a group; isolate what reacts. True when something in it reacted."""
        if len(group) == 1:
            return self.leaf(group[0])
        record, probe, _, compared = self._probe(group)
        if not probe.usable:
            self.inconclusive.update(group)
            return False
        attributed = self._attributed(record, group, probe)
        reacted = False
        for item in attributed:
            reacted = self.leaf(item) or reacted
        rest = [item for item in group if item not in attributed]
        if compared:
            if not attributed:
                self.isolate(rest)
                return True
            # The attributed names may explain the change: test the rest as a group again.
            if rest:
                reacted = self.test(rest) or reacted
            if not reacted:
                # The group reacted, yet no member reacts alone: an interaction.
                self.unresolved.append(tuple(group))
        else:
            self.silent.update(rest)
        return reacted

    def isolate(self, group: Sequence[Candidate]) -> None:
        """Binary search in a group known to react as a whole."""
        if len(group) == 1:
            if not self.leaf(group[0]):
                self.unresolved.append(tuple(group))
            return
        middle = len(group) // 2
        left, right = group[:middle], group[middle:]
        if self.test(left):
            self.test(right)
            return
        if len(right) == 1:
            if not self.leaf(right[0]):
                self.unresolved.append(tuple(group))
            return
        # The left half is silent, so the right half reacts by inference.
        self.isolate(right)

    def leaf(self, candidate: Candidate) -> bool:
        """One name alone. A reacting name is confirmed only after the reference request still
        answers like the reference (revalidate) and, unless its canary was reflected, a second
        identical request shows the same strongest signal. A stop on the way leaves the name
        untested."""
        record, probe, url, compared = self._probe([candidate])
        if not probe.usable:
            self.inconclusive.add(candidate)
            return False
        attributed = self._attributed(record, [candidate], probe).get(candidate)
        if not compared and attributed is None:
            self.silent.add(candidate)
            return False
        names = [signal.name for signal in compared]
        paths = tuple(path for signal in compared for path in signal.paths)
        reflection = attributed is not None and attributed[0] == "reflection"
        result = _Result(
            candidate=candidate,
            signals=tuple(sorted(
                {*names, *([attributed[0]] if attributed else [])}, key=SIGNALS.index
            )),
            paths=paths,
            status_code=int(probe.status),
            confirmed=False,
            clean_transaction_id=str(record.get("transaction_id", "")),
            confirm_transaction_id="",
            url=url,
            reflected_in=attributed[1] if reflection and attributed else "",
        )
        if compared:
            self.revalidate()
        if reflection:
            result.confirmed = True
        else:
            again, _, _, repeat = self._probe([candidate])
            result.confirm_transaction_id = str(again.get("transaction_id", ""))
            strongest = compared[0].name if compared else ""
            result.confirmed = bool(repeat) and repeat[0].name == strongest
            if attributed is not None and result.confirmed:
                again_print = self.compare(again, [candidate.name])[0]
                result.confirmed = candidate in self._attributed(again, [candidate], again_print)
        (self.results if result.confirmed else self.unstable).append(result)
        return True

    # ------------------------------------------------------------------ output

    def output(self, candidates: Sequence[Candidate], extra: Mapping[str, Any]) -> ToolOutput:
        found = {item.candidate for item in (*self.results, *self.unstable)}
        unresolved = {item for group in self.unresolved for item in group}
        settled = found | unresolved | self.silent
        untested = [item for item in candidates if item not in settled]
        secrets = secret_forms((*self.known_secrets, *display_secrets(*self.sent)))
        document: dict[str, Any] = {
            "baseline_transaction_id": self.baseline.call_id,
            "worker_run_id": self.context.run_id,
            "method": self.baseline.method,
            "url_without_query": self.baseline.url_without_query,
            **extra,
            "mode": self.mode,
            "requests_sent": len(self.sent),
            "approval_calls_spent": self.approvals_spent,
            "complete": not self.stopped and not untested,
            "stopped": self.stopped,
            "candidates_tested": len(settled),
            "parameters": [_item(result) for result in self.results],
            "unstable": [_item(result) for result in self.unstable],
            "unresolved": [[item.name for item in group] for group in self.unresolved],
            "untested": [item.name for item in untested],
            "note": NOTE,
        }
        # Redacted value by value before serialisation, never by replacing text in the JSON:
        # a short secret (a one-character cookie value) must not be able to break its syntax.
        text = json.dumps(redact(document, secrets), ensure_ascii=False)
        return ToolOutput(
            text, approval_ref=self.approval_ref, approval_remaining=self.approval_remaining,
        )


def secret_forms(secrets: Sequence[str]) -> tuple[str, ...]:
    """The distinct known secrets (no mask, no empty value), longest first."""
    return tuple(sorted({secret for secret in secrets if secret and secret != MASK},
                        key=len, reverse=True))


def _encodings(char: str) -> tuple[str, ...]:
    """The ways one character may appear: as written, percent-encoded (upper-case hex; the
    scanner compares case-insensitively) and, for a space, as +."""
    forms = [char, "".join(f"%{byte:02X}" for byte in char.encode("utf-8", "surrogatepass"))]
    if char == " ":
        forms.append("+")
    return tuple(forms)


def _match_end(text: str, start: int, secret: str) -> int:
    """The end of the longest match of `secret` at `start` (each character literal or
    percent-encoded, %2F and %2f alike), or -1. A plain scan over positions: no pattern is
    compiled, so nothing derived from a secret enters the re module's process-wide cache."""
    positions = {start}
    for char in secret:
        following: set[int] = set()
        for position in positions:
            for form in _encodings(char):
                end = position + len(form)
                chunk = text[position:end]
                if chunk == form or (form[0] == "%" and chunk.upper() == form):
                    following.add(end)
        if not following:
            return -1
        positions = following
    return max(positions)


def _mask_with(text: str, secrets: Sequence[str]) -> str:
    """One left-to-right pass: at each position the longest matching secret becomes MASK, and
    a mask is never masked again."""
    if secrets:
        out: list[str] = []
        index = 0
        while index < len(text):
            end = max((_match_end(text, index, secret) for secret in secrets), default=-1)
            if end > index:
                out.append(MASK)
                index = end
            else:
                out.append(text[index])
                index += 1
        text = "".join(out)
    return mask_text(text)


def mask_secret(text: str, secrets: Sequence[str]) -> str:
    """`text` with every known secret masked: as written, percent-encoded in any mix and
    case (%2F and %2f), then whatever the redaction rules mask."""
    return _mask_with(text, secret_forms(secrets))


def redact(node: Any, secrets: Sequence[str]) -> Any:
    """A copy of a JSON-ready value with every string (keys included) masked."""
    pattern = secret_forms(secrets)

    def walk(value: Any) -> Any:
        if isinstance(value, dict):
            return {_mask_with(str(key), pattern): walk(item) for key, item in value.items()}
        if isinstance(value, list):
            return [walk(item) for item in value]
        if isinstance(value, str):
            return _mask_with(value, pattern)
        return value

    return walk(node)


def public_url(url: str) -> str:
    """The URL with the value of every credential-named query parameter masked."""
    parts = urlsplit(url)
    if not parts.query:
        return url
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if not any(is_sensitive_name(name) for name, _ in pairs):
        return url
    query = urlencode(
        [(name, MASK if is_sensitive_name(name) else value) for name, value in pairs],
        quote_via=quote, safe="",
    )
    return urlunsplit(parts._replace(query=query))


def _item(result: _Result) -> dict[str, Any]:
    item: dict[str, Any] = {
        "name": result.candidate.name,
        "location": result.candidate.location,
        "source": result.candidate.source,
        "signal": result.signals[0] if result.signals else "",
        "signals": list(result.signals),
        "paths": list(result.paths),
        "status_code": result.status_code,
        "confirmed": result.confirmed,
        "clean_transaction_id": result.clean_transaction_id,
        "confirm_transaction_id": result.confirm_transaction_id,
        "url": public_url(result.url),
    }
    if result.reflected_in:
        item["reflected_in"] = result.reflected_in
    if result.candidate.location == "header":
        # Header probes have no oracle location; the clean record also carries the junk
        # cache-buster query pair.
        item["usable_as_oracle_baseline"] = False
    if result.candidate.risk == PRIVILEGE_FIELD:
        item["risk"] = PRIVILEGE_FIELD
        item["evidence_class"] = "REVIEW"
    return item


def _body_text(record: Mapping[str, Any] | None) -> str:
    response = record.get("response") if isinstance(record, Mapping) else None
    body = response.get("body") if isinstance(response, Mapping) else None
    text = body.get("text") if isinstance(body, Mapping) else ""
    return text if isinstance(text, str) else ""


def response_json(record: Mapping[str, Any] | None) -> object | None:
    text = _body_text(record)
    if text.strip()[:1] not in {"{", "["} or len(text) > MAX_PROBE_RESPONSE_BYTES:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


# ---------------------------------------------------------------------- shared handler steps


@dataclass(frozen=True, slots=True)
class Prepared:
    baseline: BaselineRequest
    record: Mapping[str, Any]
    auth_id: str | None
    known_secrets: tuple[str, ...]


def prepare(
    store: TransactionStore,
    context: ToolContext,
    arguments: Mapping[str, Any],
    *,
    location: str,
    auth_store: AuthContextStore | None,
    bola_read_gate: BolaReadGate | None,
    extra_secrets: Callable[[], Sequence[str]] | None,
) -> Prepared | ToolOutput:
    """Every refusal that comes before anything is authorised or sent (spec section 6)."""
    auth_id = arguments.get("auth_context_id")
    if auth_id is not None and (auth_store is None or not auth_store.exists(auth_id)):
        return error(AUTH_CONTEXT_UNAVAILABLE, "auth_context_id is not a known auth context")
    if bola_read_gate is not None and bola_read_gate.claim_for(context.run_id) is not None:
        return error(
            BOLA_READ_CLAIM_ACTIVE,
            "this worker holds a BOLA read case grant; probe with the case tools only",
        )
    resolved = recorded_request_and_record(
        store, context, str(arguments["baseline_transaction_id"]),
        arguments.get("source_worker_run_id"), location=location,
    )
    if isinstance(resolved, BaselineError):
        return error(resolved.code, resolved.detail)
    baseline, record = resolved
    known = tuple(extra_secrets()) if extra_secrets is not None else ()
    if baseline.owned:
        known += tuple(secret for secret in display_secrets(dict(record)) if secret not in known)
    if not is_replayable(baseline, known):
        return error(
            BASELINE_NOT_REPLAYABLE,
            "the baseline holds a masked value, a secret in its path or a credential field; "
            "nothing was sent",
        )
    refused = _auth_refusal(store, context, baseline, record, auth_id, auth_store)
    if refused is not None:
        return refused
    return Prepared(baseline, record, auth_id, known)


def _auth_refusal(
    store: TransactionStore,
    context: ToolContext,
    baseline: BaselineRequest,
    record: Mapping[str, Any],
    auth_id: str | None,
    auth_store: AuthContextStore | None,
) -> ToolOutput | None:
    """The oracle's binding: a baseline sent with an auth context is probed only with that
    context; any context must be usable for this run and the baseline origin. No message
    names the recorded id."""
    if baseline.auth_context_id:
        if auth_id is None:
            return error(
                AUTH_CONTEXT_UNAVAILABLE,
                "the baseline was sent with an auth context; pass the auth_context_id it was "
                "sent with",
            )
        recorded = {"auth_context_id": baseline.auth_context_id,
                    "context_ref": baseline.context_ref}
        if not binds_recorded_context(recorded, auth_id, baseline.context_scope):
            return error(
                AUTH_CONTEXT_UNAVAILABLE,
                "auth_context_id is not the auth context the baseline was sent with",
            )
    if auth_id is not None and (
        auth_store is None
        or not auth_store.usable_for(
            auth_id, run_id=store.cookie_run_id(context.run_id), origin=baseline.origin
        )
    ):
        return error(
            AUTH_CONTEXT_UNAVAILABLE,
            "auth_context_id is not usable for this run and the baseline origin "
            "(another run or origin, or invalidated)",
        )
    if auth_id is None and not baseline.auth_context_id:
        request = record.get("request") if isinstance(record, Mapping) else None
        headers = request.get("headers") if isinstance(request, Mapping) else None
        if any(
            isinstance(item, Mapping)
            and str(item.get("name", "")).lower() in _CREDENTIAL_HEADERS
            for item in (headers if isinstance(headers, list) else [])
        ):
            return error(
                BASELINE_CREDENTIALS_REQUIRED,
                "the baseline carried credential headers that are never copied from the "
                "record; pass the auth_context_id of the same account",
            )
    return None


def probe_limits(limits: ToolLimits) -> ToolLimits:
    """The tool limits with the response read capped for probing."""
    return replace(
        limits, max_response_bytes=min(limits.max_response_bytes, MAX_PROBE_RESPONSE_BYTES)
    )


def run_session(
    session: _Session,
    candidates: Sequence[Candidate],
    batches: Sequence[Sequence[Candidate]],
    *,
    replays: int,
    extra: Mapping[str, Any],
) -> ToolOutput:
    try:
        session.calibrate(candidates, replays=replays)
        if session.mode == "strict":
            batches = [[item] for group in batches for item in group]
        for group in batches:
            session.test(group)
    except _Stop as stop:
        session.stopped = stop.code
    except _NoGrant:
        if not session.sent:
            return error(
                PARAM_DISCOVER_GRANT_REQUIRED,
                "no approved grant covers this request (an http_request GET or http_send POST "
                "grant for this URL is required); nothing was sent",
            )
        session.stopped = PARAM_DISCOVER_GRANT_REQUIRED
    except _Denied as denied:
        if not session.sent:
            decision = denied.decision
            reason = decision.code or decision.rule or "denied"
            # A guard denial before anything was sent: the executor reports it as blocked
            # and the loop writes the POLICY_BLOCK event.
            return replace(
                error(
                    PARAM_DISCOVER_NOT_APPROVED,
                    f"{reason}: {mask_text(decision.reason)[:300]}; nothing was sent",
                ),
                policy_blocked=True,
            )
        session.stopped = denied.decision.code or denied.decision.rule or "denied"
    if session.stopped and not session.sent:
        return error(session.stopped, "nothing was sent")
    return session.output(candidates, extra)


def chunks(items: Sequence[Candidate], size: int) -> list[list[Candidate]]:
    return [list(items[index:index + size]) for index in range(0, len(items), size)]


def recorded_response(prepared: Prepared) -> Record | None:
    """The recorded baseline response as a calibration sample: own records only (a reference
    copy is masked and would read as variance)."""
    if not prepared.baseline.owned:
        return None
    record = dict(prepared.record)
    return record if fingerprint(record).usable else None


_NAME = {"type": "string", "pattern": r"^[A-Za-z0-9_.\-\[\]]{1,64}$"}

COMMON_PROPERTIES: dict[str, Any] = {
    "baseline_transaction_id": {"type": "string", "minLength": 1, "maxLength": 128},
    "source_worker_run_id": {"type": "string", "minLength": 1, "maxLength": 64},
    "auth_context_id": {"type": "string", "minLength": 1, "maxLength": 64},
    "wordlist": {"type": "string", "enum": ["common", "none"], "default": "common"},
    "extra_candidates": {"type": "array", "items": _NAME, "maxItems": 20, "uniqueItems": True},
}


def param_discover_tool(
    store: TransactionStore,
    limits: ToolLimits,
    *,
    authorize: OracleAuthorize,
    auth_store: AuthContextStore | None = None,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
    network_budget: NetworkRequestBudget | None = None,
    bola_read_gate: BolaReadGate | None = None,
    url_check: Callable[[str], bool] | None = None,
    extra_secrets: Callable[[], Sequence[str]] | None = None,
    routing_headers: bool = False,
) -> ToolSpec:
    """Track A. `authorize` spends one call of the worker's http_request GET grant per probe
    (the composition root passes the guard check of the real http_request spec).
    `routing_headers` admits X-Original-URL / X-Rewrite-URL / X-Forwarded-Host probes; leave it
    False wherever a policy or grant restricts paths or hosts."""
    capped = probe_limits(limits)

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        started = time.monotonic()
        prepared = prepare(
            store, context, arguments, location="query", auth_store=auth_store,
            bola_read_gate=bola_read_gate, extra_secrets=extra_secrets,
        )
        if isinstance(prepared, ToolOutput):
            return prepared
        baseline = prepared.baseline
        query = query_candidates(
            [name for name, _ in baseline.query],
            response_json(prepared.record),
            list(arguments.get("extra_candidates", ())),
            arguments.get("wordlist", "common") == "common",
            prepared.known_secrets,
        )
        headers = (
            header_candidates([name for name, _ in baseline.headers], prepared.known_secrets,
                              routing=routing_headers)
            if arguments.get("probe_headers") else ()
        )
        if not query and not headers:
            return error(NO_CANDIDATES, "no candidate name is left to probe; nothing was sent")
        if url_check is not None:
            # The exact-GET scope of an XSS run admits only listed URLs; a probe URL carries
            # names the list cannot hold, so refuse before even the replay is sent.
            probe = wire_url(baseline.url_without_query + "?" + urlencode(
                [*baseline.query, (junk_name(context.call_id, 0), "x")],
                quote_via=quote, safe="",
            ))
            if not url_check(probe):
                return error(OUT_OF_SCOPE, "probe URLs are outside this run's exact GET scope; "
                             "nothing was sent")
        session = _Session(
            tool=PARAM_DISCOVER_TOOL, store=store, limits=capped, authorize=authorize,
            baseline=baseline, context=context, auth_id=prepared.auth_id,
            max_requests=int(arguments.get("max_requests", 20)),
            deadline=started + max(1.0, context.timeout_s - 2.0),
            auth_store=auth_store, transport=transport, proxy=proxy,
            network_budget=network_budget, bola_read_gate=bola_read_gate,
            url_check=url_check, known_secrets=prepared.known_secrets,
            recorded_response=recorded_response(prepared),
        )
        candidates = (*query, *headers)
        batches = [*chunks(query, 10), *([item] for item in headers)]
        return run_session(session, candidates, batches, replays=2, extra={})

    return ToolSpec(
        name=PARAM_DISCOVER_TOOL,
        description=load_prompt("tools/param_discover/description.md"),
        parameters={
            "type": "object",
            "properties": {
                **COMMON_PROPERTIES,
                "probe_headers": {"type": "boolean", "default": False},
                "max_requests": {"type": "integer", "minimum": 4, "maximum": 30, "default": 20},
            },
            "required": ["baseline_transaction_id"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=False,
        url_params=(),
        self_authorizing=True,
        timeout_s=120,
    )


__all__ = ["PARAM_DISCOVER_TOOL", "param_discover_tool"]
