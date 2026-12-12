"""Advisory SQLi input queue of an intent-lineage planner round (Iteration 16, slice P1).

A pure function of `ExplorationState`, rebuilt every round like the coverage frontier, so it needs
no storage and replays identically after a resume. It lists the query parameters and recorded
input candidates the run has observed, untested path templates first, so the planner chooses the
next SQLi input from host data instead of from the salience of earlier worker prose. It is
advisory only: it closes nothing and feeds neither the frontier gate, settlement nor
`coverage_sqli` (a run that declares that ledger gets `sqli_coverage_status` instead).

Tested status is per path template, not per parameter: no stored record names the parameter a
SQLi tool exercised in an undeclared run (follow-up slice P1b). The payload says so in its scope
sentence, and `tested_intent_ids` lets the planner look the assignment up in its own ledger.

Privacy (design section 3, P-1 to P-4). Every emitted string is a member of a closed tuple of this
module, a path template returned by `frontier.normalize` that passed the extra path checks
below, a parameter name that passed `frontier.safe_parameter_name` and is not token-like, an
intent ID of identifier shape, or the fixed scope sentence; everything else is an integer. A raw
parameter value reaches exactly one function, `classify_value`, which returns a member of
`VALUE_KINDS`. A parameter with an unsafe name or any redacted value, and a URL whose path is
redacted or token-like, or whose fragment carries a token-like run, is withheld and only counted.

Redaction markers are searched in the whole string (no prefix or length cap) at every stage of an
iterative percent-decoding of at most _DECODE_PASSES passes; a string that still decodes further
after the last pass is treated as redacted (fail closed). This holds for paths, fragments, hosts,
query names and values, and for the whole query of a recorded input candidate (Astra R2 fixes 1-3).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, unquote_plus, urlsplit

from base_harness.planner.frontier import normalize, safe_parameter_name, summary_context
from base_harness.types import ExplorationState, ScopeSpec, ToolStatus, released_discoveries

SCOPE_SENTENCE = "inputs observed in this run; tested is per path template, not per parameter"
DEFAULT_LIMIT = 20
# Serialized size bound of the whole queue: json.dumps(queue, ensure_ascii=False) in UTF-8 bytes.
MAX_SERIALIZED_BYTES = 4096
MAX_TEMPLATE_CHARS = 160
MAX_TESTED_INTENT_IDS = 3
# Only this many leading characters of a decoded value are shape-classified. Redaction markers
# are searched in the whole value, at every decoding stage, before this cut.
CLASSIFY_CHARS = 256
_DECODE_PASSES = 4
# frontier._split rejects a longer URL. A longer URL still withholds what it shows redacted (its
# template comes from the query-less URL), but contributes no clean observation (Astra R2 fix 3).
MAX_URL_CHARS = 2048

# Closed vocabularies (P-1a). Order of VALUE_KINDS is documentation only; ranking is _KIND_RANK.
TESTED = ("none", "template")
VALUE_KINDS = (
    "text", "word", "unknown", "empty", "number", "boolean", "date", "opaque", "masked",
)
SOURCES = ("request", "discovery", "candidate")
LOCATIONS = ("query", "form", "json", "path", "header", "other")
CONTEXTS = ("anonymous", "authenticated")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
VERDICTS = ("PASS", "FAIL", "REVIEW", "")
# Superset of frontier._MARKERS (pinned by test) plus the other mask spellings the redaction
# layer and model-written text use. Matched case-insensitively anywhere in the value.
REDACTION_MARKERS = ("[masked]", "[redacted]", "[path]", "***", "<redacted>", "<masked>")

_KIND_RANK = {
    "text": 0, "word": 1, "unknown": 2, "empty": 2,
    "number": 3, "boolean": 3, "date": 3, "opaque": 4,
}
_HTTP_TOOLS = frozenset({"http_request", "http_send", "http_compare"})
# T1: a successful call of one of these on a URL target is a SQLi test of that template.
_SQLI_TEST_TOOLS = frozenset({"sqlmap_sqli_scan", "sqli_verify", "blind_sqli_verify"})
# Tools whose call IDs a sqli Finding's evidence may cite to be linked to a SQLi test (T2).
_SQLI_LINK_TOOLS = _SQLI_TEST_TOOLS | {"pentest_oracle"}
_LOCATION_MAP = {
    "query": "query", "form": "form", "form_body": "form", "body": "form",
    "urlencoded": "form", "json": "json", "json_body": "json", "path": "path",
    "header": "header",
}

_NUMBER = re.compile(r"[+-]?[0-9]+(?:\.[0-9]+)?")
_DATE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"(?:[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?"
)
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_HEX_RUN = re.compile(r"[0-9a-fA-F]{16,}")
_ALNUM_RUN = re.compile(r"[A-Za-z0-9]{16,}")
_B64URL = re.compile(r"[A-Za-z0-9_-]{20,}={0,2}")
_SEPARATORS = re.compile(r"[-_.~+]")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}")
_INTENT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
# Path segments frontier.normalize folds to {id}; restated (the frontier keeps it private).
_FOLDED_ID = re.compile(
    r"[0-9]+|[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|"
    r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}"
)
_WITHHELD = object()


# --------------------------------------------------------------------------- classification


def _has_marker(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in REDACTION_MARKERS)


def _mixed(text: str) -> bool:
    return bool(re.search(r"[0-9]", text)) and bool(re.search(r"[A-Za-z]", text))


def _token_like(text: str) -> bool:
    """A secret- or token-shaped string: a 16+ run mixing letters and digits (also once the
    separators -_.~+ are removed), a 16+ hexadecimal run, a JWT prefix, or a 20+ base64url run
    with digits and both letter cases."""
    if any(_mixed(run) for run in _ALNUM_RUN.findall(text)):
        return True
    joined = _SEPARATORS.sub("", text)
    if len(joined) >= 16 and _mixed(joined) and re.fullmatch(r"[A-Za-z0-9]+", joined):
        return True
    if _HEX_RUN.search(text) or _JWT.search(text):
        return True
    return any(
        re.search(r"[0-9]", run) and re.search(r"[a-z]", run) and re.search(r"[A-Z]", run)
        for run in _B64URL.findall(text)
    )


def _decoded_forms(raw: str) -> tuple[list[str], bool]:
    """The raw string and at most _DECODE_PASSES percent-decodings of it, stopping when stable,
    and whether it was stable (a further decoding changes nothing)."""
    forms = [raw]
    for _ in range(_DECODE_PASSES):
        decoded = unquote_plus(forms[-1])
        if decoded == forms[-1]:
            return forms, True
        forms.append(decoded)
    return forms, unquote_plus(forms[-1]) == forms[-1]


def _redacted(raw: str) -> bool:
    """A redaction marker anywhere in the whole string at any decoding stage, or an encoding
    deeper than _DECODE_PASSES (fail closed)."""
    forms, stable = _decoded_forms(raw)
    return not stable or any(_has_marker(form) for form in forms)


def classify_value(raw: str) -> str:
    """The value kind of one observed parameter value; the only reader of raw values (P-2).

    Redaction markers are searched in the whole value at every decoding stage first, so a marker
    anywhere, however long the value, yields "masked". Only then is the first CLASSIFY_CHARS
    characters of the decoded value shape-classified."""
    if not isinstance(raw, str):
        return "unknown"
    if _redacted(raw):
        return "masked"
    value = _decoded_forms(raw)[0][-1][:CLASSIFY_CHARS]
    if value == "":
        return "empty"
    if _NUMBER.fullmatch(value):
        return "number"
    if value.lower() in {"true", "false"}:
        return "boolean"
    if _DATE.fullmatch(value):
        return "date"
    if (
        _UUID.fullmatch(value) or _HEX_RUN.fullmatch(value) or _JWT.match(value)
        or any(_mixed(run) for run in _ALNUM_RUN.findall(value))
    ):
        return "opaque"
    if any(ch.isspace() or (ord(ch) > 127 and ch.isalpha()) for ch in value):
        return "text"
    return "word"


def _safe_name(name: str) -> bool:
    return safe_parameter_name(name) and not _token_like(name) and not _redacted(name)


def _safe_intent_id(identifier: str) -> bool:
    return (
        isinstance(identifier, str) and bool(_INTENT_ID.fullmatch(identifier))
        and not _token_like(identifier) and not _redacted(identifier)
    )


def _is_url(value: object) -> bool:
    return isinstance(value, str) and value.strip().lower().startswith(("http://", "https://"))


def _path_token_like(location: str) -> bool:
    """A path or fragment segment (other than one the frontier folds to {id}) is token-like at
    any decoding stage."""
    return any(
        segment and not _FOLDED_ID.fullmatch(segment) and _token_like(segment)
        for form in _decoded_forms(location)[0]
        for segment in re.split(r"[/#!?]", form)
    )


def _fragment_token_like(fragment: str) -> bool:
    """The part of a fragment that no template carries (a non-route anchor whole, or a hash
    route's own query) is token-like at any decoding stage. It is read whole, not by segment,
    and with no {id} exemption: the frontier folds nothing here. A hash route's path is in the
    template and checked there, with the frontier's {id} folding (Astra R4)."""
    route = bool(_route_suffix(fragment))
    rest = fragment.removeprefix("!").partition("?")[2] if route else fragment
    return bool(rest) and any(_token_like(form) for form in _decoded_forms(rest)[0])


def _route_suffix(fragment: str) -> str:
    """The part of a fragment that frontier.normalize puts in a template: "#" plus an optional
    "!" and a hash route's path ("/x", not "//x") without its own query; "" for any other
    fragment, which the frontier ignores."""
    bang = "!" if fragment.startswith("!") else ""
    route = fragment.removeprefix("!")
    if not route.startswith("/") or route.startswith("//"):
        return ""
    return "#" + bang + route.partition("?")[0]


def _template(url: str, scope: ScopeSpec) -> str | object | None:
    """The path template of an in-scope URL; _WITHHELD when the URL's path or fragment is
    redacted or token-like (a token-like run anywhere in the fragment included, whether or not the
    frontier accepts the URL), or its template is too long (privacy-safe provenance, Astra fix 2);
    None when it is not an in-scope http(s) URL or the frontier rejects it for another reason
    (static asset, control character)."""
    if not _is_url(url):
        return None
    before, _, fragment = url.strip().partition("#")
    try:
        parts = urlsplit(before)
    except ValueError:
        return None
    # Scope alone, judged by the frontier on the bare origin, so a rejected path still counts.
    if normalize(f"{parts.scheme}://{parts.netloc}/", scope) is None:
        return None
    suffix = "#" + fragment if fragment else ""
    location = parts.path + suffix
    if _redacted(parts.netloc) or _redacted(location) or _fragment_token_like(fragment):
        return _WITHHELD
    # The template depends on the path and a hash route's path only, so the query, a non-route
    # fragment and a hash route's own query are left out: a long one of them must not push the
    # URL past the frontier's length cap and hide which template it masks (Astra R3). The
    # privacy checks above (markers and the fragment's token check, on every path) and below
    # still read the whole fragment.
    normalized = normalize(
        f"{parts.scheme}://{parts.netloc}{parts.path}{_route_suffix(fragment)}", scope,
    )
    if normalized is None:
        return _WITHHELD if _path_token_like(location) else None
    template = normalized[0]
    if (
        len(template) > MAX_TEMPLATE_CHARS or _redacted(template)
        or _path_token_like(template.replace("{id}", ""))
    ):
        return _WITHHELD
    return template


# --------------------------------------------------------------------------- accumulation


@dataclass(slots=True)
class _Unit:
    first_seen: int
    source: str
    kinds: set[str] = field(default_factory=set)
    method: str = ""


@dataclass(slots=True)
class _Tests:
    intents: dict[str, int] = field(default_factory=dict)  # intent ID -> latest evidence seq
    verdict: str = ""
    verdict_seq: int = -1


@dataclass(slots=True)
class _Builder:
    scope: ScopeSpec
    seq: int = 0
    units: dict[tuple[str, str, str, str], _Unit] = field(default_factory=dict)
    withheld_units: set[tuple[str, str, str, str]] = field(default_factory=set)
    withheld_urls: set[str] = field(default_factory=set)
    tests: dict[tuple[str, str], _Tests] = field(default_factory=dict)

    def template(self, url: str, *, count: bool) -> str | None:
        result = _template(url, self.scope)
        if result is _WITHHELD:
            if count:
                self.withheld_urls.add(url)
            return None
        return result if isinstance(result, str) else None

    def observe(
        self, context: str, template: str, location: str, name: str, kind: str, source: str,
        method: str = "",
    ) -> None:
        key = (context, template, location, name)
        if not _safe_name(name) or kind == "masked":
            self.withheld_units.add(key)
            return
        self.seq += 1
        unit = self.units.setdefault(key, _Unit(self.seq, source))
        unit.kinds.add(kind)
        if not unit.method and method in METHODS:
            unit.method = method

    def query(self, context: str, url: str, source: str) -> None:
        if not _is_url(url):
            return
        template = self.template(url, count=True)
        if template is None:
            return
        oversize = len(url) > MAX_URL_CHARS
        query = urlsplit(url.strip().partition("#")[0]).query
        for pair in query.split("&"):
            if not pair:
                continue
            raw_name, _, raw_value = pair.partition("=")
            name, kind = unquote(raw_name), classify_value(raw_value)
            if oversize and kind != "masked" and _safe_name(name):
                continue   # withhold-only: an oversize URL adds no clean observation
            self.observe(context, template, "query", name, kind, source)

    def candidate(self, context: str, candidate: Any) -> None:
        url = candidate.url
        template = self.template(url, count=True)
        if template is None:
            return
        # The whole query of the recorded URL, however long, at every decoding stage (S4).
        query = urlsplit(url.strip().partition("#")[0]).query
        kind = "masked" if _redacted(query) else "unknown"
        if len(url) > MAX_URL_CHARS and kind != "masked":
            return
        location = _LOCATION_MAP.get(str(candidate.location).lower(), "other")
        self.observe(
            context, template, location, str(candidate.parameter), kind, "candidate",
            str(candidate.method).upper(),
        )

    def tested(self, context: str, url: str, intent_id: str, verdict: str = "") -> None:
        template = self.template(url, count=False)
        if template is None:
            return
        self.seq += 1
        record = self.tests.setdefault((context, template), _Tests())
        record.intents[intent_id] = self.seq
        if verdict:
            record.verdict, record.verdict_seq = verdict, self.seq


def _fold_tests(builder: _Builder, context: str, summary: Any) -> None:
    """T1 / T2 evidence of one worker summary (design section 1, Astra fix 3, Astra R2 fix 4).

    T2 needs an explicit link: a sqli finding marks its target only when one of its evidence
    call IDs is the call ID of a SQLi test tool or oracle activity of the same summary. Sharing a
    summary with such an activity (co-occurrence) is not a link."""
    activities = summary.tool_activities
    link_ids = {a.call_id for a in activities if a.tool_name in _SQLI_LINK_TOOLS and a.call_id}
    for activity in activities:
        if (
            activity.tool_name in _SQLI_TEST_TOOLS and activity.status is ToolStatus.OK
            and activity.target
        ):
            builder.tested(context, activity.target, summary.intent_id)
    for finding in summary.findings:
        if finding.check != "sqli" or not finding.target:
            continue
        if not any(ref.call_id in link_ids for ref in finding.evidence):
            continue
        verdict = str(getattr(finding.verdict, "value", finding.verdict))
        builder.tested(
            context, finding.target, summary.intent_id, verdict if verdict in VERDICTS else "",
        )


# --------------------------------------------------------------------------- projection


def _best_kind(kinds: Iterable[str]) -> str:
    return min(kinds, key=lambda kind: (_KIND_RANK[kind], kind))


def _serialized_bytes(queue: Mapping[str, Any]) -> int:
    return len(json.dumps(queue, ensure_ascii=False).encode("utf-8"))


def build_sqli_input_queue(
    state: ExplorationState, scope: ScopeSpec, *, limit: int = DEFAULT_LIMIT,
) -> dict[str, Any]:
    """The bounded planner projection: at most `limit` units and MAX_SERIALIZED_BYTES bytes."""
    if type(limit) is not int or not 0 <= limit <= DEFAULT_LIMIT:
        raise ValueError(f"limit must be an integer in [0, {DEFAULT_LIMIT}]")
    builder = _Builder(scope)
    contexts: dict[str, str] = {}
    for summary in state.summaries:
        context = summary_context(summary)
        contexts.setdefault(summary.intent_id, context)
        for activity in summary.tool_activities:
            if (
                activity.tool_name in _HTTP_TOOLS and activity.status is ToolStatus.OK
                and activity.target
            ):
                builder.query(context, activity.target, "request")
        for asset in summary.discovered_assets:
            builder.query(context, asset, "request")
        # Released records only (Iter43 H4): an unreleased value never reaches the planner.
        for item in released_discoveries(state, summary):
            if item.in_scope is not False:
                builder.query(context, item.value, "discovery")
        for candidate in summary.discovered_input_candidates:
            builder.candidate(context, candidate)
        _fold_tests(builder, context, summary)
    for candidate in state.input_candidates:
        builder.candidate(contexts.get(candidate.source_intent_id, "anonymous"), candidate)

    withheld = builder.withheld_units
    units = {key: unit for key, unit in builder.units.items() if key not in withheld}
    groups: dict[tuple[str, str], list[tuple[tuple[str, str, str, str], _Unit]]] = {}
    for key, unit in units.items():
        groups.setdefault(key[:2], []).append((key, unit))
    rows = []
    for group_key, members in groups.items():
        members.sort(key=lambda item: (
            _KIND_RANK[_best_kind(item[1].kinds)], item[0][3], item[0][2],
        ))
        record = builder.tests.get(group_key)
        for index, (key, unit) in enumerate(members):
            kind = _best_kind(unit.kinds)
            rows.append(((
                0 if record is None else 1, index, _KIND_RANK[kind], unit.first_seen,
                key[1], key[2], key[3], key[0],
            ), key, unit, kind, record))
    rows.sort(key=lambda row: row[0])

    def project(key: tuple[str, str, str, str], unit: _Unit, kind: str,
                record: _Tests | None) -> dict[str, Any]:
        context, template, location, name = key
        item: dict[str, Any] = {
            "template": template, "context": context, "location": location,
            "parameter": name, "value_kind": kind, "source": unit.source,
            "tested": "none" if record is None else "template",
            "template_tests": 0 if record is None else len(record.intents),
        }
        if unit.method:
            item["method"] = unit.method
        if record is not None:
            if record.verdict:
                item["last_verdict"] = record.verdict
            latest = sorted(record.intents.items(), key=lambda pair: pair[1])
            ids = [i for i, _ in latest if _safe_intent_id(i)][-MAX_TESTED_INTENT_IDS:]
            if ids:
                item["tested_intent_ids"] = ids
        return item

    shown = [project(key, unit, kind, record) for _, key, unit, kind, record in rows[:limit]]
    queue: dict[str, Any] = {
        "scope": SCOPE_SENTENCE,
        "units": shown,
        "unit_count": len(rows),
        "untested_count": sum(row[0][0] == 0 for row in rows),
        "omitted_count": len(rows) - len(shown),
        "withheld_count": len(withheld) + len(builder.withheld_urls),
    }
    return _fit(queue)


def _fit(queue: dict[str, Any]) -> dict[str, Any]:
    """Drop tail units, counting them as omitted, until the queue serializes to at most
    MAX_SERIALIZED_BYTES UTF-8 bytes (Astra fix 4)."""
    while queue["units"] and _serialized_bytes(queue) > MAX_SERIALIZED_BYTES:
        queue["units"].pop()
        queue["omitted_count"] += 1
    return queue


def restrict_intent_ids(queue: Mapping[str, Any], visible: Iterable[str]) -> dict[str, Any]:
    """A copy of `queue` whose tested_intent_ids keep only IDs the planner payload already shows
    (P-1d): the lineage transform may scrub an excluded ID from prior_decisions and the ledger,
    and the queue must not bring it back. template_tests is a count and stays."""
    allowed = set(visible)
    units = []
    for unit in queue.get("units", ()):
        item = dict(unit)
        if "tested_intent_ids" in item:
            ids = [i for i in item["tested_intent_ids"] if i in allowed]
            if ids:
                item["tested_intent_ids"] = ids
            else:
                del item["tested_intent_ids"]
        units.append(item)
    return {**queue, "units": units}


def payload_intent_ids(payload: Mapping[str, Any]) -> set[str]:
    """Intent IDs a planner payload shows: intent_ledger card IDs and prior_decisions IDs."""
    shown: set[str] = set()
    for card in payload.get("intent_ledger") or ():
        if isinstance(card, Mapping) and isinstance(card.get("id"), str):
            shown.add(card["id"])
    for decision in payload.get("prior_decisions") or ():
        if isinstance(decision, Mapping):
            shown.update(i for i in decision.get("intent_ids") or () if isinstance(i, str))
    return shown
