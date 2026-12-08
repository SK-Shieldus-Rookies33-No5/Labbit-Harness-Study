"""Pure core of hidden parameter discovery (`param_discover`, `param_discover_post`).

No I/O: candidate selection, canary values, response fingerprints, the volatile mask built from
calibration samples and the signals that tell a probe response from the reference. The tools in
`param_discover.py` and `param_discover_post.py` send; this module only compares records.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from itertools import islice
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

from base_harness.redaction import is_sensitive_name

CANDIDATE_SOURCES = ("caller", "response_key", "wordlist")
LOCATIONS = ("query", "header", "json_body", "form_body")
PRIVILEGE_FIELD = "privilege_field"
NAME_PATTERN = re.compile(r"[A-Za-z0-9_.\-\[\]]{1,64}")
WORDLIST_PATH = Path(__file__).with_name("param_wordlist.json")
SCRUB_TOKEN = "\u00a7pd\u00a7"

# Signals, strongest first. The first six compare a probe with the reference after scrubbing;
# reflection and field_named_in_error attribute a reaction to one name directly.
SIGNALS = (
    "status_change",
    "redirect_change",
    "content_type_change",
    "json_shape_change",
    "json_value_change",
    "body_change",
    "field_named_in_error",
    "reflection",
)
COMPARED_SIGNALS = SIGNALS[:6]

_MAX_JSON_NODES = 5_000
_MAX_JSON_DEPTH = 12
# Path bounds of the JSON walker: a long member name is shortened to a digest-bearing form, a
# path longer than _MAX_JSON_PATH_CHARS or more than _MAX_JSON_PATH_BYTES of emitted paths in
# total makes the body compare as text. A long parent key thus cannot be copied into every
# descendant's path.
_MAX_JSON_SEGMENT_CHARS = 64
_MAX_JSON_PATH_CHARS = 512
_MAX_JSON_PATH_BYTES = 262_144
# Bounds on what one response may feed into a fingerprint (memory and time per comparison).
MAX_FINGERPRINT_CHARS = 262_144
MAX_FINGERPRINT_LINES = 5_000
# Headers that make a front end route to another path or host than the request URL: a probe
# with them can reach what a path-restricted grant does not cover, so they are probed only when
# the composition root says the grant is not path-restricted.
ROUTING_HEADERS = frozenset({
    "x-original-url", "x-rewrite-url", "x-forwarded-host", "x-host", "forwarded",
})


@dataclass(frozen=True, slots=True)
class Candidate:
    name: str
    location: str  # LOCATIONS
    source: str  # CANDIDATE_SOURCES, or "wordlist" for the fixed header list
    risk: str = ""  # "" | PRIVILEGE_FIELD


@cache
def wordlist() -> Mapping[str, Any]:
    """The pinned built-in wordlist (param_wordlist.json)."""
    return json.loads(WORDLIST_PATH.read_text(encoding="utf-8"))


def wordlist_digest(document: Mapping[str, Any]) -> str:
    lists = {key: list(document[key]) for key in ("query", "body", "privilege", "headers")}
    return hashlib.sha256(
        json.dumps(lists, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def valid_name(name: str, secrets: Sequence[str] = ()) -> bool:
    """A name that may be sent as a probe: the allowed characters, no credential name and no
    known secret of the run."""
    return (
        isinstance(name, str)
        and NAME_PATTERN.fullmatch(name) is not None
        and not is_sensitive_name(name)
        and not any(secret and secret == name for secret in secrets)
    )


def canary(call_id: str, name: str, attempt: int = 0) -> str:
    """A per-call, per-name value: "pd" and 10 lower-case hex digits. Alphanumeric, so it never
    widens a numeric limit, and unique per name, so a reflection names its parameter."""
    digest = hashlib.sha256(f"{call_id}\0{name}\0{attempt}".encode()).hexdigest()
    return "pd" + digest[:10]


def junk_name(call_id: str, index: int) -> str:
    digest = hashlib.sha256(f"{call_id}\0junk\0{index}".encode()).hexdigest()
    return "zq" + digest[:8]


def header_value(call_id: str, name: str, attempt: int = 0) -> str:
    """The probe value of a fixed header candidate. X-Forwarded-For gets a TEST-NET-3 address."""
    token = canary(call_id, name, attempt)
    lowered = name.lower()
    if lowered == "x-forwarded-for":
        return f"203.0.113.{int(token[2:6], 16) % 254 + 1}"
    if lowered == "x-forwarded-host":
        return f"{token}.invalid"
    if lowered in {"x-original-url", "x-rewrite-url"}:
        return f"/{token}"
    return token


def _strip_prefix(name: str) -> str:
    """myReportId -> reportId: a lower-case prefix before at least two capitalised words."""
    match = re.fullmatch(r"([a-z]+)([A-Z][A-Za-z0-9]*)", name)
    if match is None:
        return ""
    rest = match.group(2)
    if sum(1 for ch in rest if ch.isupper()) < 2:
        return ""
    return rest[0].lower() + rest[1:]


def _strip_id(name: str) -> str:
    """reportId -> report, report_id -> report."""
    for suffix in ("Id", "_id"):
        if name.endswith(suffix) and len(name) > len(suffix) + 1:
            return name[: -len(suffix)]
    return ""


def _keys(document: object, depth: int = 0) -> Iterable[str]:
    """JSON member names at depth <= 2: the top level and one level below (first array item
    or each object member)."""
    if depth >= 2:
        return
    if isinstance(document, list):
        if document:
            yield from _keys(document[0], depth)
        return
    if isinstance(document, dict):
        for key in document:
            yield str(key)
        for value in document.values():
            if isinstance(value, dict):
                yield from _keys(value, depth + 1)
            elif isinstance(value, list) and value and isinstance(value[0], dict):
                yield from _keys(value[0], depth + 1)


def derived_names(document: object, limit: int = 20) -> tuple[str, ...]:
    """Names derived from the member names of a baseline response: the key, its form without a
    lower-case prefix (myReportId -> reportId) and without a trailing Id (reportId -> report).
    Key names only; credential-like names yield nothing."""
    names: dict[str, None] = {}
    for key in _keys(document):
        if not valid_name(key):
            continue
        stripped = _strip_prefix(key)
        for name in (key, stripped, _strip_id(stripped or key)):
            if name and valid_name(name):
                names.setdefault(name, None)
        if len(names) >= limit:
            break
    return tuple(names)[:limit]


def _ordered(
    groups: Sequence[tuple[str, Iterable[str]]],
    location: str,
    present: Iterable[str],
    secrets: Sequence[str],
    *,
    case_insensitive: bool = False,
    risk_names: frozenset[str] = frozenset(),
) -> tuple[Candidate, ...]:
    def key(name: str) -> str:
        return name.lower() if case_insensitive else name

    taken = {key(name) for name in present}
    out: list[Candidate] = []
    for source, names in groups:
        for name in names:
            if not valid_name(name, secrets) or key(name) in taken:
                continue
            taken.add(key(name))
            out.append(Candidate(name, location, source,
                                 PRIVILEGE_FIELD if name in risk_names else ""))
    return tuple(out)


def query_candidates(
    present: Sequence[str],
    response_json: object | None,
    extra: Sequence[str],
    use_wordlist: bool,
    secrets: Sequence[str] = (),
) -> tuple[Candidate, ...]:
    """Query names to probe, in the order caller, response_key, wordlist; names the baseline
    already sends are dropped."""
    return _ordered(
        (
            ("caller", extra),
            ("response_key", derived_names(response_json) if response_json is not None else ()),
            ("wordlist", wordlist()["query"] if use_wordlist else ()),
        ),
        "query", present, secrets,
    )


def header_candidates(
    present: Sequence[str], secrets: Sequence[str] = (), *, routing: bool = False,
) -> tuple[Candidate, ...]:
    """The fixed header list; routing override headers only with `routing`."""
    names = [name for name in wordlist()["headers"]
             if routing or name.lower() not in ROUTING_HEADERS]
    return _ordered((("wordlist", names),), "header", present, secrets, case_insensitive=True)


def body_candidates(
    present: Sequence[str],
    response_json: object | None,
    extra: Sequence[str],
    use_wordlist: bool,
    include_privilege_keys: bool,
    location: str = "json_body",
    secrets: Sequence[str] = (),
) -> tuple[Candidate, ...]:
    """Body keys to probe. Privilege keys (role, admin, permissions, ...) are sent only when
    the caller opted in, whatever their source, and are marked as a privilege field."""
    privilege = frozenset(wordlist()["privilege"])
    groups: list[tuple[str, Iterable[str]]] = [
        ("caller", extra),
        ("response_key", derived_names(response_json) if response_json is not None else ()),
        ("wordlist", wordlist()["body"] if use_wordlist else ()),
    ]
    if include_privilege_keys:
        groups.append(("wordlist", wordlist()["privilege"] if use_wordlist else ()))
    candidates = _ordered(groups, location, present, secrets, risk_names=privilege)
    if include_privilege_keys:
        return candidates
    return tuple(item for item in candidates if not item.risk)


# ---------------------------------------------------------------------------- fingerprints


@dataclass(frozen=True, slots=True)
class Fingerprint:
    usable: bool
    status: int = 0
    location: str = ""
    media: str = ""
    is_json: bool = False
    shape: frozenset[tuple[str, str]] = frozenset()
    values: Mapping[str, frozenset[str]] = field(default_factory=dict)
    lines: Counter[str] = field(default_factory=Counter)
    echo_lines: int = 0  # lines left out because they carry a probe value


@dataclass(frozen=True, slots=True)
class Mask:
    paths: frozenset[str] = frozenset()
    stable_lines: frozenset[str] = frozenset()
    seen_lines: frozenset[str] = frozenset()
    n0: int = 0


@dataclass(frozen=True, slots=True)
class Signal:
    name: str  # SIGNALS
    paths: tuple[str, ...] = ()


def _header(headers: Any, name: str) -> str:
    if not isinstance(headers, Sequence) or isinstance(headers, str):
        return ""
    for item in headers:
        if (
            isinstance(item, Mapping)
            and str(item.get("name", "")).lower() == name.lower()
            and isinstance(item.get("value"), str)
        ):
            return item["value"]
    return ""


def scrub_forms(values: Iterable[str]) -> tuple[str, ...]:
    """Each value raw and percent-encoded (both encodings), longest first."""
    forms: set[str] = set()
    for value in values:
        if value:
            forms.update({value, quote(value, safe=""), quote_plus(value, safe="")})
    return tuple(sorted(forms, key=len, reverse=True))


def _scrub(text: str, forms: Sequence[str], names: Sequence[str] = ()) -> str:
    for form in forms:
        if form in text:
            text = text.replace(form, SCRUB_TOKEN)
    if names:
        text = _names_pattern(tuple(sorted(set(names), key=len, reverse=True))).sub(
            SCRUB_TOKEN, text
        )
    return text


@cache
def _names_pattern(names: tuple[str, ...]) -> re.Pattern[str]:
    alternatives = "|".join(re.escape(name) for name in names if name)
    return re.compile(rf"(?<![A-Za-z0-9_])(?:{alternatives})(?![A-Za-z0-9_])")


def _string_values(node: object, budget: list[int]) -> Iterable[str]:
    budget[0] -= 1
    if budget[0] < 0:
        return
    if isinstance(node, dict):
        for value in node.values():
            yield from _string_values(value, budget)
    elif isinstance(node, list):
        for item in node:
            yield from _string_values(item, budget)
    elif isinstance(node, str):
        yield node


def names_in_error(text: str, names: Sequence[str]) -> set[str]:
    """The names that occur as a whole token in the response: inside a JSON string value
    (`"loc": ["body", "note"]`, `"note is not allowed"`) for a JSON body, else anywhere in
    the text. Member names never count: an error envelope's own keys (message, type) would
    match ordinary candidate names."""
    text = text[:MAX_FINGERPRINT_CHARS]
    try:
        parsed = json.loads(text) if text.strip()[:1] in {"{", "["} else None
    except (ValueError, RecursionError):
        parsed = None
    haystack = (
        "\n".join(_string_values(parsed, [_MAX_JSON_NODES])) if parsed is not None else text
    )
    return {
        name for name in names
        if name and _names_pattern((name,)).search(haystack) is not None
    }


def _short(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


class _TooLarge(Exception):
    pass


def _segment(name: str) -> str:
    """A member name as a path segment, at most _MAX_JSON_SEGMENT_CHARS long."""
    if len(name) <= _MAX_JSON_SEGMENT_CHARS:
        return name
    return f"{name[:_MAX_JSON_SEGMENT_CHARS - 14]}~{_short(name)}"


def _walk(
    node: object,
    path: str,
    depth: int,
    shape: set[tuple[str, str]],
    values: dict[str, set[str]],
    budget: list[int],
    scrub_keys: frozenset[str],
) -> None:
    """`budget` is [nodes left, path bytes left]."""
    budget[0] -= 1
    # Bytes, so multibyte keys count in full; a lone surrogate from an escaped JSON key
    # (\ud800) is counted, never an encoding error.
    budget[1] -= len(path.encode("utf-8", errors="surrogatepass"))
    if (
        budget[0] < 0 or budget[1] < 0 or depth > _MAX_JSON_DEPTH
        or len(path) > _MAX_JSON_PATH_CHARS
    ):
        raise _TooLarge
    if isinstance(node, dict):
        shape.add((path, "object"))
        for key, value in node.items():
            name = str(key)
            if name in scrub_keys and isinstance(value, str) and SCRUB_TOKEN in value:
                name = SCRUB_TOKEN  # a member that echoes one of this request's probe names
            _walk(value, f"{path}/{_segment(name)}", depth + 1, shape, values, budget,
                  scrub_keys)
    elif isinstance(node, list):
        shape.add((path, "array"))
        for item in node:
            _walk(item, f"{path}/*", depth + 1, shape, values, budget, scrub_keys)
    else:
        kind = (
            "null" if node is None else "boolean" if isinstance(node, bool)
            else "number" if isinstance(node, (int, float)) else "string"
        )
        shape.add((path, kind))
        values.setdefault(path, set()).add(_short(json.dumps(node)))


def fingerprint(
    record: Mapping[str, Any] | None,
    scrub: Sequence[str] = (),
    scrub_keys: Iterable[str] = (),
    names: Sequence[str] = (),
) -> Fingerprint:
    """What a response is compared by: status, Location, media type and body. No other response
    header is compared. `scrub` (see scrub_forms) are replaced by one token first, so a page
    echoing the probe values compares equal; `names` are replaced where they stand as a whole
    token (strict mode: an error that names the rejected parameter). A truncated or missing
    response is unusable. At most MAX_FINGERPRINT_CHARS of the body and MAX_FINGERPRINT_LINES
    lines are read."""
    response = record.get("response") if isinstance(record, Mapping) else None
    if not isinstance(response, Mapping) or type(response.get("status")) is not int:
        return Fingerprint(usable=False)
    body = response.get("body")
    text = body.get("text") if isinstance(body, Mapping) else None
    if not isinstance(text, str) or (isinstance(body, Mapping) and body.get("truncated")):
        return Fingerprint(usable=False, status=response["status"])
    headers = response.get("headers")
    media = _header(headers, "Content-Type").split(";")[0].strip().lower()
    location = _scrub(_header(headers, "Location")[:MAX_FINGERPRINT_CHARS], scrub, names)
    capped = len(text) > MAX_FINGERPRINT_CHARS
    text = _scrub(text[:MAX_FINGERPRINT_CHARS], scrub, names)
    common = {"usable": True, "status": response["status"], "location": location, "media": media}
    try:
        document = (
            json.loads(text) if not capped and text.strip()[:1] in {"{", "["} else None
        )
    except (ValueError, RecursionError):
        document = None
    if document is not None:
        shape: set[tuple[str, str]] = set()
        values: dict[str, set[str]] = {}
        try:
            _walk(document, "", 0, shape, values, [_MAX_JSON_NODES, _MAX_JSON_PATH_BYTES],
                  frozenset(scrub_keys))
        except (_TooLarge, RecursionError):
            pass
        else:
            return Fingerprint(
                **common, is_json=True, shape=frozenset(shape),
                values={path: frozenset(found) for path, found in values.items()},
            )
    # Text: lines that carry a probe value are reflections and are left out of the comparison.
    kept = [
        line.strip() for line in islice(text.splitlines(), MAX_FINGERPRINT_LINES) if line.strip()
    ]
    lines = Counter(_short(line) for line in kept if SCRUB_TOKEN not in line)
    echo = sum(1 for line in kept if SCRUB_TOKEN in line)
    return Fingerprint(**common, lines=lines, echo_lines=echo)


def _paths_of(shape: Iterable[tuple[str, str]]) -> set[str]:
    return {path for path, _ in shape}


def volatile_mask(samples: Sequence[Fingerprint]) -> Mask:
    """What differs between calibration samples of the same request: JSON paths whose type or
    value set differs, and for text the lines present in every sample and the largest number
    of lines one sample has that no other has."""
    usable = [sample for sample in samples if sample.usable]
    if not usable:
        return Mask()
    paths: set[str] = set()
    for i, left in enumerate(usable):
        for right in usable[i + 1:]:
            if left.is_json and right.is_json:
                paths |= _paths_of(left.shape ^ right.shape)
                for path in set(left.values) | set(right.values):
                    if left.values.get(path) != right.values.get(path):
                        paths.add(path)
    line_sets = [set(sample.lines) for sample in usable]
    stable = frozenset(set.intersection(*line_sets)) if line_sets else frozenset()
    seen = frozenset(set().union(*line_sets)) if line_sets else frozenset()
    n0 = 0
    for i, lines in enumerate(line_sets):
        others = set().union(*(other for j, other in enumerate(line_sets) if j != i))
        n0 = max(n0, len(lines - others) if len(line_sets) > 1 else 0)
    return Mask(frozenset(paths), stable, seen, n0)


def merge_mask(mask: Mask, other: Mask) -> Mask:
    return Mask(
        mask.paths | other.paths,
        mask.stable_lines & other.stable_lines if other.stable_lines or other.seen_lines
        else mask.stable_lines,
        mask.seen_lines | other.seen_lines,
        max(mask.n0, other.n0),
    )


def _masked(path: str, mask: Mask) -> bool:
    return any(path == item or path.startswith(item + "/") for item in mask.paths)


def signals(reference: Fingerprint, probe: Fingerprint, mask: Mask) -> tuple[Signal, ...]:
    """The compared signals (strongest first) of a probe against the reference."""
    if not reference.usable or not probe.usable:
        return ()
    found: list[Signal] = []
    if probe.status != reference.status:
        found.append(Signal("status_change"))
    if probe.location != reference.location:
        found.append(Signal("redirect_change"))
    if probe.media != reference.media:
        found.append(Signal("content_type_change"))
    if probe.is_json != reference.is_json:
        found.append(Signal("json_shape_change"))
    elif probe.is_json:
        shape = sorted(
            path for path in _paths_of(probe.shape ^ reference.shape) if not _masked(path, mask)
        )
        if shape:
            found.append(Signal("json_shape_change", tuple(shape[:10])))
        changed = sorted(
            path for path in set(probe.values) & set(reference.values)
            if not _masked(path, mask) and probe.values[path] != reference.values[path]
        )
        if changed:
            found.append(Signal("json_value_change", tuple(changed[:10])))
    else:
        # An echo line stands where the line it rewrote was: it accounts for one missing line.
        missing = len(mask.stable_lines - set(probe.lines)) - probe.echo_lines
        new = set(probe.lines) - mask.seen_lines
        if missing > 0 or len(new) > mask.n0:
            found.append(Signal("body_change"))
    return tuple(found)


def reflected(record: Mapping[str, Any] | None, canaries: Mapping[str, str]) -> dict[str, str]:
    """name -> where its canary was seen ("body", "header:<Name>"), before any scrubbing."""
    response = record.get("response") if isinstance(record, Mapping) else None
    if not isinstance(response, Mapping):
        return {}
    body = response.get("body")
    text = body.get("text") if isinstance(body, Mapping) else ""
    text = text if isinstance(text, str) else ""
    headers = response.get("headers")
    pairs = [
        (str(item.get("name", "")), str(item.get("value", "")))
        for item in (headers if isinstance(headers, Sequence) else ())
        if isinstance(item, Mapping)
    ]
    seen: dict[str, str] = {}
    for name, value in canaries.items():
        forms = scrub_forms((value,))
        if any(form in text for form in forms):
            seen[name] = "body"
            continue
        for header, header_text in pairs:
            if any(form in header_text for form in forms):
                seen[name] = f"header:{header}"
                break
    return seen


__all__ = [
    "CANDIDATE_SOURCES",
    "COMPARED_SIGNALS",
    "Candidate",
    "Fingerprint",
    "Mask",
    "PRIVILEGE_FIELD",
    "SIGNALS",
    "Signal",
    "body_candidates",
    "canary",
    "derived_names",
    "fingerprint",
    "header_candidates",
    "header_value",
    "names_in_error",
    "junk_name",
    "merge_mask",
    "query_candidates",
    "reflected",
    "scrub_forms",
    "signals",
    "valid_name",
    "volatile_mask",
    "wordlist",
    "wordlist_digest",
]
