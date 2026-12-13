"""Host-side contract checks (Phase 1): a frozen operator catalog graded over persisted traffic.

Pure and deterministic. Nothing here sends a request, writes a store, or reads a worker's
prose: the evaluator reads only durable traffic rows that the assembly layer hands it (in-run
through an injected reader, offline from a closed `run.sqlite3`), and returns two public CSV
receipts plus counts. Verdicts are never catalog input; the catalog states predicates and the
host decides.

Phase 1 input basis is `persisted_masked_v1`: the masked, bounded representation that the
traffic store persisted. Every claim is scoped to that representation. Facts that masking can
destroy (original bytes, duplicate JSON keys, lossless decoding) are not available, so a rule
whose decision depends on them returns REVIEW unless a recorded guard proves them, such as the
wire-exact `prepared_request_sha256` recomputation for paired requests.

This module is in the architecture test's SHARED set: it imports only shared modules.
"""

from __future__ import annotations

import copy
import csv
import hashlib
import io
import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, InvalidOperation
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from base_harness.redaction import MASK, is_sensitive_name, public_record_digest
from base_harness.settlement import (
    CONTRACT_BLOCKING_EXCLUSIONS,
    CONTRACT_INPUT_BASIS,
    CONTRACT_LEDGER_ARTIFACT,
    CONTRACT_LEDGER_COLUMNS,
    CONTRACT_NONBLOCKING_EXCLUSIONS,
    CONTRACT_REASONS_BY_VERDICT,
    CONTRACT_SAMPLES_ARTIFACT,
    CONTRACT_SAMPLES_COLUMNS,
    CONTRACT_SAMPLES_MAX_BYTES,
    canonical,
    contract_catalog_attempt,
    contract_rules,
)
from base_harness.types import freeze_mapping

CATALOG_VERSION = 2
EVALUATOR_VERSION = "contract-evaluator-v1"
INPUT_BASIS = CONTRACT_INPUT_BASIS
MAX_ITEMS = 512
MAX_LISTED_SAMPLES = 32
ITEM_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_CATALOG_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_ORIGIN_RE = re.compile(r"https?://[a-z0-9.-]+(:[0-9]{1,5})?")
_HEADER_NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_PLACEHOLDER_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]{0,63}\}")
_ROUTE_SEGMENT_RE = re.compile(r"[A-Za-z0-9._~%:@!$&'()*+,;=-]+")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
CALLERS = ("anonymous", "authenticated", "any")
BASES = ("specification", "observed_baseline")
COMPLETIONS = ("performed", "decided")
_REVIEW_ONLY = frozenset({"manual", "identifier_sequence"})
PLANNER_CLAIMS = ("binding", "advisory")
PASSIVE_KINDS = ("sensitive_value", "debug_disclosure", "cors_credentials", "cookie_attributes",
                 "directory_listing", "identifier_sequence")
RULE_KINDS = ("status", "key_omission_status", "response_fields", "response_headers", "manual",
              *PASSIVE_KINDS)
TRANSPORTS = ("http", "none")
# Keys an operator might paste from a results sheet. A catalog states predicates, never results.
_VERDICT_KEYS = frozenset({
    "verdict", "result", "results", "outcome", "expected_verdict", "pass", "fail", "review",
    "state", "current_state", "note", "notes", "remark", "remarks",
    "현재 상태", "조치/비고", "결과", "판정", "비고",
})
_ITEM_KEYS = frozenset({
    "id", "title", "transport", "origin", "method", "route", "caller", "basis", "completion",
    "rule",
})
_PREDICATE_KEYS = frozenset({"status", "response_has", "response_lacks"})

# Closed reason and exclusion vocabularies (shared with settlement's intake check).
VERDICT_REASONS = frozenset().union(*CONTRACT_REASONS_BY_VERDICT.values())
NON_BLOCKING_EXCLUSIONS = CONTRACT_NONBLOCKING_EXCLUSIONS
BLOCKING_EXCLUSIONS = CONTRACT_BLOCKING_EXCLUSIONS
SAMPLE_ROLES = ("sample", "baseline", "altered", "excluded")


PRODUCER_NOT_ADMITTED = "PRODUCER_NOT_ADMITTED"


def worker_verdict_admitted(tool_name: str) -> bool:
    """Whether a worker tool may author PASS/FAIL in a contract run.

    `report_finding` and the `api_verify_*` tools take their expectations from worker
    arguments, so in contract mode their PASS/FAIL is not a host result. Every other tool keeps
    its existing path (specialist verifiers have their own attestation)."""
    return not (
        tool_name in {"report_finding", "report_review"} or tool_name.startswith("api_verify_")
    )


def admit_worker_finding(tool_name: str, finding):
    """Central producer admission for contract mode; offered tool schemas are unchanged.

    A worker-authored PASS/FAIL is recorded as REVIEW `PRODUCER_NOT_ADMITTED` and the original
    verdict is kept in `limitations`. REVIEW findings and admitted producers pass unchanged."""
    from dataclasses import replace

    from base_harness.types import Verdict

    if worker_verdict_admitted(tool_name) or finding.verdict is Verdict.REVIEW:
        return finding
    return replace(
        finding,
        verdict=Verdict.REVIEW,
        reason_code=PRODUCER_NOT_ADMITTED,
        limitations=(
            *finding.limitations,
            f"Worker-reported {finding.verdict.value} (reason code "
            f"{finding.reason_code or 'none'}) from {tool_name} was not admitted: contract "
            "checks assign verdicts on the host.",
        ),
    )


class ContractCatalogError(ValueError):
    """A catalog that does not pass the v1 schema. The message names a JSON path."""


# --------------------------------------------------------------------------- pointers


def _escape_token(key: str) -> str:
    """One canonical spelling of a member name: `~` as `~0`, `/` as `~1`, every `*` as `~2`."""
    return key.replace("~", "~0").replace("/", "~1").replace("*", "~2")


def _plain_tokens(pointer: str, where: str) -> tuple[str, ...]:
    """RFC 6901 tokens of a plain pointer, with `~2` for a literal `*` (raw `*` is rejected)."""
    if not isinstance(pointer, str) or not pointer.startswith("/") or len(pointer) > 512:
        raise ContractCatalogError(f"{where}: must be a JSON pointer starting with '/'")
    tokens = []
    for raw in pointer[1:].split("/"):
        if re.search(r"~(?![012])", raw):
            raise ContractCatalogError(f"{where}: unknown '~' escape")
        if "*" in raw:
            raise ContractCatalogError(
                f"{where}: '*' is not allowed in a plain pointer; write a literal '*' as '~2'"
            )
        tokens.append(raw.replace("~1", "/").replace("~2", "*").replace("~0", "~"))
    return tuple(tokens)


def _resolve(document: Any, tokens: Sequence[str]) -> tuple[bool, Any]:
    """(found, value) of a plain pointer; arrays take canonical decimal indexes only."""
    node = document
    for token in tokens:
        if isinstance(node, dict):
            if token not in node:
                return False, None
            node = node[token]
        elif isinstance(node, list):
            if not re.fullmatch(r"0|[1-9][0-9]*", token) or int(token) >= len(node):
                return False, None
            node = node[int(token)]
        else:
            return False, None
    return True, node


def wildcard_token(key: str) -> str:
    """Leaf-pointer token of an object member under the versioned `/*` convention.

    `~` becomes `~0`, `/` becomes `~1` (RFC 6901) and every `*` in a member name becomes `~2`,
    so a member never collides with the array-element token `*` and the emitter and the parser
    share one spelling (`a*b` is `a~2b`; the literal member `~2` is `~02`)."""
    return _escape_token(key)


def leaf_pointers(value: Any, pointer: str = "") -> set[str]:
    """Leaf pointers with `/*` for array elements; an empty container is a leaf.

    Same two conventions as the worker tool `api_verify_response_fields`, plus the `~2`
    escape for a literal `*` member (the tool's form is ambiguous there)."""
    if isinstance(value, dict):
        if not value:
            return {pointer}
        result: set[str] = set()
        for key, child in value.items():
            result.update(leaf_pointers(child, pointer + "/" + wildcard_token(str(key))))
        return result
    if isinstance(value, list):
        if not value:
            return {pointer}
        result = set()
        for child in value:
            result.update(leaf_pointers(child, pointer + "/*"))
        return result
    return {pointer}


def _wildcard_pointer(pointer: str, where: str) -> str:
    """Validate an allowlist pointer; only `~0`, `~1`, `~2` escapes and whole `*` tokens."""
    if not isinstance(pointer, str) or len(pointer) > 512:
        raise ContractCatalogError(f"{where}: must be a string pointer")
    if pointer == "":
        return pointer
    if not pointer.startswith("/"):
        raise ContractCatalogError(f"{where}: must be '' or start with '/'")
    for raw in pointer[1:].split("/"):
        if re.search(r"~(?![012])", raw):
            raise ContractCatalogError(f"{where}: unknown '~' escape")
        if "*" in raw and raw != "*":
            raise ContractCatalogError(
                f"{where}: '*' must be a whole token; write a literal '*' member as '~2'"
            )
    return pointer


# --------------------------------------------------------------------------- routes


def route_matches(template: str, actual: str) -> bool:
    """One `{name}` matches one segment; parity with `api_lifecycle._matches_route`."""
    declared = template.strip("/").split("/")
    observed = actual.strip("/").split("/")
    return len(declared) == len(observed) and all(
        part == value or (part.startswith("{") and part.endswith("}"))
        for part, value in zip(declared, observed, strict=True)
    )


def _validate_route(route: Any, where: str) -> str:
    if not isinstance(route, str) or not route.startswith("/") or route.startswith("//"):
        raise ContractCatalogError(f"{where}: must be a path starting with '/'")
    if len(route) > 512 or not route.isascii() or "?" in route or "#" in route:
        raise ContractCatalogError(f"{where}: must be an ASCII path without query or fragment")
    for segment in route.strip("/").split("/"):
        if segment == "" and route != "/":
            raise ContractCatalogError(f"{where}: empty path segment")
        if segment in (".", ".."):
            raise ContractCatalogError(f"{where}: dot segments are not allowed")
        if segment and not (
            _PLACEHOLDER_RE.fullmatch(segment) or (
                _ROUTE_SEGMENT_RE.fullmatch(segment) and "{" not in segment and "}" not in segment
            )
        ):
            raise ContractCatalogError(f"{where}: invalid segment {segment[:40]!r}")
    return route


# --------------------------------------------------------------------------- catalog


@dataclass(frozen=True, slots=True)
class Predicate:
    status: tuple[int, ...] = ()
    response_has: tuple[str, ...] = ()
    response_lacks: tuple[str, ...] = ()

    @property
    def needs_body(self) -> bool:
        return bool(self.response_has or self.response_lacks)

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.status:
            out["status"] = list(self.status)
        if self.response_has:
            out["response_has"] = list(self.response_has)
        if self.response_lacks:
            out["response_lacks"] = list(self.response_lacks)
        return out


def describe_predicate(pred: Predicate | None) -> str:
    """Plain wording of a predicate for claims (status set and response markers)."""
    if pred is None:
        return "no condition"
    parts = []
    if pred.status:
        parts.append("status " + "/".join(str(code) for code in pred.status))
    parts.extend(f"response has {pointer}" for pointer in pred.response_has)
    parts.extend(f"response lacks {pointer}" for pointer in pred.response_lacks)
    return ", ".join(parts) or "any response"


@dataclass(frozen=True, slots=True)
class ContractRule:
    kind: str
    omit: str = ""
    accepted: Predicate | None = None
    pass_when: Predicate | None = None
    fail_when: Predicate | None = None
    status: tuple[int, ...] = ()
    allowed: tuple[str, ...] = ()
    present: tuple[str, ...] = ()
    equals: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    pointer: str = ""
    value_class: str = ""
    cookie_name: str = ""
    marker: str = ""
    stimulus: tuple[str, str, str] = ("baseline", "", "")

    def __post_init__(self) -> None:
        object.__setattr__(self, "equals", freeze_mapping(self.equals))

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": self.kind}
        if self.kind in PASSIVE_KINDS:
            location, name, value = self.stimulus
            out.update(status=list(self.status), stimulus={"location":location})
            if location != "baseline":
                out["stimulus"].update(name=name, value=value)
            for key in ("pointer", "value_class", "cookie_name", "marker"):
                if getattr(self, key):
                    out[key] = getattr(self, key)
            if self.kind == "cors_credentials":
                out["allowed_origins"] = list(self.allowed)
            if self.kind == "cookie_attributes":
                out["required_attributes"] = list(self.present)
            if self.pass_when:
                out["pass_when"] = self.pass_when.to_json()
            return out
        if self.kind == "key_omission_status":
            out["omit"] = self.omit
            out["accepted"] = self.accepted.to_json()
        if self.kind in ("status", "key_omission_status"):
            if self.pass_when is not None:
                out["pass_when"] = self.pass_when.to_json()
            if self.fail_when is not None:
                out["fail_when"] = self.fail_when.to_json()
        if self.kind in ("response_fields", "response_headers"):
            out["status"] = list(self.status)
        if self.kind == "response_fields":
            out["allowed"] = list(self.allowed)
        if self.kind == "response_headers":
            if self.present:
                out["present"] = list(self.present)
            if self.equals:
                out["equals"] = {name: list(values) for name, values in sorted(self.equals.items())}
        return out


@dataclass(frozen=True, slots=True)
class ContractItem:
    id: str
    title: str
    transport: str
    origin: str
    method: str
    route: str
    caller: str
    basis: str
    completion: str
    rule: ContractRule

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id, "title": self.title}
        if self.transport == "http":
            out.update(origin=self.origin, method=self.method, route=self.route, caller=self.caller)
        else:
            out["transport"] = "none"
        out.update(basis=self.basis, completion=self.completion, rule=self.rule.to_json())
        return out


@dataclass(frozen=True, slots=True)
class ContractCatalog:
    catalog_id: str
    planner_claim: str
    items: tuple[ContractItem, ...]
    version: int = 1

    def to_json(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "catalog_id": self.catalog_id,
            "planner_claim": self.planner_claim,
            "items": [item.to_json() for item in self.items],
        }

    def canonical_text(self) -> str:
        """Canonical JSON of the normalized catalog; its SHA-256 is the catalog digest."""
        return canonical(self.to_json())

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.canonical_text().encode()).hexdigest()

    @property
    def attempt(self) -> str:
        return contract_catalog_attempt(self.sha256)

    def settlement_rules(self):
        """The two auto-declared receipt rules, bound to this catalog's digest."""
        return contract_rules(self.sha256)


def _obj(value: Any, where: str, *, required: Iterable[str] = (), optional: Iterable[str] = ()):
    if not isinstance(value, dict):
        raise ContractCatalogError(f"{where}: must be an object")
    verdictish = sorted(
        k for k in value if isinstance(k, str) and k.strip().lower() in _VERDICT_KEYS
    )
    if verdictish:
        raise ContractCatalogError(
            f"{where}.{verdictish[0]}: verdict and note fields are not catalog input; "
            "the host assigns verdicts"
        )
    allowed = set(required) | set(optional)
    unknown = sorted(str(k) for k in value if k not in allowed)
    if unknown:
        raise ContractCatalogError(f"{where}.{unknown[0][:64]}: unknown field")
    missing = sorted(k for k in required if k not in value)
    if missing:
        raise ContractCatalogError(f"{where}.{missing[0]}: required")
    return value


def _choice(value: Any, options: Sequence[str], where: str) -> str:
    if type(value) is not str or value not in options:
        raise ContractCatalogError(f"{where}: must be one of {', '.join(options)}")
    return value


def _statuses(value: Any, where: str) -> tuple[int, ...]:
    if (
        not isinstance(value, list) or not value or len(value) > 32
        or any(type(s) is not int or not 100 <= s <= 599 for s in value)
    ):
        raise ContractCatalogError(f"{where}: must be a nonempty list of HTTP status integers")
    if len(set(value)) != len(value):
        raise ContractCatalogError(f"{where}: duplicate status")
    return tuple(sorted(value))


def _pointer_list(value: Any, where: str, *, wildcard: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or len(value) > 256:
        raise ContractCatalogError(f"{where}: must be a nonempty list of pointers")
    out = []
    for index, item in enumerate(value):
        if wildcard:
            out.append(_wildcard_pointer(item, f"{where}[{index}]"))
        else:
            _plain_tokens(item, f"{where}[{index}]")
            out.append(item)
    if len(set(out)) != len(out):
        raise ContractCatalogError(f"{where}: duplicate pointer")
    return tuple(sorted(out))


def _predicate(value: Any, where: str) -> Predicate:
    _obj(value, where, optional=_PREDICATE_KEYS)
    if not value:
        raise ContractCatalogError(f"{where}: must state at least one condition")
    pred = Predicate(
        status=_statuses(value["status"], f"{where}.status") if "status" in value else (),
        response_has=(
            _pointer_list(value["response_has"], f"{where}.response_has")
            if "response_has" in value else ()
        ),
        response_lacks=(
            _pointer_list(value["response_lacks"], f"{where}.response_lacks")
            if "response_lacks" in value else ()
        ),
    )
    if set(pred.response_has) & set(pred.response_lacks):
        raise ContractCatalogError(f"{where}: a pointer cannot be both required and absent")
    return pred


def _may_overlap(left: Predicate, right: Predicate) -> bool:
    """Whether one response could satisfy both predicates (contradictory expectations)."""
    if left.status and right.status and not set(left.status) & set(right.status):
        return False
    if set(left.response_has) & set(right.response_lacks):
        return False
    return not set(right.response_has) & set(left.response_lacks)


_SENSITIVE_FIELDS = {
    "pan": {"pan", "cardnumber", "primaryaccountnumber"},
    "cvc": {"cvc", "cvv", "cardsecuritycode"},
    "phone": {"holderphone", "customerphone", "mobilephone", "phonenumber"},
    "account": {"accountnumber", "accountno", "bankaccountnumber", "primaryaccountnumber"},
}


def _passive_rule(value: dict, where: str) -> ContractRule:
    kind = value["kind"]
    fields = {
        "sensitive_value": ("pointer", "value_class"),
        "debug_disclosure": ("pointer",),
        "cors_credentials": ("allowed_origins",),
        "cookie_attributes": ("cookie_name", "required_attributes"),
        "directory_listing": (),
        "identifier_sequence": ("pointer",),
    }
    optional = {"sensitive_value": ("pass_when",), "debug_disclosure": ("pass_when", "marker")}
    _obj(
        value,
        where,
        required=("kind", "status", "stimulus", *fields[kind]),
        optional=optional.get(kind, ()),
    )
    config = dict(kind=kind, status=_statuses(value["status"], where + ".status"))
    stimulus = _obj(
        value["stimulus"], where + ".stimulus", required=("location",), optional=("name", "value")
    )
    location = _choice(stimulus["location"], ("baseline", "header", "query"), where)
    if location == "baseline":
        _obj(stimulus, where + ".stimulus", required=("location",))
    else:
        name, marker = stimulus.get("name"), stimulus.get("value")
        if (
            not isinstance(name, str)
            or not _HEADER_NAME_RE.fullmatch(name.lower())
            or is_sensitive_name(name)
            or not isinstance(marker, str)
            or not re.fullmatch(r"[a-zA-Z0-9._-]{1,80}", marker)
        ):
            raise ContractCatalogError(f"{where}.stimulus: expected a non-secret selector")
        config["stimulus"] = (location, name.lower() if location == "header" else name, marker)
    if "pointer" in value:
        _plain_tokens(value["pointer"], where + ".pointer")
        config["pointer"] = value["pointer"]
    if "pass_when" in value:
        guard = _predicate(value["pass_when"], where + ".pass_when")
        if not guard.response_has or value["pointer"] not in guard.response_lacks:
            raise ContractCatalogError(
                f"{where}.pass_when: require response shape and field omission"
            )
        config["pass_when"] = guard
    if kind == "sensitive_value":
        config["value_class"] = _choice(value["value_class"], tuple(_SENSITIVE_FIELDS), where)
    if kind == "debug_disclosure":
        config["marker"] = _choice(
            value.get("marker", "stack_trace"),
            ("stack_trace", "server_version", "internal_path"),
            where,
        )
    if kind == "cors_credentials":
        origins = value["allowed_origins"]
        if (
            not isinstance(origins, list)
            or len(origins) > 64
            or any(type(o) is not str or not _ORIGIN_RE.fullmatch(o) for o in origins)
            or len(set(origins)) != len(origins)
        ):
            raise ContractCatalogError(
                f"{where}.allowed_origins: expected distinct literal origins"
            )
        config["allowed"] = tuple(sorted(origins))
    if kind == "cookie_attributes":
        name, attrs = value["cookie_name"], value["required_attributes"]
        if (
            type(name) is not str
            or not re.fullmatch(r"[\w.-]{1,128}", name, flags=re.ASCII)
            or not isinstance(attrs, list)
            or not attrs
            or any(
                a not in ("secure", "httponly", "samesite=strict", "samesite=lax") for a in attrs
            )
            or len(set(attrs)) != len(attrs)
            or {"samesite=strict", "samesite=lax"} <= set(attrs)
        ):
            raise ContractCatalogError(f"{where}: invalid cookie attribute policy")
        config.update(cookie_name=name, present=tuple(sorted(attrs)))
    return ContractRule(**config)


def _rule(value: Any, where: str, *, transport: str) -> ContractRule:
    if not isinstance(value, dict):
        raise ContractCatalogError(f"{where}: must be an object")
    kind = _choice(value.get("kind"), RULE_KINDS, f"{where}.kind")
    if transport == "none" and kind != "manual":
        raise ContractCatalogError(f"{where}.kind: an item without HTTP transport must be manual")
    if kind == "manual":
        _obj(value, where, required=("kind",))
        return ContractRule(kind=kind)
    if kind in PASSIVE_KINDS:
        return _passive_rule(value, where)
    if kind == "status":
        # PASS needs an explicitly declared positive condition: a fail-only rule would pass every
        # unlisted response (a 503 is not evidence that the contract holds).
        _obj(value, where, required=("kind", "pass_when"), optional=("fail_when",))
        pass_when = _predicate(value["pass_when"], f"{where}.pass_when")
        fail_when = (
            _predicate(value["fail_when"], f"{where}.fail_when") if "fail_when" in value else None
        )
        if fail_when is not None and _may_overlap(pass_when, fail_when):
            raise ContractCatalogError(
                f"{where}: pass_when and fail_when can match the same response (contradictory)"
            )
        return ContractRule(kind=kind, pass_when=pass_when, fail_when=fail_when)
    if kind == "key_omission_status":
        _obj(value, where, required=("kind", "omit", "accepted", "pass_when", "fail_when"))
        omit = value["omit"]
        _plain_tokens(omit, f"{where}.omit")
        accepted = _predicate(value["accepted"], f"{where}.accepted")
        pass_when = _predicate(value["pass_when"], f"{where}.pass_when")
        fail_when = _predicate(value["fail_when"], f"{where}.fail_when")
        if _may_overlap(pass_when, fail_when):
            raise ContractCatalogError(
                f"{where}: pass_when and fail_when can match the same response (contradictory)"
            )
        if _may_overlap(accepted, pass_when):
            # Over status and marker conditions together: if one response could be both
            # "accepted" and "not accepted", a PASS would contradict the evidence.
            raise ContractCatalogError(
                f"{where}: accepted and pass_when can match the same response (contradictory)"
            )
        return ContractRule(
            kind=kind, omit=omit, accepted=accepted, pass_when=pass_when, fail_when=fail_when,
        )
    if kind == "response_fields":
        _obj(value, where, required=("kind", "status", "allowed"))
        return ContractRule(
            kind=kind,
            status=_statuses(value["status"], f"{where}.status"),
            allowed=_pointer_list(value["allowed"], f"{where}.allowed", wildcard=True),
        )
    _obj(value, where, required=("kind", "status"), optional=("present", "equals"))
    present: tuple[str, ...] = ()
    equals: dict[str, tuple[str, ...]] = {}
    if "present" in value:
        raw = value["present"]
        if not isinstance(raw, list) or not raw or len(raw) > 64:
            raise ContractCatalogError(f"{where}.present: must be a nonempty list of header names")
        for index, name in enumerate(raw):
            if type(name) is not str or not _HEADER_NAME_RE.fullmatch(name):
                raise ContractCatalogError(f"{where}.present[{index}]: lowercase header name")
        if len(set(raw)) != len(raw):
            raise ContractCatalogError(f"{where}.present: duplicate header")
        present = tuple(sorted(raw))
    if "equals" in value:
        raw = value["equals"]
        if not isinstance(raw, dict) or not raw or len(raw) > 64:
            raise ContractCatalogError(f"{where}.equals: must be a nonempty object")
        for name, values in raw.items():
            if not _HEADER_NAME_RE.fullmatch(name):
                raise ContractCatalogError(f"{where}.equals: lowercase header names only")
            if is_sensitive_name(name) or name in ("set-cookie", "cookie"):
                raise ContractCatalogError(
                    f"{where}.equals.{name}: values of this header are masked when persisted"
                )
            if (
                not isinstance(values, list) or not values or len(values) > 16
                or any(type(v) is not str or not v or len(v) > 256 or v != v.strip()
                       for v in values)
                or len(set(values)) != len(values)
            ):
                raise ContractCatalogError(
                    f"{where}.equals.{name}: must be a nonempty list of distinct trimmed strings"
                )
            equals[name] = tuple(sorted(values))
    equals = dict(sorted(equals.items()))  # the canonical order is the evaluation order
    if not present and not equals:
        raise ContractCatalogError(f"{where}: needs present, equals or both")
    return ContractRule(
        kind="response_headers", status=_statuses(value["status"], f"{where}.status"),
        present=present, equals=equals,
    )


def _item(value: Any, where: str) -> ContractItem:
    _obj(value, where, required=("id", "basis", "completion", "rule"), optional=_ITEM_KEYS)
    item_id = value["id"]
    if type(item_id) is not str or not ITEM_ID_RE.fullmatch(item_id):
        raise ContractCatalogError(f"{where}.id: must match [A-Za-z0-9][A-Za-z0-9._-]{{0,63}}")
    title = value.get("title", "")
    if type(title) is not str or len(title) > 200 or any(ord(c) < 32 for c in title):
        raise ContractCatalogError(f"{where}.title: must be a single-line string of 200 chars")
    transport = _choice(value.get("transport", "http"), TRANSPORTS, f"{where}.transport")
    basis = _choice(value["basis"], BASES, f"{where}.basis")
    completion = _choice(value["completion"], COMPLETIONS, f"{where}.completion")
    if transport == "none":
        stray = sorted(k for k in ("origin", "method", "route", "caller") if k in value)
        if stray:
            raise ContractCatalogError(f"{where}.{stray[0]}: not allowed with transport none")
        rule = _rule(value["rule"], f"{where}.rule", transport=transport)
        return ContractItem(item_id, title, "none", "", "", "", "", basis, completion, rule)
    for key in ("origin", "method", "route", "caller"):
        if key not in value:
            raise ContractCatalogError(f"{where}.{key}: required")
    origin = value["origin"]
    if type(origin) is not str or not _ORIGIN_RE.fullmatch(origin):
        raise ContractCatalogError(
            f"{where}.origin: must be a lowercase scheme://host[:port] origin without a path"
        )
    method = _choice(value["method"], METHODS, f"{where}.method")
    route = _validate_route(value["route"], f"{where}.route")
    caller = _choice(value["caller"], CALLERS, f"{where}.caller")
    rule = _rule(value["rule"], f"{where}.rule", transport=transport)
    return ContractItem(
        item_id, title, "http", origin, method, route, caller, basis, completion, rule
    )


def parse_catalog(value: Any, where: str = "$.contract_checks") -> ContractCatalog:
    """Validate a new v1/v2 declaration, naming the offending path."""
    return _parse_catalog(value, where, archived_text=None)


def _parse_catalog(value: Any, where: str, *, archived_text: str | None) -> ContractCatalog:
    _obj(value, where, required=("version", "catalog_id", "items"), optional=("planner_claim",))
    if type(value["version"]) is not int or value["version"] not in (1, CATALOG_VERSION):
        raise ContractCatalogError(f"{where}.version: must be 1 or {CATALOG_VERSION}")
    catalog_id = value["catalog_id"]
    if type(catalog_id) is not str or not _CATALOG_ID_RE.fullmatch(catalog_id):
        raise ContractCatalogError(
            f"{where}.catalog_id: must match [A-Za-z0-9][A-Za-z0-9._-]{{0,63}}"
        )
    planner_claim = _choice(
        value.get("planner_claim", "binding"), PLANNER_CLAIMS, f"{where}.planner_claim"
    )
    raw_items = value["items"]
    if not isinstance(raw_items, list) or not raw_items or len(raw_items) > MAX_ITEMS:
        raise ContractCatalogError(f"{where}.items: must be a list of 1 to {MAX_ITEMS} items")
    items = tuple(_item(raw, f"{where}.items[{index}]") for index, raw in enumerate(raw_items))
    if value["version"] == 1 and any(i.rule.kind in PASSIVE_KINDS for i in items):
        raise ContractCatalogError(f"{where}.version: passive rules require version 2")
    catalog = ContractCatalog(catalog_id=catalog_id, planner_claim=planner_claim, items=items,
                              version=value["version"])
    # Existing v2 archives contain the exact normalized text. Preserve their completion
    # condition and receipt bytes. Manual + decided has never been valid in either version.
    archived_v2 = (catalog.version == 2 and archived_text is not None
                   and archived_text == catalog.canonical_text())
    seen: set[str] = set()
    for index, item in enumerate(items):
        kind = item.rule.kind
        if (kind in _REVIEW_ONLY and item.completion == "decided"
                and not (archived_v2 and kind == "identifier_sequence")):
            raise ContractCatalogError(
                f"{where}.items[{index}].completion: {kind} cannot decide PASS or FAIL; "
                "use performed"
            )
        if item.id in seen:
            raise ContractCatalogError(f"{where}.items[{index}].id: duplicate item id")
        seen.add(item.id)
    return catalog


def load_catalog_text(text: str, where: str = "$.contract_checks") -> ContractCatalog:
    """Read JSON, including exact canonical catalogs pinned by earlier v2 evaluators."""
    try:
        value = json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        raise ContractCatalogError(f"{where}: invalid JSON: {exc}") from None
    return _parse_catalog(value, where, archived_text=text)


# --------------------------------------------------------------------------- samples


def _unique_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _reject_constant(name):
    raise ValueError(f"non-finite number {name}")


@dataclass(frozen=True, slots=True)
class ContractSample:
    """One durable traffic row normalized for grading.

    `capture_facts` is reserved for Phase 2 trusted capture-time facts. In Phase 1 it is always
    None, meaning unknown; no v1 rule reads it, and a v1 receipt never reinterprets it."""

    seq: int
    run_id: str
    intent_id: str
    worker_run_id: str
    transaction_id: str
    source: str
    record: Mapping[str, Any]
    capture_facts: Mapping[str, Any] | None = None
    input_basis: str = INPUT_BASIS

    def __post_init__(self) -> None:
        object.__setattr__(self, "record", freeze_mapping(self.record))
        if self.capture_facts is not None:
            object.__setattr__(self, "capture_facts", freeze_mapping(self.capture_facts))

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> ContractSample:
        record = row.get("record")
        if not isinstance(record, Mapping):
            record = {}
        return cls(
            seq=int(row.get("seq", 0)),
            run_id=str(row.get("run_id", "")),
            intent_id=str(row.get("intent_id", "")),
            worker_run_id=str(row.get("worker_run_id", "")),
            transaction_id=str(row.get("transaction_id", "")),
            source=str(row.get("source", "")),
            record=record,
        )

    @property
    def record_sha256(self) -> str:
        return public_record_digest(dict(self.record))

    @property
    def request(self) -> Mapping[str, Any]:
        value = self.record.get("request")
        return value if isinstance(value, Mapping) else {}

    @property
    def response(self) -> Mapping[str, Any] | None:
        value = self.record.get("response")
        return value if isinstance(value, Mapping) else None

    @property
    def execution(self) -> Mapping[str, Any]:
        value = self.record.get("execution")
        return value if isinstance(value, Mapping) else {}

    @property
    def status(self) -> int | None:
        response = self.response
        status = response.get("status") if response is not None else None
        return status if type(status) is int else None


_TRANSPORT_HEADERS = frozenset({
    "host", "content-length", "transfer-encoding", "connection",
    "proxy-connection", "keep-alive", "te", "trailer", "upgrade",
})
_CORRELATION_HEADERS = frozenset({
    "x-harness-run-id", "x-harness-intent-id", "x-harness-worker-run-id",
    "x-harness-transaction-id", "x-harness-call-id", "x-harness-binding-ticket",
})


def prepared_request_digest(
    method: str, url: str, headers: Iterable[tuple[str, str]], body: bytes
) -> str:
    """Re-implementation of `bola_post_gate.prepared_request_digest` (parity-tested)."""
    material = [
        (name.lower(), value)
        for name, value in headers
        if name.lower() not in _TRANSPORT_HEADERS
        and name.lower() not in _CORRELATION_HEADERS
        and not name.lower().startswith("x-base-harness-")
    ]
    serialized = json.dumps(
        [method.upper(), url, sorted(material), hashlib.sha256(body).hexdigest()],
        ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def _header_pairs(section: Mapping[str, Any]) -> list[tuple[str, str]] | None:
    headers = section.get("headers")
    if not isinstance(headers, (list, tuple)):
        return None
    pairs = []
    for header in headers:
        if (
            not isinstance(header, Mapping)
            or type(header.get("name")) is not str or type(header.get("value")) is not str
        ):
            return None
        pairs.append((header["name"], header["value"]))
    return pairs


def wire_exact(sample: ContractSample) -> bool:
    """The persisted request equals the prepared request byte for byte.

    True only when `execution.prepared_request_sha256` (computed before masking) equals the
    digest recomputed from the persisted method, URL, headers and complete body. Any masking,
    re-serialization, URL normalization or truncation changes the recomputed digest."""
    claimed = sample.execution.get("prepared_request_sha256")
    request = sample.request
    if type(claimed) is not str or not re.fullmatch(r"[0-9a-f]{64}", claimed):
        return False
    method, url = request.get("method"), request.get("url")
    headers = _header_pairs(request)
    body = request.get("body")
    if type(method) is not str or type(url) is not str or headers is None:
        return False
    if not isinstance(body, Mapping) or body.get("truncated") is not False:
        return False
    if body.get("state") == "not_applicable" and body.get("text", "") == "":
        data = b""
    elif body.get("state") == "captured" and type(body.get("text")) is str:
        data = body["text"].encode("utf-8")
    else:
        return False
    return prepared_request_digest(method, url, headers, data) == claimed


def caller_class(sample: ContractSample) -> str:
    """`anonymous`, `authenticated` or `unclassified`, from the persisted request only."""
    request = sample.request
    if isinstance(request.get("context_ref"), str) and request.get("context_ref"):
        return "authenticated"
    if "context_ref" in request or "auth_context_id" in request:
        return "unclassified"
    headers = _header_pairs(request)
    if headers is None or any(is_sensitive_name(name) for name, _ in headers):
        return "unclassified"
    url = request.get("url")
    if type(url) is not str or MASK in url:
        return "unclassified"
    query = request.get("query")
    if query is not None and MASK in json.dumps(query, ensure_ascii=False):
        return "unclassified"
    return "anonymous"


def response_complete(sample: ContractSample) -> bool:
    """Parity with `api_checks._status`: a status, no error, no timeout, no redirect."""
    execution = sample.execution
    return (
        sample.status is not None
        and not execution.get("error")
        and not execution.get("timeout")
        and not execution.get("redirects")
    )


def _content_type(section: Mapping[str, Any]) -> list[str]:
    return [
        value.split(";", 1)[0].strip().lower()
        for name, value in (_header_pairs(section) or [])
        if name.lower() == "content-type"
    ]


_EMPTY = object()


def _json_body(section: Mapping[str, Any] | None) -> tuple[Any, str]:
    """(document, "") or (None, exclusion reason). An empty body returns `_EMPTY`."""
    if section is None:
        return None, "body_unreadable"
    body = section.get("body")
    if not isinstance(body, Mapping) or body.get("state") != "captured":
        return None, "body_unreadable"
    if body.get("truncated") is not False:
        return None, "body_truncated"
    text = body.get("text")
    if type(text) is not str:
        return None, "body_unreadable"
    if "�" in text:
        return None, "body_replacement_char"
    if text == "":
        return _EMPTY, ""
    if _content_type(section) != ["application/json"]:
        return None, "body_not_json"
    try:
        return load_json_exact(text), ""
    except (ValueError, RecursionError):
        return None, "body_unreadable"


# Decimal exponents beyond this are refused as inconclusive rather than rounded or overflowed.
_MAX_DECIMAL_EXPONENT = 999_999


def _exact_decimal(text: str) -> Decimal:
    try:
        value = Decimal(text)
    except (InvalidOperation, ValueError, OverflowError):
        raise ValueError("unrepresentable number") from None
    if not value.is_finite() or abs(value.adjusted()) > _MAX_DECIMAL_EXPONENT:
        raise ValueError("unrepresentable number")
    return value


def load_json_exact(text: str) -> Any:
    """JSON with exact numbers: fractions and exponents as `Decimal`, never rounded to `float`.

    Duplicate keys, `NaN`/`Infinity` and unrepresentable exponents raise `ValueError` (the
    caller treats the body as unreadable, so the outcome is inconclusive)."""
    return json.loads(
        text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant,
        parse_float=_exact_decimal,
    )


def _check(pred: Predicate, sample: ContractSample) -> tuple[bool | None, str]:
    """(True | False | None, exclusion) of one predicate on one response."""
    status = sample.status
    if pred.status and status not in pred.status:
        return False, ""
    if not pred.needs_body:
        return True, ""
    document, reason = _json_body(sample.response)
    if reason:
        return None, reason
    if document is _EMPTY:
        if pred.response_has:
            return False, ""
        return True, ""  # the lock's exception: an empty complete body lacks every pointer
    if not isinstance(document, (dict, list)):
        return None, "body_not_json"
    if pred.response_lacks and not isinstance(document, dict):
        # Absence is only a claim about an object response; an array root cannot satisfy it.
        return None, "response_not_object"
    for pointer in pred.response_has:
        if not _resolve(document, _plain_tokens(pointer, "pointer"))[0]:
            return False, ""
    for pointer in pred.response_lacks:
        if _resolve(document, _plain_tokens(pointer, "pointer"))[0]:
            return False, ""
    return True, ""


def typed_equal(left: Any, right: Any) -> bool:
    """Strict JSON equality over exactly parsed values.

    A boolean never equals an integer, an integer never equals a decimal, and two decimals are
    equal only with the same sign, digits and exponent (`1.0` is not `1.00`)."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(typed_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(
            typed_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    if isinstance(left, Decimal):
        return left.is_finite() and right.is_finite() and left.as_tuple() == right.as_tuple()
    if isinstance(left, float):
        return False  # never produced by the exact loader; refuse rather than round
    return left == right


def _without(document: Any, tokens: Sequence[str]) -> tuple[bool, Any]:
    """(ok, copy of document without the object member at tokens)."""
    stripped = copy.deepcopy(document)
    found, parent = _resolve(stripped, tokens[:-1])
    if not found or not isinstance(parent, dict) or tokens[-1] not in parent:
        return False, None
    del parent[tokens[-1]]
    return True, stripped


def _identity_headers(sample: ContractSample) -> list[tuple[str, str]]:
    return sorted(
        (name.lower(), value)
        for name, value in (_header_pairs(sample.request) or [])
        if name.lower() not in _TRANSPORT_HEADERS and name.lower() not in _CORRELATION_HEADERS
    )


# --------------------------------------------------------------------------- evaluation


@dataclass(frozen=True, slots=True)
class SampleRow:
    role: str
    sample: ContractSample
    exclusion: str = ""
    # `pass`, `fail` or `unmatched` for a graded `sample`/`altered` row; empty otherwise.
    outcome: str = ""
    # Key-omission pairs: the baseline this altered request was paired with (its witness).
    partner: ContractSample | None = None


def _key(sample: ContractSample) -> tuple[int, str, str]:
    return sample.seq, sample.worker_run_id, sample.transaction_id


def _sent_at(sample: ContractSample) -> datetime | None:
    """The recorded send time (`execution.sent_at`, timezone-aware), or None when unknown."""
    execution = sample.record.get("execution")
    value = execution.get("sent_at") if isinstance(execution, Mapping) else None
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else None


def _send_order(
    altered: ContractSample, baselines: Sequence[ContractSample],
) -> tuple[str, ContractSample]:
    """("after" | "before" | "unknown", witness baseline) from recorded send times.

    "after": some paired baseline was sent strictly earlier (the witness is the latest such
    baseline); "before": every paired baseline was sent strictly later; otherwise unknown. The
    store's append order is not a send order and is never used here."""
    sent = _sent_at(altered)
    times = [(_sent_at(base), base) for base in baselines]
    if sent is not None:
        earlier = [(t, b) for t, b in times if t is not None and t < sent]
        if earlier:
            return "after", max(earlier, key=lambda pair: (pair[0], _key(pair[1])))[1]
        if all(t is not None and t > sent for t, _ in times):
            return "before", baselines[0]
    return "unknown", baselines[0]


@dataclass(frozen=True, slots=True)
class ItemResult:
    item: ContractItem
    verdict: str
    reason: str
    closed: bool
    eligible: int
    violating: int
    excluded: Mapping[str, int]
    # Every observation, deciding witness(es) first; `witnesses` counts that mandatory prefix.
    samples: tuple[SampleRow, ...]
    performed: bool
    witnesses: int = 0
    # Key omission only: (baseline, altered) pairings of the graded altered requests, and
    # whether every graded altered request had a paired baseline sent before it ("1"/"0").
    pairs: int = 0
    chronology: str = ""
    # Key omission only: failing altered requests whose response also met "accepted", and those
    # for which that could not be decided (e.g. an unreadable body).
    accepted_violations: int = 0
    accepted_unknown: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "excluded", freeze_mapping(self.excluded))

    @property
    def excluded_total(self) -> int:
        return sum(self.excluded.values())

    def excluded_text(self) -> str:
        return " ".join(f"{name}:{count}" for name, count in sorted(self.excluded.items()))

    def claim(self) -> str:
        """Report wording, scoped to the persisted representation the verdict was read from."""
        kind = self.item.rule.kind
        scope = "In the persisted (masked) traffic records of this run"
        if self.verdict == "REVIEW":
            if kind == "manual":
                return f"REVIEW (manual; route sampled {self.eligible} times)"
            return f"REVIEW ({self.reason})"
        if kind == "key_omission_status":
            omitted = self.item.rule.omit
            order = {
                "1": "every graded altered request was sent after at least one of its paired "
                     "baselines",
                "0": "at least one graded altered request was sent before all of its paired "
                     "baselines",
            }.get(self.chronology, "unknown for at least one pair (no comparable sent_at)")
            caveat = (
                f" Send order (recorded execution.sent_at): {order}; one-time server state "
                "(such as a consumed token) can differ between the two requests."
            )
            if self.verdict == "PASS":
                return (
                    f"{scope}, every graded request that differed from an accepted request only "
                    f"by the absence of {omitted} was not accepted ({self.eligible} altered "
                    f"request(s), {self.pairs} baseline pairing(s))." + caveat
                )
            prefix = (
                f"{scope}, {self.violating} of {self.eligible} altered request(s) that differed "
                f"from an accepted request only by the absence of {omitted}"
            )
            if self.accepted_unknown:
                return (
                    f"{prefix} met the declared failure condition "
                    f"({describe_predicate(self.item.rule.fail_when)}); for "
                    f"{self.accepted_unknown} of them it is unknown whether the accepted "
                    f"condition ({describe_predicate(self.item.rule.accepted)}) also held."
                    + caveat
                )
            if self.accepted_violations == self.violating:
                return (
                    f"{prefix} were accepted ({describe_predicate(self.item.rule.accepted)})."
                    + caveat
                )
            return (
                f"{prefix} met the declared failure condition "
                f"({describe_predicate(self.item.rule.fail_when)}); "
                f"{self.accepted_violations} of them also met the accepted condition "
                f"({describe_predicate(self.item.rule.accepted)})." + caveat
            )
        if self.verdict == "PASS":
            return f"{scope}, every eligible response met the declared condition ({self.eligible})."
        return f"{scope}, {self.violating} eligible response(s) met the declared violation."


class ContractReceiptTooLarge(ValueError):
    """The deciding witnesses alone exceed the samples receipt byte budget."""


def _sample_cells(item_id: str, row: SampleRow) -> list[str]:
    return [
        item_id, row.role, row.sample.worker_run_id, row.sample.transaction_id,
        "" if row.sample.status is None else str(row.sample.status),
        row.sample.record_sha256, row.outcome, row.exclusion, INPUT_BASIS,
    ]


def _line_bytes(cells: Sequence[str]) -> int:
    out = io.StringIO()
    csv.writer(out).writerow(cells)
    return len(out.getvalue().encode())


@dataclass(frozen=True, slots=True)
class ContractEvaluation:
    catalog: ContractCatalog
    run_id: str
    items: tuple[ItemResult, ...]
    # Highest traffic sequence number the evaluation read; replay reads exactly up to it.
    high_water: int = 0

    @property
    def input_basis(self) -> str:
        return INPUT_BASIS

    def listed(self) -> tuple[tuple[SampleRow, ...], ...]:
        """Rows written to the samples receipt, per item.

        Each item's deciding witnesses always come first; the remaining observations are added
        round-robin across items up to `MAX_LISTED_SAMPLES` per item while the whole receipt
        stays within `CONTRACT_SAMPLES_MAX_BYTES`. Counts in the ledger cover every observation."""
        budget = CONTRACT_SAMPLES_MAX_BYTES - _line_bytes(CONTRACT_SAMPLES_COLUMNS)
        chosen: list[list[SampleRow]] = []
        used = 0
        for result in self.items:
            rows = list(result.samples[:result.witnesses])
            used += sum(_line_bytes(_sample_cells(result.item.id, row)) for row in rows)
            chosen.append(rows)
        if used > budget:
            raise ContractReceiptTooLarge("contract witnesses exceed the samples receipt budget")
        full: set[int] = set()
        for position in range(MAX_LISTED_SAMPLES):
            for index, result in enumerate(self.items):
                candidate = result.witnesses + position
                if (
                    index in full or candidate >= len(result.samples)
                    or len(chosen[index]) >= MAX_LISTED_SAMPLES
                ):
                    continue
                row = result.samples[candidate]
                size = _line_bytes(_sample_cells(result.item.id, row))
                if used + size > budget:
                    full.add(index)  # keep each item's listed rows a prefix of its order
                    continue
                chosen[index].append(row)
                used += size
        return tuple(tuple(rows) for rows in chosen)

    def ledger_rows(self) -> list[list[str]]:
        return [
            [
                r.item.id, r.verdict, r.reason, "1" if r.closed else "0", str(r.eligible),
                str(r.pairs), str(r.violating), str(r.excluded_total), r.excluded_text(),
                r.chronology, str(self.high_water), INPUT_BASIS,
            ]
            for r in self.items
        ]

    def sample_rows(self) -> list[list[str]]:
        return [
            _sample_cells(result.item.id, row)
            for result, rows in zip(self.items, self.listed(), strict=True)
            for row in rows
        ]

    def receipts(self) -> dict[str, list[list[str]]]:
        return {
            CONTRACT_LEDGER_ARTIFACT: self.ledger_rows(),
            CONTRACT_SAMPLES_ARTIFACT: self.sample_rows(),
        }

    def unfinished(self) -> tuple[str, ...]:
        return tuple(sorted(f"contract:{r.item.id}" for r in self.items if not r.closed))

    def summary(self) -> dict[str, int]:
        verdicts = Counter(r.verdict for r in self.items)
        sampled = sum(1 for r in self.items if r.performed)
        return {
            "total": len(self.items),
            "pass": verdicts["PASS"],
            "fail": verdicts["FAIL"],
            "review": verdicts["REVIEW"],
            "sampled": sampled,
            "untested": len(self.items) - sampled,
            "closed": sum(1 for r in self.items if r.closed),
        }

    def public(self) -> dict[str, Any]:
        """Report payload. Kept apart from vulnerability findings and their tallies."""
        return {
            "catalog_id": self.catalog.catalog_id,
            "catalog_sha256": self.catalog.sha256,
            "planner_claim": self.catalog.planner_claim,
            "evaluator": (EVALUATOR_VERSION if self.catalog.version == 1
                          else "contract-evaluator-v2"),
            "input_basis": INPUT_BASIS,
            "traffic_hwm": self.high_water,
            "item_count": len(self.items),
            "summary": self.summary(),
            "items": [
                {
                    "id": r.item.id,
                    "title": r.item.title,
                    "kind": r.item.rule.kind,
                    "basis": r.item.basis,
                    "completion": r.item.completion,
                    "verdict": r.verdict,
                    "reason": r.reason,
                    "closed": r.closed,
                    "eligible": r.eligible,
                    "pairs": r.pairs,
                    "altered_after_baseline": {
                        "": None, "1": True, "0": False,
                    }.get(r.chronology, "unknown"),
                    "violating": r.violating,
                    "excluded": dict(sorted(r.excluded.items())),
                    "claim": r.claim(),
                    "citations": [
                        {
                            "worker_run_id": row.sample.worker_run_id,
                            "transaction_id": row.sample.transaction_id,
                            "record_sha256": row.sample.record_sha256,
                            "role": row.role,
                            "outcome": row.outcome,
                        }
                        for row in rows if row.role != "excluded"
                    ],
                }
                for r, rows in zip(self.items, self.listed(), strict=True)
            ],
        }


def _in_scope(item: ContractItem, sample: ContractSample) -> bool:
    request = sample.request
    method, url = request.get("method"), request.get("url")
    if type(method) is not str or type(url) is not str or method.upper() != item.method:
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if f"{parts.scheme.lower()}://{parts.netloc.lower()}" != item.origin:
        return False
    return route_matches(item.route, parts.path) or (
        MASK in parts.path and route_matches(item.route, parts.path.replace(MASK, "x"))
    )


def _population(item: ContractItem, samples: Sequence[ContractSample]):
    """(graded samples, excluded rows) after the scope, source, caller and response filters.

    A same-scope observation that is not a tool record, has a masked URL or no complete
    response is an unresolved attempt and blocks PASS; only an out-of-scope caller is a plain
    exclusion."""
    graded, excluded = [], []
    for sample in samples:
        if not _in_scope(item, sample):
            continue
        reason = ""
        # A masked URL hides the caller, so it stays unresolved. Otherwise a known out-of-scope
        # caller is a plain exclusion whatever recorded it: it is decided before the source, so
        # an authenticated proxy row never blocks an anonymous-only item.
        # A record whose caller cannot be classified (e.g. a masked Authorization header without
        # a context reference) is only excluded as a mismatch when it is a tool record; from
        # another source it stays an unresolved, blocking observation.
        caller = caller_class(sample) if item.caller != "any" else item.caller
        if MASK in str(sample.request.get("url", "")):
            reason = "url_masked"
        elif caller != item.caller and not (
            sample.source != "tool" and caller == "unclassified"
        ):
            reason = "caller_mismatch"
        elif sample.source != "tool":
            reason = "source_not_tool"
        elif not response_complete(sample):
            reason = "response_incomplete"
        if reason:
            excluded.append(SampleRow("excluded", sample, reason))
        else:
            graded.append(sample)
    return graded, excluded


_ROW_PRIORITY = {"fail": 0, "pass": 1, "unmatched": 1, "manual": 1, "": 1}


def _finish(
    item: ContractItem, verdict: str, reason: str, eligible: int, violating: int,
    rows: list[SampleRow], performed: bool, *, pairs: int = 0, chronology: str = "",
    accepted_violations: int = 0, accepted_unknown: int = 0,
) -> ItemResult:
    excluded = Counter(row.exclusion for row in rows if row.role == "excluded")
    closed = performed if item.completion == "performed" else verdict in ("PASS", "FAIL")

    def order(row: SampleRow):
        if row.role == "excluded":
            rank = 3 if row.exclusion in BLOCKING_EXCLUSIONS else 4
        elif row.role == "baseline":
            rank = 2
        else:
            rank = _ROW_PRIORITY[row.outcome]
        return (rank, *_key(row.sample), row.role)

    ordered = sorted(rows, key=order)
    target = None
    if verdict == "FAIL":
        target = next((row for row in ordered if row.outcome == "fail"), None)
    elif verdict == "PASS":
        target = next((row for row in ordered if row.outcome == "pass"), None)
    elif reason in BLOCKING_EXCLUSIONS:
        target = next((row for row in ordered if row.exclusion == reason), None)
    elif reason == "unmatched_response":
        target = next((row for row in ordered if row.outcome == "unmatched"), None)
    elif reason == "manual_review":
        target = next((row for row in ordered if row.role == "sample"), None)
    witnesses: list[SampleRow] = []
    if target is not None:
        witnesses.append(target)
        if target.partner is not None:
            witnesses.extend(
                row for row in ordered
                if row.role == "baseline" and row.sample is target.partner
            )
    rest = [row for row in ordered if all(row is not w for w in witnesses)]
    return ItemResult(
        item=item, verdict=verdict, reason=reason, closed=closed, eligible=eligible,
        violating=violating, excluded=dict(excluded), samples=(*witnesses, *rest),
        performed=performed, witnesses=len(witnesses), pairs=pairs, chronology=chronology,
        accepted_violations=accepted_violations, accepted_unknown=accepted_unknown,
    )


def _blocking(rows: Sequence[SampleRow]) -> str:
    reasons = sorted({row.exclusion for row in rows if row.exclusion in BLOCKING_EXCLUSIONS})
    return reasons[0] if reasons else ""


def _single(item: ContractItem, samples: Sequence[ContractSample]) -> ItemResult:
    graded, rows = _population(item, samples)
    rule = item.rule
    violating = passing = unmatched = eligible = 0
    for sample in graded:
        if rule.kind == "manual":
            eligible += 1
            rows.append(SampleRow("sample", sample, outcome="manual"))
            continue
        listed = rule.kind not in ("response_fields", "response_headers", *PASSIVE_KINDS)
        if not listed and sample.status not in rule.status:
            rows.append(SampleRow("excluded", sample, "unlisted_status"))
            continue
        outcome, exclusion = _grade_single(rule, sample)
        if exclusion:
            rows.append(SampleRow("excluded", sample, exclusion))
            continue
        eligible += 1
        label = {"fail": "fail", "pass": "pass"}.get(outcome, "unmatched")
        rows.append(SampleRow("sample", sample, outcome=label))
        if outcome == "fail":
            violating += 1
        elif outcome == "pass":
            passing += 1
        else:
            unmatched += 1
    if rule.kind == "manual":
        return _finish(
            item, "REVIEW", "manual_review" if eligible else "no_sample", eligible, 0, rows,
            performed=eligible > 0,
        )
    blocking = _blocking(rows)
    if violating:
        verdict, reason = "FAIL", "violating_sample"
    elif blocking:
        verdict, reason = "REVIEW", blocking
    elif not eligible:
        verdict, reason = "REVIEW", "no_sample"
    elif unmatched:
        verdict, reason = "REVIEW", "unmatched_response"
    else:
        verdict, reason = "PASS", "all_samples_pass"
    return _finish(item, verdict, reason, eligible, violating, rows, performed=eligible > 0)


def _values(section, name):
    return [v.strip() for k, v in (_header_pairs(section) or ()) if k.lower() == name]


def _stimulated(rule, sample):
    location, name, value = rule.stimulus
    if location == "baseline":
        return True
    if location == "header":
        return _values(sample.request, name) == [value]
    pairs = parse_qsl(urlsplit(sample.request["url"]).query, keep_blank_values=True)
    return [v for k, v in pairs if k == name] == [value]


def _unclear(value):
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    text = value.strip()
    return (
        not text
        or MASK in text
        or "*" in text
        or "•" in text
        or text.casefold() in ("null", "n/a", "none", "redacted", "unknown", "-")
        or bool(re.search(r"[xX]{2,}", text))
    )


def _sensitive(rule, value):
    key = _plain_tokens(rule.pointer, "pointer")[-1].replace("_", "").casefold()
    if key not in _SENSITIVE_FIELDS[rule.value_class]:
        return "neither"
    if _unclear(value) or type(value) not in (str, int):
        return "neither"
    digits = re.sub(r"[- ]", "", str(value))
    lengths = {"pan": (13, 19), "cvc": (3, 4), "phone": (9, 15), "account": (8, 20)}
    lo, hi = lengths[rule.value_class]
    if rule.value_class == "phone":
        digits = digits.removeprefix("+")
    if not re.fullmatch(r"[0-9]+", digits) or not lo <= len(digits) <= hi:
        return "neither"
    if rule.value_class == "pan":
        doubled = [int(n) * (2 if i % 2 else 1) for i, n in enumerate(reversed(digits))]
        if len(set(digits)) == 1 or sum(n - 9 if n > 9 else n for n in doubled) % 10:
            return "neither"
    return "fail"


class _DirectoryIndex(HTMLParser):
    def __init__(self):
        super().__init__()
        self.heading = ""
        self.headings = []
        self.entries = []

    def handle_starttag(self, tag, attrs):
        if tag in ("title", "h1"):
            self.heading = tag
        elif tag == "a":
            href = dict(attrs).get("href") or ""
            self.entries.append(href)

    def handle_data(self, data):
        if self.heading:
            self.headings.append(data.strip().casefold())

    def handle_endtag(self, tag):
        if tag == self.heading:
            self.heading = ""


def _listing(sample):
    if _content_type(sample.response) == ["text/html"]:
        body = sample.response.get("body") or {}
        text = body.get("text")
        if (
            body.get("state") != "captured"
            or body.get("truncated") is not False
            or not isinstance(text, str)
            or not text.strip()
            or MASK in text
            or "�" in text
        ):
            return "neither"
        index = _DirectoryIndex()
        index.feed(text)
        index.close()
        listing = (
            any(h.startswith("index of /") for h in index.headings)
            and "../" in index.entries
            and any(
                re.fullmatch(r"[\w.-]+/?", h) and h not in (".", "..", "../") for h in index.entries
            )
        )
        return "fail" if listing else "neither"
    data, reason = _json_body(sample.response)
    if reason or not isinstance(data, list):
        return "neither"
    if not data:
        return "pass"

    def entry(row):
        if not isinstance(row, dict):
            return False
        fields = {k.lower().replace("_", ""): v for k, v in row.items()}
        name = any(
            isinstance(fields.get(k), str) and not _unclear(fields[k])
            for k in ("name", "path", "filename")
        )
        size = type(fields.get("size")) is int and fields["size"] >= 0
        modified = any(
            isinstance(fields.get(k), str) and not _unclear(fields[k])
            for k in ("mtime", "modified", "lastmodified", "modifiedat")
        )
        directory = any(type(fields.get(k)) is bool for k in ("isdir", "isdirectory", "directory"))
        return sum((name, size, modified, directory)) >= 2

    return "fail" if all(entry(r) for r in data) else "neither"


def _passive_grade(rule, sample):
    if not _stimulated(rule, sample):
        return "neither", ""
    body = sample.response.get("body")
    # Header-only rules decide from complete headers; a cut body does not hide their fields.
    header_rule = rule.kind in ("cors_credentials", "cookie_attributes")
    if not header_rule and (
        sample.response.get("truncated") or (isinstance(body, Mapping) and body.get("truncated"))
    ):
        return "", "body_truncated"
    if rule.kind == "directory_listing":
        return _listing(sample), ""
    if header_rule:
        if sample.response.get("headers_truncated") or _header_pairs(sample.response) is None:
            return "", "response_unclassified"
        if rule.kind == "cors_credentials":
            origins = _values(sample.request, "origin")
            if len(origins) != 1 or sample.request.get("headers_truncated"):
                return "neither", ""
            origin = origins[0]
            target = urlsplit(sample.request["url"])
            if origin in (*rule.allowed, f"{target.scheme}://{target.netloc}") or (
                origin != "null" and not _ORIGIN_RE.fullmatch(origin)
            ):
                return "neither", ""
            allow = _values(sample.response, "access-control-allow-origin")
            credentials = _values(sample.response, "access-control-allow-credentials")
            if (
                len(allow) > 1
                or len(credentials) > 1
                or any(MASK in v for v in allow + credentials)
                or any(v in ("", "***") for v in allow + credentials)
            ):
                return "neither", ""
            return ("fail" if allow == [origin] and credentials == ["true"] else "pass"), ""
        attr_sets = []
        for value in _values(sample.response, "set-cookie"):
            pair, *attrs = value.split(";")
            name, equals, cookie_value = pair.partition("=")
            if name.strip() == rule.cookie_name and equals and cookie_value:
                attr_sets.append([a.strip().casefold() for a in attrs])
        if len(attr_sets) != 1 or any(MASK.casefold() in a for a in attr_sets[0]):
            return "neither", ""
        names = [a.partition("=")[0] for a in attr_sets[0]]
        if len(names) != len(set(names)):
            return "neither", ""
        return ("pass" if set(rule.present) <= set(attr_sets[0]) else "fail"), ""
    document, reason = _json_body(sample.response)
    if reason:
        return "", reason
    if not isinstance(document, (dict, list)):
        return "neither", ""
    found, value = _resolve(document, _plain_tokens(rule.pointer, "pointer"))
    if not found:
        if (
            rule.pass_when
            and _check(rule.pass_when, sample)[0] is True
            and all(
                not _unclear(_resolve(document, _plain_tokens(p, "pointer"))[1])
                for p in rule.pass_when.response_has
            )
        ):
            return "pass", ""
        return "neither", ""
    if rule.kind == "sensitive_value":
        return _sensitive(rule, value), ""
    if rule.kind == "debug_disclosure" and isinstance(value, str) and not _unclear(value):
        if rule.marker == "server_version":
            pattern = r"(?:nginx|Apache|PostgreSQL|Tomcat|OpenSSL)[/ ][0-9]+(?:\.[0-9]+){1,3}"
            return ("fail" if re.fullmatch(pattern, value, flags=re.IGNORECASE) else "neither"), ""
        if rule.marker == "internal_path":
            return (
                "fail" if re.fullmatch(r"/(?:srv|opt|var/lib|home)/[^\s]+", value) else "neither"
            ), ""
        trace = re.search(
            r'Traceback \(most recent call last\):\s+File "[^"\n]+", line \d+'
            r"|\bat [\w.$]+\([\w.$]+\.java:\d+\)",
            value,
        )
        return ("fail" if trace else "neither"), ""
    return "neither", ""


def _grade_single(rule: ContractRule, sample: ContractSample) -> tuple[str, str]:
    """("pass" | "fail" | "neither", exclusion) for status, fields and headers rules."""
    if rule.kind in PASSIVE_KINDS:
        return _passive_grade(rule, sample)
    if rule.kind == "status":
        failed, why = (False, "") if rule.fail_when is None else _check(rule.fail_when, sample)
        if failed is None:
            return "", why
        if failed:
            return "fail", ""
        passed, why = _check(rule.pass_when, sample)
        if passed is None:
            return "", why
        return ("pass" if passed else "neither"), ""
    if rule.kind == "response_fields":
        document, why = _json_body(sample.response)
        if why:
            return "", why
        if document is _EMPTY or not isinstance(document, (dict, list)):
            return "", "body_not_json"
        unexpected = leaf_pointers(document) - set(rule.allowed)
        return ("fail" if unexpected else "pass"), ""
    headers = _header_pairs(sample.response or {})
    if headers is None:
        return "", "response_unclassified"
    values: dict[str, list[str]] = {}
    for name, value in headers:
        values.setdefault(name.lower(), []).append(value.strip())
    # Every required comparison is evaluated, in the catalog's canonical order: an observed
    # violation decides FAIL even when another comparison is unknown because it was masked.
    violation = masked = False
    for name in rule.present:
        if not values.get(name):
            violation = True
    for name, allowed in sorted(rule.equals.items()):
        seen = values.get(name)
        if not seen:
            violation = True
            continue
        visible = [value for value in seen if MASK not in value]
        masked = masked or len(visible) != len(seen)
        if any(value not in allowed for value in visible):
            violation = True
    if violation:
        return "fail", ""
    if masked:
        return "", "header_masked"
    return "pass", ""


@dataclass(frozen=True, slots=True)
class _Request:
    sample: ContractSample
    body: Any
    has_key: bool


def _pairs(item: ContractItem, samples: Sequence[ContractSample]) -> ItemResult:
    rule = item.rule
    tokens = _plain_tokens(rule.omit, "omit")
    graded, rows = _population(item, samples)
    candidates: list[_Request] = []
    for sample in graded:
        if caller_class(sample) != "anonymous":
            # Phase 1 grades only uncredentialed pairs: a masked header cannot be recomputed.
            rows.append(SampleRow("excluded", sample, "caller_has_context"))
            continue
        if not wire_exact(sample):
            rows.append(SampleRow("excluded", sample, "request_not_wire_exact"))
            continue
        if _content_type(sample.request) != ["application/json"]:
            rows.append(SampleRow("excluded", sample, "request_body_unreadable"))
            continue
        document, why = _json_body(sample.request)
        if why or document is _EMPTY or not isinstance(document, dict):
            rows.append(SampleRow("excluded", sample, "request_body_unreadable"))
            continue
        candidates.append(_Request(sample, document, _resolve(document, tokens)[0]))

    baselines: list[tuple[_Request, Any]] = []
    altered: list[_Request] = []
    for cand in candidates:
        if cand.has_key:
            accepted, why = _check(rule.accepted, cand.sample)
            if accepted is None:
                rows.append(SampleRow("excluded", cand.sample, why))
                continue
            if not accepted:
                # Pre-filter: a boundary probe that keeps the key (e.g. an empty value) and is
                # answered with an error is neither a baseline nor an altered request.
                rows.append(SampleRow("excluded", cand.sample, "not_accepted"))
                continue
            ok, stripped = _without(cand.body, tokens)
            if not ok:
                rows.append(SampleRow("excluded", cand.sample, "request_body_unreadable"))
                continue
            baselines.append((cand, stripped))
        else:
            altered.append(cand)

    partners: dict[int, list[_Request]] = {}
    paired_baselines: set[int] = set()
    cross_worker: set[int] = set()
    for alt in altered:
        for index, (base, stripped) in enumerate(baselines):
            same_request = (
                base.sample.request.get("url") == alt.sample.request.get("url")
                and _identity_headers(base.sample) == _identity_headers(alt.sample)
                and typed_equal(stripped, alt.body)
            )
            if not same_request:
                continue
            if base.sample.worker_run_id != alt.sample.worker_run_id:
                cross_worker.add(id(alt))
                continue
            partners.setdefault(id(alt), []).append(base)
            paired_baselines.add(index)
    for alt in altered:
        if id(alt) not in partners:
            # An altered request without an accepted twin is an unresolved attempt: it blocks
            # PASS (its outcome cannot be read as "not accepted").
            reason = "cross_worker" if id(alt) in cross_worker else "unpaired_altered"
            rows.append(SampleRow("excluded", alt.sample, reason))
    for index, (base, _) in enumerate(baselines):
        if index in paired_baselines:
            rows.append(SampleRow("baseline", base.sample))
        else:
            rows.append(SampleRow("excluded", base.sample, "unpaired_baseline"))

    violating = passing = unmatched = pairs = accepted_violations = accepted_unknown = 0
    orders: list[str] = []
    for alt in altered:
        bases = partners.get(id(alt))
        if not bases:
            continue
        order, partner = _send_order(alt.sample, [b.sample for b in bases])
        failed, why = _check(rule.fail_when, alt.sample)
        if failed is None:
            rows.append(SampleRow("excluded", alt.sample, why))
            continue
        if failed:
            outcome = "fail"
            # The failure condition may be broader than "accepted"; the claim says which held.
            accepted, _ = _check(rule.accepted, alt.sample)
            accepted_violations += accepted is True
            accepted_unknown += accepted is None
        else:
            passed, why = _check(rule.pass_when, alt.sample)
            if passed is None:
                rows.append(SampleRow("excluded", alt.sample, why))
                continue
            accepted, why = _check(rule.accepted, alt.sample) if passed else (False, "")
            if accepted is None:
                rows.append(SampleRow("excluded", alt.sample, why))
                continue
            # A response that also satisfies "accepted" cannot be read as not accepted.
            outcome = "pass" if passed and not accepted else "unmatched"
        rows.append(SampleRow("altered", alt.sample, outcome=outcome, partner=partner))
        pairs += len(bases)
        orders.append(order)
        if outcome == "fail":
            violating += 1
        elif outcome == "pass":
            passing += 1
        else:
            unmatched += 1
    graded_altered = violating + passing + unmatched
    # Across graded altered requests: "1" every one was sent after at least one of its paired
    # baselines; "0" at least one was sent before all of them; "u" otherwise (unknown order).
    chronology = (
        "" if not graded_altered
        else "0" if "before" in orders
        else "1" if all(order == "after" for order in orders)
        else "u"
    )
    blocking = _blocking(rows)
    if violating:
        verdict, reason = "FAIL", "altered_request_accepted"
    elif blocking:
        verdict, reason = "REVIEW", blocking
    elif not graded_altered:
        verdict, reason = "REVIEW", (
            "no_sample" if not graded
            else "no_baseline" if not baselines
            else "no_altered_request" if not altered
            else "no_pair"
        )
    elif unmatched:
        verdict, reason = "REVIEW", "unmatched_response"
    else:
        verdict, reason = "PASS", "altered_request_not_accepted"
    return _finish(
        item, verdict, reason, graded_altered, violating, rows, performed=graded_altered > 0,
        pairs=pairs, chronology=chronology, accepted_violations=accepted_violations,
        accepted_unknown=accepted_unknown,
    )


def evaluate_item(item: ContractItem, samples: Sequence[ContractSample]) -> ItemResult:
    if item.transport == "none":
        return _finish(item, "REVIEW", "non_http_item", 0, 0, [], performed=False)
    if item.rule.kind == "key_omission_status":
        return _pairs(item, samples)
    if item.rule.kind == "identifier_sequence":
        graded, rows = _population(item, samples)
        observed = []
        tokens = _plain_tokens(item.rule.pointer, "pointer")
        for sample in sorted(graded, key=_key):
            if sample.status not in item.rule.status or not _stimulated(item.rule, sample):
                continue
            data, reason = _json_body(sample.response)
            found, value = _resolve(data, tokens)
            if reason or not found or type(value) is not int:
                rows.append(SampleRow("excluded", sample, reason or "response_unclassified"))
            else:
                observed.append(value)
                rows.append(SampleRow("sample", sample, outcome="unmatched"))
        # Archive order describes the observations. It cannot establish generator behavior.
        consecutive = len(observed) >= 3 and all(
            b == a + 1 for a, b in zip(observed, observed[1:], strict=False)
        )
        reason = _blocking(rows) or ("observed_sequence" if consecutive else "unmatched_response")
        return _finish(
            item,
            "REVIEW",
            reason if rows else "no_sample",
            len(observed),
            0,
            rows,
            performed=bool(observed),
        )
    return _single(item, samples)


def evaluate_catalog(
    catalog: ContractCatalog, samples: Iterable[ContractSample], *, run_id: str,
    high_water: int | None = None,
) -> ContractEvaluation:
    """Grade every catalog item over this run's durable rows up to `high_water`.

    Deterministic in its inputs. Without a mark, the highest sequence number given is used."""
    rows = [s for s in samples if s.run_id == run_id]
    mark = max((s.seq for s in rows), default=0) if high_water is None else high_water
    if type(mark) is not int or mark < 0:
        raise ValueError("high_water must be a nonnegative integer")
    ordered = sorted((s for s in rows if s.seq <= mark), key=_key)
    return ContractEvaluation(
        catalog=catalog, run_id=run_id,
        items=tuple(evaluate_item(item, ordered) for item in catalog.items), high_water=mark,
    )


@dataclass(frozen=True, slots=True)
class ContractTraffic:
    """A reader's answer: the run's rows and the traffic high-water mark they were read at."""

    rows: Sequence[Mapping[str, Any]]
    high_water: int


@dataclass(frozen=True, slots=True)
class ContractRunner:
    """The catalog plus an injected durable-row reader (the engine never imports traffic)."""

    catalog: ContractCatalog
    reader: Callable[[str], ContractTraffic | Iterable[Mapping[str, Any]]]

    def evaluate(self, run_id: str) -> ContractEvaluation:
        data = self.reader(run_id)
        if isinstance(data, ContractTraffic):
            rows, mark = data.rows, data.high_water
        else:
            rows, mark = data, None
        samples = [ContractSample.from_row(row) for row in rows]
        return evaluate_catalog(self.catalog, samples, run_id=run_id, high_water=mark)


def render_csv(columns: Sequence[str], rows: Sequence[Sequence[str]]) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(columns)
    writer.writerows(rows)
    return out.getvalue().encode()


def receipt_bytes(evaluation: ContractEvaluation) -> dict[str, bytes]:
    """The two receipts exactly as `collect_outputs` stores them."""
    return {
        CONTRACT_LEDGER_ARTIFACT: render_csv(CONTRACT_LEDGER_COLUMNS, evaluation.ledger_rows()),
        CONTRACT_SAMPLES_ARTIFACT: render_csv(CONTRACT_SAMPLES_COLUMNS, evaluation.sample_rows()),
    }


def replay_receipts(
    catalog: ContractCatalog, rows: Iterable[Mapping[str, Any]], *, run_id: str,
    high_water: int,
) -> tuple[ContractEvaluation, dict[str, bytes]]:
    """Re-grade durable rows at a pinned high-water mark; the receipts a closure must equal."""
    evaluation = evaluate_catalog(
        catalog, [ContractSample.from_row(row) for row in rows], run_id=run_id,
        high_water=high_water,
    )
    return evaluation, receipt_bytes(evaluation)
