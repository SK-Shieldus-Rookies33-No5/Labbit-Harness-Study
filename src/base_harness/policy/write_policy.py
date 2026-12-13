"""ENH-08 safe test-account write policy (docs/engineering/coverage-unlock-rfc.md section 2).

Slice 2 bodies behind the Slice 0 seam signatures:

- `parse_write_policy` validates `$.write_policy` (section 2.1) fail closed: an unknown key, a
  missing required field, `lab_confirmed` other than literal `true`, a path outside the
  `allowed_url_paths` grammar, a method outside {POST, PUT, PATCH} (D2: never DELETE) or a
  budget that is not a positive bounded integer raises `WritePolicyError` with its JSON path.
- `check_write_policy_accounts` checks, once the login credentials are known, that every
  declared account is a login credential whose origin is the target origin.
- `screen_write` is the pure part of the guard rule (W0-W6): it reads only the frozen policy and
  the `http_send` arguments. W7-W9 need the run's auth-context store and ledger and are
  orchestrated by `DefaultPolicyGuard` (policy/guard.py).
- `WritePolicyLedger` is the one owner of write-policy state for one engine run (section 2.3,
  L1-L4): run, per-path and per-entry budgets and single-use write tickets, all under one lock.

Scope chosen for N2 (RFC section 5 acceptance notes): W1 compares the full origin (scheme, host,
port) of every `http_send` request with the target's origin, so a split SPA/API deployment on a
second origin gets no policy write; it keeps today's per-write approval.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from threading import Lock
from typing import Any, Protocol
from urllib.parse import parse_qsl, unquote, urlsplit
from xml.parsers import expat

import httpx

from base_harness.auth_contract import canonical_http_origin
from base_harness.config import _url_path_matches, url_path_is_ambiguous
from base_harness.redaction import MASK, expand_literal_secrets, run_credential_pattern
from base_harness.types import PolicyDecision

WRITE_POLICY_RULESET = "write-policy-1"
WRITE_POLICY_MODES = frozenset({"off", "test_account"})
# Methods an `allow` entry may name in write-policy-1 (D2: never DELETE).
WRITE_POLICY_METHODS = frozenset({"POST", "PUT", "PATCH"})
WRITE_POLICY_UNAVAILABLE = (
    "write_policy_unavailable: ruleset write-policy-1 is not implemented in this build"
)
# The guard rule name and the `approval_ref` prefix of a policy write (I7). The six codes below
# are logged and reported: a compatibility contract (README contract-change procedure).
WRITE_POLICY_RULE = "write_policy"
WRITE_POLICY_REF_PREFIX = "WRITE-POLICY-"
WRITE_POLICY_CROSS_ORIGIN = "WRITE_POLICY_CROSS_ORIGIN"
WRITE_POLICY_PATH_AMBIGUOUS = "WRITE_POLICY_PATH_AMBIGUOUS"
WRITE_POLICY_DENIED_DESTRUCTIVE = "WRITE_POLICY_DENIED_DESTRUCTIVE"
WRITE_POLICY_BODY_DENIED = "WRITE_POLICY_BODY_DENIED"
WRITE_POLICY_BUDGET_EXHAUSTED = "WRITE_POLICY_BUDGET_EXHAUSTED"
WRITE_POLICY_ACCOUNT_REQUIRED = "WRITE_POLICY_ACCOUNT_REQUIRED"
WRITE_POLICY_CODES = (
    WRITE_POLICY_CROSS_ORIGIN, WRITE_POLICY_PATH_AMBIGUOUS, WRITE_POLICY_DENIED_DESTRUCTIVE,
    WRITE_POLICY_BODY_DENIED, WRITE_POLICY_BUDGET_EXHAUSTED, WRITE_POLICY_ACCOUNT_REQUIRED,
)

# Parser bounds. Generous for a lab run, small enough that a typo cannot unbound the budget.
_MAX_WRITES_TOTAL = 10_000
_MAX_BODY_BYTES = 1_048_576
_MAX_LIST = 64
# Ledger bounds (L3).
_TICKET_TTL_S = 60.0
_MAX_PENDING_TICKETS = 256

# W3: hard-denied route words, matched against the tokens of each decoded path segment and query
# name (and the segment with its separators removed, so `sign-up` is `signup`).
_DESTRUCTIVE_WORDS = frozenset({
    "signup", "register", "join",
    "password", "passwd", "pwd", "pin", "reset", "forgot", "otp", "mfa",
    "withdraw", "unregister", "deactivate", "close",
    "logout", "revoke",
})
# W3: a DELETE on an account root (`/users/me`, `/users/{id}`, `/accounts/{id}`).
_ACCOUNT_COLLECTIONS = frozenset({"user", "users", "account", "accounts", "member", "members"})
# W4: credential-change field names (a fixed tokenized set; deliberately not `is_sensitive_name`,
# which misses `pin` / `otp` and refuses CSRF `token` fields). Long words also match inside a
# name written without separators (`newpassword`).
_CREDENTIAL_FIELD_WORDS = frozenset({
    "password", "passwd", "pwd", "pin", "otp", "passcode", "secret",
})
_CREDENTIAL_FIELD_SUBSTRINGS = ("password", "passwd", "passcode")
# W4: time-delay payloads anywhere in the path, query or body.
_DELAY_PATTERN = re.compile(
    r"sleep\s*\(|pg_sleep|waitfor\s+delay|benchmark\s*\(", re.IGNORECASE
)
# W5: value-transfer route words.
_VALUE_TRANSFER_WORDS = frozenset({"transfer", "remit", "payment", "withdrawal", "order"})

_TOKEN_SPLIT = re.compile(r"[^A-Za-z0-9]+")
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_HEADER_TOKEN = r"[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+"
_PART_HEADER = re.compile(rf"({_HEADER_TOKEN}):([^\x00-\x08\x0a-\x1f\x7f]*)")
_MEDIA_TYPE = re.compile(rf"{_HEADER_TOKEN}/{_HEADER_TOKEN}")
_MIME_PARAMETER = re.compile(
    rf'[ \t]*;[ \t]*({_HEADER_TOKEN})[ \t]*=[ \t]*'
    rf'({_HEADER_TOKEN}|"((?:[^"\\\x00-\x1f\x7f]|\\[ -~])*)")',
)
_MULTIPART_BOUNDARY = re.compile(r"[0-9A-Za-z'()+_,./:=? -]{0,69}[0-9A-Za-z'()+_,./:=?-]")


@dataclass(frozen=True, slots=True)
class WritePolicyEntry:
    """One `allow` / `allow_value_transfer` entry: a path pattern and its methods.

    `path` uses the `allowed_url_paths` grammar (exact or `/**` suffix). `max_calls` is
    the per-entry budget (None: only the run total and per-path budgets apply)."""

    path: str
    methods: tuple[str, ...]
    max_calls: int | None = None

    def to_json(self) -> dict[str, Any]:
        result: dict[str, Any] = {"path": self.path, "methods": list(self.methods)}
        if self.max_calls is not None:
            result["max_calls"] = self.max_calls
        return result

    def matches(self, method: str, path: str) -> bool:
        return method in self.methods and _url_path_matches(path, self.path)


@dataclass(frozen=True, slots=True)
class WritePolicy:
    """`$.write_policy` of an experiment, frozen; carried as `PolicyConfig.write_policy`.

    Pure data: it holds no counter, so every copy of a `PolicyConfig` (scoped, proxy, XSS)
    shares nothing between runs (L2). The run's spend lives in `WritePolicyLedger`.

    `target_origin` is the canonical origin of `target.base_url` the parser was given (W1). It is
    derived, not declared, so it is not part of the effective-config record; a policy built
    without it has no origin any request can match and W1 refuses every policy-screened write."""

    mode: str
    lab_confirmed: bool
    accounts: tuple[str, ...]
    allow: tuple[WritePolicyEntry, ...]
    allow_value_transfer: tuple[WritePolicyEntry, ...] = ()
    deny: tuple[str, ...] = ()
    max_writes_total: int = 300
    max_writes_per_path: int = 20
    max_body_bytes: int = 16384
    ruleset: str = WRITE_POLICY_RULESET
    target_origin: str = field(default="", kw_only=True)

    @property
    def active(self) -> bool:
        """W0: only `test_account` mode with the lab confirmed has any opinion."""
        return self.mode == "test_account" and self.lab_confirmed is True

    @property
    def entries(self) -> tuple[WritePolicyEntry, ...]:
        """Every entry a write can be charged to: `allow`, then `allow_value_transfer`. An
        index into this tuple is the `WRITE-POLICY-<n>` reference and the ledger's entry key."""
        return (*self.allow, *self.allow_value_transfer)

    def planner_manifest(self, redactions: Sequence[str] = ()) -> dict[str, Any]:
        """The planner's non-secret view of the declared policy (RFC 2.4, Opus audit H-3).

        Only declared policy fields: no credential, secret, user ID, ledger spend or derived
        target origin. `max_calls` is always present (None: only the run and path budgets).

        Allow and deny paths are operator text, so a run credential or login user ID typed
        into one is masked here with the run's credential matcher (`run_credential_pattern`:
        encoded variants and values of 8+ characters anywhere, shorter ones at token
        boundaries). Equivalent percent-encodings (any hex case, encoded unreserved letters,
        repeated encoding) are caught by `_mask_manifest_path`. Only this copy is masked; the
        policy object the guard and the write ledger enforce keeps its declared paths."""
        pattern = run_credential_pattern(
            redactions, literals=expand_literal_secrets(redactions)
        )

        def path(value: str) -> str:
            return _mask_manifest_path(value, pattern) if pattern is not None else value

        return {
            "mode": self.mode,
            "accounts": list(self.accounts),
            "allow": [
                {
                    "path": path(rule.path),
                    "methods": list(rule.methods),
                    "max_calls": rule.max_calls,
                }
                for rule in self.allow
            ],
            "deny": [path(value) for value in self.deny],
            "max_writes_total": self.max_writes_total,
            "max_writes_per_path": self.max_writes_per_path,
        }

    def to_json(self) -> dict[str, Any]:
        """The effective-config record: the whole object plus its ruleset id."""
        return {
            "mode": self.mode,
            "lab_confirmed": self.lab_confirmed,
            "accounts": list(self.accounts),
            "allow": [entry.to_json() for entry in self.allow],
            "allow_value_transfer": [entry.to_json() for entry in self.allow_value_transfer],
            "deny": list(self.deny),
            "max_writes_total": self.max_writes_total,
            "max_writes_per_path": self.max_writes_per_path,
            "max_body_bytes": self.max_body_bytes,
            "ruleset": self.ruleset,
        }


_MANIFEST_UNQUOTE_ROUNDS = 4


def _fully_unquoted(value: str) -> str:
    """Percent-decode until stable (bounded), so `%2B`, `%2b`, `%61` and `%252B` all decode."""
    for _ in range(_MANIFEST_UNQUOTE_ROUNDS):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return value


def _finds_secret(pattern: re.Pattern[str], text: str) -> bool:
    """True when `pattern` matches something other than an existing `[masked]` marker."""
    return any(match.group(0) != MASK for match in pattern.finditer(text))


def _mask_manifest_path(value: str, pattern: re.Pattern[str]) -> str:
    """Mask run secrets in one declared path for the planner manifest (display copy only).

    Raw occurrences are masked in place. Each `/` segment is then percent-decoded; a segment
    whose decoded form still holds a secret (so it was written in some encoded spelling) is
    replaced whole, since its encoded bytes cannot be masked partially. If the decoded path
    still holds a secret afterwards (one spanning segments), the whole path is masked."""
    masked = pattern.sub(MASK, value)
    segments = [
        MASK if _finds_secret(pattern, _fully_unquoted(segment)) else segment
        for segment in masked.split("/")
    ]
    result = "/".join(segments)
    return MASK if _finds_secret(pattern, _fully_unquoted(result)) else result


class WritePolicyError(ValueError):
    """A `$.write_policy` declaration that cannot be used; `path` names the JSON location."""

    def __init__(self, path: str, why: str) -> None:
        super().__init__(f"{path}: {why}")
        self.path = path
        self.why = why


# --------------------------------------------------------------------------- parser (2.1)

_TOP_KEYS = frozenset({
    "mode", "lab_confirmed", "accounts", "allow", "allow_value_transfer", "deny",
    "max_writes_total", "max_writes_per_path", "max_body_bytes", "ruleset",
})
_ENTRY_KEYS = frozenset({"path", "methods", "max_calls"})


def _origin_or_none(url: object) -> str | None:
    try:
        return canonical_http_origin(url)  # type: ignore[arg-type]
    except Exception:
        return None


def _positive_int(value: object, path: str, upper: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
        raise WritePolicyError(path, f"must be an integer from 1 to {upper}")
    return value


def _check_path_pattern(value: object, path: str, *, exact: bool = False) -> str:
    """The `allowed_url_paths` grammar: `/exact` or `/prefix/**`; no host, query, fragment,
    other wildcard or spelling a server could resolve to another path."""
    if not isinstance(value, str) or not value.startswith("/") or len(value) > 512:
        raise WritePolicyError(path, "must be a path starting with '/' (no scheme or host)")
    if any(ch in value for ch in "?#") or any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in value):
        raise WritePolicyError(path, "must not contain a query, fragment, space or control byte")
    stem = value[:-3] if value.endswith("/**") else value
    if exact and stem != value:
        raise WritePolicyError(path, "must be an exact path (no '/**')")
    if "*" in stem:
        raise WritePolicyError(path, "only a trailing '/**' wildcard is allowed")
    if url_path_is_ambiguous(stem or "/"):
        raise WritePolicyError(path, "path is ambiguous (dot segment, '//', '\\' or encoded byte)")
    return value


def _parse_entry(raw: object, path: str, *, value_transfer: bool) -> WritePolicyEntry:
    if not isinstance(raw, dict):
        raise WritePolicyError(path, "must be an object")
    unknown = sorted(map(str, set(raw) - _ENTRY_KEYS))
    if unknown:
        raise WritePolicyError(path, f"unknown key(s): {', '.join(unknown)}")
    for key in ("path", "methods"):
        if key not in raw:
            raise WritePolicyError(f"{path}.{key}", "is required")
    entry_path = _check_path_pattern(raw["path"], f"{path}.path", exact=value_transfer)
    methods = raw["methods"]
    if not isinstance(methods, list) or not methods:
        raise WritePolicyError(f"{path}.methods", "must be a nonempty list")
    seen: list[str] = []
    for index, method in enumerate(methods):
        where = f"{path}.methods[{index}]"
        if method == "DELETE":
            raise WritePolicyError(
                where, f"DELETE is not allowed in ruleset {WRITE_POLICY_RULESET}",
            )
        if not isinstance(method, str) or method not in WRITE_POLICY_METHODS:
            raise WritePolicyError(where, "must be one of PATCH, POST, PUT")
        if method in seen:
            raise WritePolicyError(where, "duplicate method")
        seen.append(method)
    max_calls = None
    if "max_calls" in raw:
        max_calls = _positive_int(raw["max_calls"], f"{path}.max_calls", _MAX_WRITES_TOTAL)
    elif value_transfer:
        raise WritePolicyError(f"{path}.max_calls", "is required for a value-transfer entry")
    return WritePolicyEntry(entry_path, tuple(seen), max_calls)


def _parse_list(raw: object, path: str) -> list[object]:
    if not isinstance(raw, list):
        raise WritePolicyError(path, "must be a list")
    if len(raw) > _MAX_LIST:
        raise WritePolicyError(path, f"must have at most {_MAX_LIST} items")
    return raw


def parse_write_policy(raw: object, *, target_base_url: str) -> WritePolicy:
    """Validate `$.write_policy` (section 2.1) when the experiment file is loaded: shape,
    `lab_confirmed`, path grammar, methods (no DELETE), budgets. Raises `WritePolicyError`.

    Fail closed: every unknown key, missing field or out-of-range value is an error; nothing is
    defaulted except the optional keys section 2.1 gives a default."""
    root = "$.write_policy"
    if not isinstance(raw, dict):
        raise WritePolicyError(root, "must be an object")
    unknown = sorted(map(str, set(raw) - _TOP_KEYS))
    if unknown:
        raise WritePolicyError(root, f"unknown key(s): {', '.join(unknown)}")
    target_origin = _origin_or_none(target_base_url)
    if target_origin is None:
        raise WritePolicyError(root, "target.base_url has no usable HTTP origin")
    if "ruleset" in raw and raw["ruleset"] != WRITE_POLICY_RULESET:
        raise WritePolicyError(f"{root}.ruleset", f"must be {WRITE_POLICY_RULESET!r}")
    if "mode" not in raw:
        raise WritePolicyError(f"{root}.mode", "is required")
    mode = raw["mode"]
    if not isinstance(mode, str) or mode not in WRITE_POLICY_MODES:
        raise WritePolicyError(f"{root}.mode", "must be 'off' or 'test_account'")
    test_account = mode == "test_account"
    for key in ("lab_confirmed", "accounts", "allow"):
        if test_account and key not in raw:
            raise WritePolicyError(f"{root}.{key}", "is required in mode 'test_account'")
    lab_confirmed = raw.get("lab_confirmed", False)
    if not isinstance(lab_confirmed, bool) or (test_account and lab_confirmed is not True):
        raise WritePolicyError(
            f"{root}.lab_confirmed",
            "must be literally true (the operator states the target is a lab)",
        )
    accounts: list[str] = []
    for index, account in enumerate(_parse_list(raw.get("accounts", []), f"{root}.accounts")):
        where = f"{root}.accounts[{index}]"
        if not isinstance(account, str) or not account.strip() or account != account.strip():
            raise WritePolicyError(where, "must be a nonempty credential_id")
        if account in accounts:
            raise WritePolicyError(where, "duplicate account")
        accounts.append(account)
    if test_account and not accounts:
        raise WritePolicyError(f"{root}.accounts", "must name at least one test account")
    allow = tuple(
        _parse_entry(item, f"{root}.allow[{index}]", value_transfer=False)
        for index, item in enumerate(_parse_list(raw.get("allow", []), f"{root}.allow"))
    )
    if test_account and not allow:
        raise WritePolicyError(f"{root}.allow", "must have at least one entry")
    value_transfer = tuple(
        _parse_entry(item, f"{root}.allow_value_transfer[{index}]", value_transfer=True)
        for index, item in enumerate(
            _parse_list(raw.get("allow_value_transfer", []), f"{root}.allow_value_transfer")
        )
    )
    deny = tuple(
        _check_path_pattern(item, f"{root}.deny[{index}]")
        for index, item in enumerate(_parse_list(raw.get("deny", []), f"{root}.deny"))
    )
    max_total = _positive_int(
        raw.get("max_writes_total", 300), f"{root}.max_writes_total", _MAX_WRITES_TOTAL,
    )
    max_per_path = _positive_int(
        raw.get("max_writes_per_path", 20), f"{root}.max_writes_per_path", max_total,
    )
    max_body = _positive_int(
        raw.get("max_body_bytes", 16384), f"{root}.max_body_bytes", _MAX_BODY_BYTES,
    )
    return WritePolicy(
        mode=mode, lab_confirmed=lab_confirmed, accounts=tuple(accounts), allow=allow,
        allow_value_transfer=value_transfer, deny=deny, max_writes_total=max_total,
        max_writes_per_path=max_per_path, max_body_bytes=max_body,
        target_origin=target_origin,
    )


def check_write_policy_accounts(
    policy: WritePolicy,
    *,
    target_base_url: str,
    account_origins: Mapping[str, str | None],
) -> None:
    """At run start, once the login credentials are known: every `accounts` entry is a
    declared login credential (`account_origins`: credential id -> its origin) whose origin is
    the target's origin. A credential with no origin is refused (it could log in anywhere).
    Raises `WritePolicyError`."""
    target_origin = _origin_or_none(target_base_url)
    if target_origin is None:
        raise WritePolicyError("$.write_policy", "target.base_url has no usable HTTP origin")
    for index, account in enumerate(policy.accounts):
        where = f"$.write_policy.accounts[{index}]"
        if account not in account_origins:
            raise WritePolicyError(where, "is not a declared login credential")
        origin = account_origins[account]
        if origin is None:
            raise WritePolicyError(where, "login credential has no origin; bind it to the target")
        if _origin_or_none(origin) != target_origin:
            raise WritePolicyError(where, "login credential origin is not the target origin")


# --------------------------------------------------------------------------- rule (2.2)


def _tokens(name: str) -> tuple[str, ...]:
    """Lowercase word tokens of a path segment or field name: camelCase, snake, kebab, dots."""
    words: list[str] = []
    for part in _TOKEN_SPLIT.split(name):
        words.extend(match.lower() for match in _CAMEL.findall(part))
    return tuple(words)


def _word_hits(name: str, vocabulary: frozenset[str]) -> bool:
    tokens = _tokens(name)
    candidates = {*tokens, "".join(tokens)}
    candidates |= {word[:-1] for word in candidates if len(word) > 3 and word.endswith("s")}
    return bool(candidates & vocabulary)


def _credential_field(name: str) -> bool:
    lowered = name.lower()
    return bool(set(_tokens(name)) & _CREDENTIAL_FIELD_WORDS) or any(
        word in lowered for word in _CREDENTIAL_FIELD_SUBSTRINGS
    )


class _JsonObject(list):  # type: ignore[type-arg]
    """One JSON object as its (key, value) members in order, duplicates kept."""


# Containers a screened JSON text may nest; deeper texts are refused on every interpreter.
_JSON_MAX_DEPTH = 256


class _JsonTooDeep(ValueError):
    """A JSON text nested deeper than the decoder can follow."""


def _json_names(text: str) -> list[str]:
    """Every member name of a JSON text in document order, duplicate keys included.

    `json.loads` keeps only the last of duplicate keys, which a server may not do, so objects
    are kept as member lists. Raises ValueError for invalid JSON and `_JsonTooDeep` for
    nesting deeper than `_JSON_MAX_DEPTH` containers (a fixed bound, not the interpreter's
    recursion limit) or than the decoder can follow; the walk itself is iterative."""
    try:
        # Numbers stay text: a valid huge integer must not raise past int_max_str_digits
        # and silently skip the names of the text it sits in.
        document = json.loads(
            text, object_pairs_hook=_JsonObject, parse_int=str, parse_float=str,
        )
    except RecursionError as exc:
        raise _JsonTooDeep("json nesting too deep") from exc
    names: list[str] = []
    stack: list[tuple[object, int]] = [(document, 0)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, list) and depth >= _JSON_MAX_DEPTH:
            raise _JsonTooDeep("json nesting too deep")
        if isinstance(value, _JsonObject):
            for key, _item in value:
                names.append(str(key))
            stack.extend((item, depth + 1) for _key, item in reversed(value))
        elif isinstance(value, list):
            stack.extend((item, depth + 1) for item in reversed(value))
    return names


def _xml_names(text: str) -> list[str] | None:
    """Element and attribute names of a well-formed XML text, each with its local name.

    Expat parses strictly: malformed XML, a DOCTYPE, or any entity declaration is None
    (refused), so no entity expansion or DTD-driven reading differs from what is screened."""
    names: list[str] = []

    def refuse(*_arguments: object) -> None:
        raise ValueError("xml declarations are refused")

    def start(name: str, attributes: dict[str, str]) -> None:
        for item in (name, *attributes):
            names.append(item)
            local = item.rpartition(":")[2]
            if local != item:
                names.append(local)

    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.UnparsedEntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = refuse
    parser.StartElementHandler = start
    try:
        parser.Parse(text, True)
    except (expat.ExpatError, ValueError, RecursionError):
        return None
    return names


def _mime_parameters(suffix: str) -> dict[str, str] | None:
    """Parse complete token or quoted-string parameters, refusing ambiguous duplicates."""
    parameters: dict[str, str] = {}
    suffix = suffix.rstrip(" \t")
    position = 0
    while position < len(suffix):
        match = _MIME_PARAMETER.match(suffix, position)
        if match is None:
            return None
        name, value, quoted = match.groups()
        name = name.lower()
        if name in parameters:
            return None
        parameters[name] = value if quoted is None else re.sub(r"\\(.)", r"\1", quoted)
        position = match.end()
    return parameters


class _Unreadable(ValueError):
    """A write body the screen cannot tokenize; `reason` is a fixed, value-free hint."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# Fixed W4 remediation hints. None echoes the URL, a header or any byte of the body.
_UNREADABLE_BODY = (
    "write body cannot be checked; send JSON, form, multipart or XML with its Content-Type"
)
_MULTIPART_BOUNDARY_HINT = (
    "multipart write needs one boundary parameter in its Content-Type, for example "
    "'multipart/form-data; boundary=FormBoundary' (letters, digits and '()+_,./:=?- only)"
)
_MULTIPART_ESCAPED_HINT = (
    "multipart write body holds the escaped text \\r\\n instead of line breaks; put real "
    "CR LF characters in the body string (the JSON escapes \\r\\n), not backslashes"
)
_MULTIPART_LINE_HINT = (
    "multipart write body has bare LF line breaks; end every delimiter and part header line "
    "with CRLF"
)
_MULTIPART_START_HINT = (
    "multipart write body must start with --BOUNDARY (the Content-Type boundary) and CRLF, "
    "with no preamble"
)
_MULTIPART_END_HINT = (
    "multipart write body must end with --BOUNDARY-- (optionally CRLF), with no epilogue"
)
_MULTIPART_PART_HINT = (
    "multipart part is malformed; each part is CRLF-separated headers with exactly one "
    "'Content-Disposition: form-data; name=\"field\"', a blank line, then the value"
)
_MULTIPART_NAME_STAR_HINT = (
    "multipart part uses an encoded name* parameter; use a plain name=\"field\""
)
_MULTIPART_BOUNDARY_STAR_HINT = (
    "multipart Content-Type has an extended boundary* parameter; send one plain boundary=..."
)
_MULTIPART_ENCODING_HINT = (
    "multipart part has a Content-Transfer-Encoding other than 7bit, 8bit or binary; send the "
    "value unencoded and drop that header"
)
_MULTIPART_NESTED_HINT = "multipart part has a multipart Content-Type; nested multipart is refused"
_MULTIPART_PART_TYPE_HINT = (
    "multipart part has an invalid Content-Type, or a JSON, form or XML part whose value does "
    "not parse (XML with a DOCTYPE or entity declaration is refused); fix the part or drop "
    "its Content-Type"
)


def _multipart_names(body: str, parameters: str) -> list[str]:
    """Field names of a strict RFC 7578 body; raises `_Unreadable` with a remediation hint.

    Only the CRLF spelling is read. Every LF that a lenient parser could take as a line break
    before a delimiter is inspected, so no smuggled part goes unscreened. The names of a JSON,
    form or XML part are screened too (a credential field nested in a typed part)."""
    parsed = _mime_parameters(parameters)
    if parsed is not None and any(name.startswith("boundary*") for name in parsed):
        raise _Unreadable(_MULTIPART_BOUNDARY_STAR_HINT)  # RFC 2231 spellings, fail closed
    boundary = parsed.get("boundary", "") if parsed is not None else ""
    if not _MULTIPART_BOUNDARY.fullmatch(boundary):
        raise _Unreadable(_MULTIPART_BOUNDARY_HINT)
    delimiter = f"--{boundary}"
    if "\n" not in body and ("\\r\\n" in body or "\\n" in body):
        raise _Unreadable(_MULTIPART_ESCAPED_HINT)
    bare_lf = "\n" in body.replace("\r\n", "")

    def unreadable(hint: str) -> _Unreadable:
        # A strict-parse failure in a body with bare LF breaks is reported as the LF problem.
        return _Unreadable(_MULTIPART_LINE_HINT if bare_lf else hint)

    if not body.startswith(delimiter + "\r\n"):
        raise unreadable(_MULTIPART_START_HINT)
    # Inspect every boundary line, including malformed ones that a lenient parser may accept.
    *parts, closing = body[len(delimiter):].split("\n" + delimiter)
    if not parts or closing not in {"--", "--\r\n"}:
        raise unreadable(_MULTIPART_END_HINT)
    names: list[str] = []
    for part in parts:
        if not part.startswith("\r\n") or not part.endswith("\r"):
            raise unreadable(_MULTIPART_PART_HINT)
        header_block, separator, content = part[2:-1].partition("\r\n\r\n")
        if not separator:
            raise unreadable(_MULTIPART_PART_HINT)
        headers: dict[str, str] = {}
        for line in header_block.split("\r\n"):
            match = _PART_HEADER.fullmatch(line)
            if match is None:
                raise unreadable(_MULTIPART_PART_HINT)
            name, value = match.groups()
            name = name.lower()
            if name in headers:
                raise unreadable(_MULTIPART_PART_HINT)
            headers[name] = value.strip(" \t")
        disposition, semicolon, arguments = headers.get("content-disposition", "").partition(";")
        fields = _mime_parameters(semicolon + arguments)
        if fields is not None and any(name.startswith("name*") for name in fields):
            raise _Unreadable(_MULTIPART_NAME_STAR_HINT)
        if (
            disposition.rstrip(" \t").lower() != "form-data"
            or fields is None or not fields.get("name")
        ):
            raise unreadable(_MULTIPART_PART_HINT)
        names.append(fields["name"])
        encoding = headers.get("content-transfer-encoding")
        if encoding is not None and encoding.lower() not in {"7bit", "8bit", "binary"}:
            raise _Unreadable(_MULTIPART_ENCODING_HINT)  # base64 or QP hides the value
        if "content-type" in headers:
            media_type, semicolon, arguments = headers["content-type"].partition(";")
            media_type = media_type.rstrip(" \t").lower()
            if media_type.startswith("multipart/"):
                raise _Unreadable(_MULTIPART_NESTED_HINT)
            if (
                not _MEDIA_TYPE.fullmatch(media_type)
                or _mime_parameters(semicolon + arguments) is None
            ):
                raise _Unreadable(_MULTIPART_PART_TYPE_HINT)
            if content and _typed_kind(media_type):
                nested = _typed_names(media_type, content)
                if nested is None:
                    raise _Unreadable(_MULTIPART_PART_TYPE_HINT)
                names.extend(nested)
                continue
        if content.lstrip(" \t\r\n").startswith(("{", "[")):
            # Defence in depth: a server may JSON-decode an untyped text field itself. Text
            # that is not JSON is a plain value; JSON too deep to read is refused.
            try:
                names.extend(_json_names(content))
            except _JsonTooDeep as exc:
                raise _Unreadable(_MULTIPART_PART_TYPE_HINT) from exc
            except ValueError:
                pass
    return names


def _typed_kind(kind: str) -> bool:
    """A JSON, form or XML media type whose field names the screen reads."""
    return (
        kind in {"application/json", "application/x-www-form-urlencoded", "application/xml",
                 "text/xml"}
        or kind.endswith(("+json", "+xml"))
    )


def _typed_names(kind: str, body: str) -> list[str] | None:
    """Field names of a non-empty JSON, form or XML text (`kind` "" means JSON), or None."""
    if kind == "application/json" or kind.endswith("+json") or not kind:
        try:
            return _json_names(body)
        except ValueError:
            return None
    if kind == "application/x-www-form-urlencoded":
        try:
            pairs = parse_qsl(body, keep_blank_values=True, strict_parsing=True)
        except ValueError:
            return None
        return [name for name, _value in pairs]
    if kind in {"application/xml", "text/xml"} or kind.endswith("+xml"):
        return _xml_names(body)
    return None


def _content_type(headers: object) -> str:
    """The call's one Content-Type value ("" if absent); raises `_Unreadable` if ambiguous."""
    types = [
        value for name, value in headers.items()
        if isinstance(name, str) and name.lower() == "content-type"
    ] if isinstance(headers, dict) else []
    if len(types) > 1 or (types and not isinstance(types[0], str)):
        raise _Unreadable(_UNREADABLE_BODY)
    return types[0] if types else ""


def _screened_field_names(body: str, headers: object) -> list[str]:
    """`body_field_names`, raising `_Unreadable` with a value-free remediation hint."""
    media_type, semicolon, parameters = _content_type(headers).partition(";")
    kind = media_type.strip(" \t").lower()
    if kind == "multipart/form-data":
        return _multipart_names(body, semicolon + parameters)
    if not body:
        return []
    names = _typed_names(kind, body)
    if names is None:
        raise _Unreadable(_UNREADABLE_BODY)
    return names


def body_field_names(body: str, headers: object) -> list[str] | None:
    """Field names of a write body (N3), or None when the body cannot be tokenized (refused).

    JSON, form, multipart and XML bodies are tokenized; a body with no Content-Type counts as
    JSON only if it parses as JSON. Any other content type with a body is refused. A JSON,
    form or XML part of a multipart body contributes its own field names as well."""
    try:
        return _screened_field_names(body, headers)
    except _Unreadable:
        return None


def canonical_multipart_body(body: object, headers: object) -> object:
    """An LF-only `multipart/form-data` body respelled with CRLF line breaks (BUG-31).

    Models often cannot emit CR characters, so they write multipart bodies with bare LF.
    `http_send` resolves its arguments through this before the policy guard, so the bytes the
    write policy screens are exactly the bytes sent. Any other body, a body with any CR, or a
    call whose Content-Type is ambiguous is returned unchanged (W4 then decides on it)."""
    if not isinstance(body, str) or "\n" not in body or "\r" in body:
        return body
    try:
        media_type = _content_type(headers).partition(";")[0]
    except _Unreadable:
        return body
    if media_type.strip(" \t").lower() != "multipart/form-data":
        return body
    return body.replace("\n", "\r\n")


def write_ref(entry: int) -> str:
    """The `approval_ref` of a policy write charged to entry `entry` (W9, P4)."""
    return f"{WRITE_POLICY_REF_PREFIX}{entry}"


def _deny(code: str, reason: str) -> PolicyDecision:
    return PolicyDecision.deny(WRITE_POLICY_RULE, reason, code)


_NOT_TARGET = "write target is not the target origin"


def screen_write(
    policy: WritePolicy | None, arguments: Mapping[str, Any],
) -> PolicyDecision | int | None:
    """W0-W6 for one `http_send` call, from the frozen policy and the call's arguments only.

    Returns a deny decision (W1-W5, first match decides), None for no opinion (W0, W6: the
    existing approval flow decides), or the index into `policy.entries` of the entry this write
    may be charged to (W7-W9 still decide). Reasons never echo the URL, body or a header."""
    if policy is None or not policy.active:
        return None  # W0
    method = str(arguments.get("method", "")).upper()
    url = arguments.get("url", "")
    if not isinstance(url, str) or not policy.target_origin:
        return _deny(WRITE_POLICY_CROSS_ORIGIN, _NOT_TARGET)
    try:
        parts = urlsplit(url)
    except ValueError:
        return _deny(WRITE_POLICY_CROSS_ORIGIN, _NOT_TARGET)
    # W1 on the authority alone, so a path a strict origin parser would refuse reaches W2.
    if _origin_or_none(f"{parts.scheme}://{parts.netloc}") != policy.target_origin:  # W1
        return _deny(WRITE_POLICY_CROSS_ORIGIN, _NOT_TARGET)
    path = parts.path or "/"
    ambiguous = "write path is ambiguous; use its plain spelling"
    if url_path_is_ambiguous(path):  # W2
        return _deny(WRITE_POLICY_PATH_AMBIGUOUS, ambiguous)
    try:
        canonical_path = urlsplit(canonical_write_url(url)).path
        canonical_deny = [
            urlsplit(canonical_write_url(policy.target_origin + pattern)).path
            for pattern in policy.deny
        ]
    except ValueError:
        return _deny(WRITE_POLICY_PATH_AMBIGUOUS, ambiguous)
    if url_path_is_ambiguous(canonical_path):
        return _deny(WRITE_POLICY_PATH_AMBIGUOUS, ambiguous)
    decoded_path = unquote(canonical_path)
    segments = [segment for segment in decoded_path.split("/") if segment]
    query_names = [name for name, _value in parse_qsl(parts.query, keep_blank_values=True)]
    destructive = (
        any(_word_hits(segment, _DESTRUCTIVE_WORDS) for segment in segments)
        or any(_word_hits(name, _DESTRUCTIVE_WORDS) for name in query_names)
        or (
            method == "DELETE"
            and (
                (bool(segments) and segments[-1].lower() == "me")
                or (len(segments) >= 2 and segments[-2].lower() in _ACCOUNT_COLLECTIONS)
            )
        )
        or any(
            _url_path_matches(path, pattern) or _url_path_matches(decoded_path, pattern)
            or _url_path_matches(canonical_path, canonical_pattern)
            for pattern, canonical_pattern in zip(policy.deny, canonical_deny, strict=True)
        )
    )
    if destructive:  # W3
        return _deny(
            WRITE_POLICY_DENIED_DESTRUCTIVE,
            "write to an account, credential, session or denied route is refused by the write "
            "policy; do not retry",
        )
    body = arguments.get("body", "")
    if not isinstance(body, str):
        return _deny(WRITE_POLICY_BODY_DENIED, "write body must be text")
    try:
        body_bytes = len(body.encode("utf-8"))
    except UnicodeError:
        return _deny(WRITE_POLICY_BODY_DENIED, "write body is not valid UTF-8")
    if body_bytes > policy.max_body_bytes:
        return _deny(
            WRITE_POLICY_BODY_DENIED, "write body exceeds the write policy's max_body_bytes",
        )
    try:
        field_names = _screened_field_names(body, arguments.get("headers"))
    except _Unreadable as unreadable:
        return _deny(WRITE_POLICY_BODY_DENIED, unreadable.reason)
    if any(_credential_field(name) for name in (*field_names, *query_names)):
        return _deny(WRITE_POLICY_BODY_DENIED, "write carries a credential-change field; refused")
    if any(_DELAY_PATTERN.search(text) for text in (unquote(path), unquote(parts.query), body)):
        return _deny(WRITE_POLICY_BODY_DENIED, "write carries a time-delay payload; refused")  # W4
    entries = policy.entries
    if any(_word_hits(segment, _VALUE_TRANSFER_WORDS) for segment in segments):
        for index in range(len(policy.allow), len(entries)):
            if entries[index].matches(method, path):
                return index
        return _deny(  # W5
            WRITE_POLICY_DENIED_DESTRUCTIVE,
            "value-transfer write is not listed in allow_value_transfer; do not retry",
        )
    for index, entry in enumerate(entries):
        if entry.matches(method, path):
            return index
    return None  # W6


def canonical_write_url(url: str) -> str:
    """Use the sender's HTTPX spelling for the wire path and query, dropping the fragment.

    Default ports are omitted and empty paths become '/', as in the proxy binding contract.
    Raises ValueError for invalid write URLs."""
    if urlsplit(url).username is not None:
        raise ValueError("write URL must not contain userinfo")
    try:
        parts = urlsplit(str(httpx.URL(url)))
    except (httpx.InvalidURL, UnicodeError) as exc:
        raise ValueError("invalid write URL") from exc
    host = parts.hostname
    if parts.scheme not in {"http", "https"} or not host:
        raise ValueError("write URL needs http(s) and a host")
    port = parts.port
    default = 443 if parts.scheme == "https" else 80
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != default:
        authority += f":{port}"
    return parts._replace(netloc=authority, path=parts.path or "/", fragment="").geturl()


class AccountContextReader(Protocol):
    """The read-only part of `tools.auth.AuthContextStore` W7 uses (structural, so the policy
    package does not import `tools`)."""

    def exclusive(self) -> AbstractContextManager[None]: ...

    def describe_handoff_context_id(
        self, run_id: str, origin: str, maybe_context_id: str,
    ) -> str | None: ...

    def resolve_account_id(self, run_id: str, origin: str, account_ref: str) -> str: ...

    def acquire_account_or_state(
        self, run_id: str, origin: str, account_id: str,
    ) -> tuple[str | None, str]: ...


def resolve_write_account(
    store: AccountContextReader, *, run_id: str, origin: str, context_id: object,
) -> str | None:
    """W7: the private account id of `context_id` when it is the run's current, verified login
    context for its account on `origin`, never an `operator_static` one; else None.

    One consistent read under the store lock, through the store's own lookups: the context is
    bound to `run_id` (`describe_handoff_context_id`), the account's live binding is this very
    context with a fresh lease (`acquire_account_or_state`), and the context is not operator
    registered. Any failure is None (no opinion, fail closed)."""
    if not isinstance(context_id, str) or not context_id or not run_id:
        return None
    try:
        with store.exclusive():
            label = store.describe_handoff_context_id(run_id, origin, context_id)
            if label is None:
                return None
            account = store.resolve_account_id(run_id, origin, label)
            bound, state = store.acquire_account_or_state(run_id, origin, account)
            if bound != context_id or state != "lease_fresh":
                return None
            # S5: never an operator-registered context. The store has no public reader for
            # this flag (tools/auth.py is outside Slice 2); a missing record is refused.
            record = getattr(store, "_contexts", {}).get(context_id)
            if record is None or getattr(record, "operator_static", True):
                return None
            return account
    except Exception:
        return None


# --------------------------------------------------------------------------- ledger (2.3)


@dataclass(frozen=True, slots=True)
class _Ticket:
    method: str
    url: str
    entry: int
    expires_at: float


class WritePolicyLedger:
    """The one owner of write-policy state for one engine run (section 2.3, L1-L4).

    Created by app.py at each run entry point that builds a run guard (keyed by the engine run
    id) and closed with that run. Every counter and pending ticket lives under one lock:

    - `reserve` charges the run total, the path and the entry and stores one single-use ticket
      keyed by `(worker_run_id, call_id)`, all or nothing (a refused reservation changes
      nothing). The spend is never refunded (I2).
    - `redeem` pops the ticket for the proxy's trusted `(worker_run_id, transaction_id)` and
      charges nothing (I3). A key hit with another method or URL burns the ticket.
    - `release` drops a call's unredeemed ticket once the call is over (no refund).
    - `close` is permanent: every ticket is dropped; nothing is reserved or redeemed again.

    `account_ids` maps a declared credential id to the private account id its login records in
    the auth-context store (the login `user_id`). Only declared credentials with an explicit
    mapping can satisfy W7."""

    def __init__(
        self,
        engine_run_id: str,
        policy: WritePolicy,
        *,
        account_ids: Mapping[str, str] | None = None,
        clock: Callable[[], float] = time.monotonic,
        ticket_ttl_s: float = _TICKET_TTL_S,
        max_pending: int = _MAX_PENDING_TICKETS,
    ) -> None:
        if not isinstance(engine_run_id, str) or not engine_run_id.strip():
            raise ValueError("engine_run_id must be a nonempty string")
        if not isinstance(policy, WritePolicy):
            raise TypeError("policy must be a WritePolicy")
        self._engine_run_id = engine_run_id
        self._policy = policy
        self._entries = policy.entries
        mapping = dict(account_ids or {})
        self._accounts = frozenset(
            mapping[credential] for credential in policy.accounts if credential in mapping
        )
        self._clock = clock
        self._ttl = float(ticket_ttl_s)
        self._max_pending = int(max_pending)
        self._lock = Lock()
        self._closed = False
        self._total = 0
        self._per_path: dict[str, int] = {}
        self._per_entry: dict[int, int] = {}
        self._tickets: dict[tuple[str, str], _Ticket] = {}

    @property
    def engine_run_id(self) -> str:
        return self._engine_run_id

    @property
    def policy(self) -> WritePolicy:
        return self._policy

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    def account_allowed(self, account_id: str) -> bool:
        """W7: `account_id` is explicitly mapped from a declared credential."""
        return bool(account_id) and account_id in self._accounts

    def _purge_locked(self, now: float) -> None:
        expired = [key for key, ticket in self._tickets.items() if ticket.expires_at <= now]
        for key in expired:
            del self._tickets[key]

    def reserve(
        self, worker_run_id: str, call_id: str, method: str, url: str, entry: int,
    ) -> bool:
        """Charge one write of entry `entry` and store one ticket keyed by
        `(worker_run_id, call_id)` atomically; False refuses (W8) and changes nothing."""
        if (
            not isinstance(worker_run_id, str) or not worker_run_id
            or not isinstance(call_id, str) or not call_id
            or not isinstance(method, str) or not isinstance(url, str)
            or isinstance(entry, bool) or not isinstance(entry, int)
            or not 0 <= entry < len(self._entries)
        ):
            return False
        method = method.upper()
        try:
            canonical = canonical_write_url(url)
            declared_path = urlsplit(url).path or "/"
        except ValueError:
            return False
        path = urlsplit(canonical).path
        definition = self._entries[entry]
        # Keep the same literal allow-entry match as W5/W6 while accounting by wire path.
        if not definition.matches(method, declared_path):
            return False
        key = (worker_run_id, call_id)
        with self._lock:
            if self._closed:
                return False
            now = self._clock()
            self._purge_locked(now)
            if key in self._tickets or len(self._tickets) >= self._max_pending:
                return False
            if self._total >= self._policy.max_writes_total:
                return False
            if self._per_path.get(path, 0) >= self._policy.max_writes_per_path:
                return False
            if (
                definition.max_calls is not None
                and self._per_entry.get(entry, 0) >= definition.max_calls
            ):
                return False
            self._total += 1
            self._per_path[path] = self._per_path.get(path, 0) + 1
            self._per_entry[entry] = self._per_entry.get(entry, 0) + 1
            self._tickets[key] = _Ticket(method, canonical, entry, now + self._ttl)
            return True

    def remaining(self, url: str, entry: int) -> int:
        """Writes still possible for this URL's path under entry `entry` (0 when closed)."""
        try:
            path = urlsplit(canonical_write_url(url)).path
        except ValueError:
            return 0
        if not 0 <= entry < len(self._entries):
            return 0
        definition = self._entries[entry]
        with self._lock:
            if self._closed:
                return 0
            left = [
                self._policy.max_writes_total - self._total,
                self._policy.max_writes_per_path - self._per_path.get(path, 0),
            ]
            if definition.max_calls is not None:
                left.append(definition.max_calls - self._per_entry.get(entry, 0))
            return max(0, min(left))

    def redeem(
        self, worker_run_id: str, transaction_id: str, method: str, url: str,
    ) -> int | None:
        """Pop the pending ticket of this key when method and canonical URL match: the entry
        index it was charged to (no new charge), else None (P4, P5)."""
        if not worker_run_id or not transaction_id or not isinstance(url, str):
            return None
        try:
            canonical = canonical_write_url(url)
        except ValueError:
            canonical = ""
        with self._lock:
            if self._closed:
                return None
            ticket = self._tickets.pop((worker_run_id, transaction_id), None)
            if ticket is None or ticket.expires_at <= self._clock():
                return None
            if ticket.method != str(method).upper() or not canonical or ticket.url != canonical:
                return None  # burned: a key hit with another request
            return ticket.entry

    def holds_ticket(
        self, worker_run_id: str, call_id: str, method: str, url: str,
    ) -> bool:
        """Whether this key has a live, unredeemed ticket for this method and canonical URL.

        Read-only: it neither charges, redeems nor burns the ticket. The observed-route POST
        gate asks it to recognise a call the write policy already screened and charged."""
        if (
            not isinstance(worker_run_id, str) or not worker_run_id
            or not isinstance(call_id, str) or not call_id
            or not isinstance(method, str) or not isinstance(url, str)
        ):
            return False
        try:
            canonical = canonical_write_url(url)
        except ValueError:
            return False
        with self._lock:
            if self._closed:
                return False
            ticket = self._tickets.get((worker_run_id, call_id))
            return (
                ticket is not None
                and ticket.expires_at > self._clock()
                and ticket.method == method.upper()
                and ticket.url == canonical
            )

    def release(self, worker_run_id: str, call_id: str) -> bool:
        """Drop the call's unredeemed ticket (the call is over, or it never reached a send).
        The spend stays charged (I2). True when a ticket was dropped."""
        with self._lock:
            return self._tickets.pop((worker_run_id, call_id), None) is not None

    def usage(self) -> dict[str, Any]:
        """Counters for tests and the run summary: no URL query, no body, no account."""
        with self._lock:
            return {
                "total": self._total,
                "per_path": dict(self._per_path),
                "per_entry": dict(self._per_entry),
                "pending_tickets": len(self._tickets),
                "closed": self._closed,
            }

    def close(self) -> None:
        """Drop every pending ticket; a closed ledger reserves and redeems nothing."""
        with self._lock:
            self._closed = True
            self._tickets.clear()


__all__ = [
    "WRITE_POLICY_ACCOUNT_REQUIRED",
    "WRITE_POLICY_BODY_DENIED",
    "WRITE_POLICY_BUDGET_EXHAUSTED",
    "WRITE_POLICY_CODES",
    "WRITE_POLICY_CROSS_ORIGIN",
    "WRITE_POLICY_DENIED_DESTRUCTIVE",
    "WRITE_POLICY_METHODS",
    "WRITE_POLICY_MODES",
    "WRITE_POLICY_PATH_AMBIGUOUS",
    "WRITE_POLICY_REF_PREFIX",
    "WRITE_POLICY_RULE",
    "WRITE_POLICY_RULESET",
    "WRITE_POLICY_UNAVAILABLE",
    "WritePolicy",
    "WritePolicyEntry",
    "WritePolicyError",
    "AccountContextReader",
    "WritePolicyLedger",
    "body_field_names",
    "canonical_multipart_body",
    "canonical_write_url",
    "check_write_policy_accounts",
    "parse_write_policy",
    "resolve_write_account",
    "screen_write",
    "write_ref",
]
