"""Pure graders of `passive_http_verify` (docs/engineering/coverage-unlock-rfc.md section 4.2).

Each grader reads one raw record the host itself just sent and stored (`HostGetSender`), and
returns one `Grade`: FAIL only on a positive witness in a complete response that the run's own
input could not have produced (S3), PASS scoped to this response to this request, and REVIEW
with a fixed reason code for everything else. No grader sends, writes or logs anything.

Matched secret values travel only in `Grade.matched_secrets` (for the run secret index);
`Grade.facts` is public-safe: header names, fixed tokens, JSON key paths, never a body excerpt,
a cookie value or a matched secret.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from email.utils import parsedate_to_datetime
from enum import StrEnum
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from base_harness.contracts import ContractRule, ContractSample, _passive_grade
from base_harness.redaction import MASK
from base_harness.tools.auth import is_session_like_set_cookie
from base_harness.types import Verdict


class PassiveReason(StrEnum):
    """Reason codes of `passive_http_verify`. Written to logs and reports: a compatibility
    contract (README contract-change procedure). The REVIEW codes named in RFC section 4.2
    keep their RFC spelling."""

    # FAIL
    HSTS_MISSING = "HSTS_MISSING"
    HSTS_MAX_AGE_ZERO = "HSTS_MAX_AGE_ZERO"
    CSP_MISSING = "CSP_MISSING"
    XCTO_MISSING = "XCTO_MISSING"
    CLICKJACKING_UNPROTECTED = "CLICKJACKING_UNPROTECTED"
    CORS_CREDENTIALED_REFLECTION = "CORS_CREDENTIALED_REFLECTION"
    COOKIE_ATTRIBUTE_MISSING = "COOKIE_ATTRIBUTE_MISSING"
    STACK_TRACE_DISCLOSED = "STACK_TRACE_DISCLOSED"
    CREDENTIAL_VALUE_DISCLOSED = "CREDENTIAL_VALUE_DISCLOSED"
    CREDENTIAL_HASH_DISCLOSED = "CREDENTIAL_HASH_DISCLOSED"
    # PASS
    HSTS_PRESENT = "HSTS_PRESENT"
    CSP_ENFORCED = "CSP_ENFORCED"
    XCTO_NOSNIFF = "XCTO_NOSNIFF"
    CLICKJACKING_PROTECTED = "CLICKJACKING_PROTECTED"
    CORS_ORIGIN_NOT_REFLECTED = "CORS_ORIGIN_NOT_REFLECTED"
    COOKIE_ATTRIBUTE_PRESENT = "COOKIE_ATTRIBUTE_PRESENT"
    STACK_TRACE_ABSENT = "STACK_TRACE_ABSENT"
    CREDENTIAL_VALUE_ABSENT = "CREDENTIAL_VALUE_ABSENT"
    # REVIEW
    RESPONSE_UNCLASSIFIED = "RESPONSE_UNCLASSIFIED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    STATUS_NOT_APPLICABLE = "STATUS_NOT_APPLICABLE"
    NOT_HTML = "NOT_HTML"
    DUPLICATE_HEADER = "DUPLICATE_HEADER"
    MASKED_VALUE = "MASKED_VALUE"
    CSP_REPORT_ONLY = "CSP_REPORT_ONLY"
    CSP_META_ONLY = "CSP_META_ONLY"
    ORIGIN_REFLECTED_WITHOUT_CREDENTIALS = "ORIGIN_REFLECTED_WITHOUT_CREDENTIALS"
    COOKIE_CLEARED = "COOKIE_CLEARED"
    NOT_OBSERVED = "NOT_OBSERVED"
    EXPIRES_WITHOUT_DATE = "EXPIRES_WITHOUT_DATE"
    DUPLICATE_ATTRIBUTE = "DUPLICATE_ATTRIBUTE"
    TRACE_IN_CONTENT = "TRACE_IN_CONTENT"
    REFLECTED_RUN_INPUT = "REFLECTED_RUN_INPUT"
    RUN_INPUT_UNAVAILABLE = "RUN_INPUT_UNAVAILABLE"
    SENSITIVE_FIELD_NAME_ONLY = "SENSITIVE_FIELD_NAME_ONLY"
    SHORT_SECRET_AMBIGUOUS = "SHORT_SECRET_AMBIGUOUS"
    BODY_NOT_JSON = "BODY_NOT_JSON"
    NO_DECLARED_SECRET = "NO_DECLARED_SECRET"
    ARTIFACT_WRITE_FAILED = "ARTIFACT_WRITE_FAILED"


R = PassiveReason

HEADER_CHECKS = frozenset(
    {
        "missing_hsts",
        "missing_csp",
        "missing_x_content_type_options",
        "missing_clickjacking_protection",
    }
)
COOKIE_ATTRIBUTES = {
    "cookie_missing_httponly": "httponly",
    "cookie_missing_secure": "secure",
    "cookie_missing_samesite": "samesite",
}

# RFC section 2.2 W4 / 4.2 M2: the fixed credential-field vocabulary. Deliberately not
# `redaction.is_sensitive_name` (False for pin and otp, True for token).
CREDENTIAL_FIELD_TOKENS = frozenset(
    {"password", "passwd", "pwd", "pin", "otp", "passcode", "secret"}
)
# Keys whose string value is error-shaped for the trace row (compared without _ and -).
ERROR_KEYS = frozenset({"error", "message", "detail", "trace", "stack", "stacktrace", "exception"})
# A hash format counts only under a credential-named key or a key with a `hash` token.
_HASH_FIELD_TOKENS = CREDENTIAL_FIELD_TOKENS | {"hash"}
_HASH_FORMATS = (
    re.compile(r"\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}"),
    re.compile(r"\$argon2(?:id|i|d)\$[^\s$]+(?:\$[^\s$]+){2,4}"),
    re.compile(r"pbkdf2_[a-z0-9]+\$\d+\$[^\s$]+\$[^\s$]+"),
)
# The stack trace pattern of `contracts._passive_grade` (marker stack_trace). Copied, not
# imported: contracts.py keeps it inline and Slice 1 may not edit that file. The parity test
# in tests/test_passive_http_verify.py fails when the two drift (RFC F10, improvement 8).
_PYTHON_FRAME = r'Traceback \(most recent call last\):\s+File "[^"\n]+", line '
_JAVA_FRAME = r"at [\w.$]+\([\w.$]+\.java:\d+\)"
TRACE_PATTERN = re.compile(rf"{_PYTHON_FRAME}\d+|\b{_JAVA_FRAME}")
# A secret shorter than this, or all digits, is "short" (M2).
SHORT_SECRET_LENGTH = 8

_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_SPLIT = re.compile(r"[^A-Za-z0-9]+")
_MAX_AGE = re.compile(r'\s*max-age\s*=\s*"?(\d+)"?\s*', re.IGNORECASE)
# Longest HSTS max-age converted with int() (as the cookie Max-Age guard); a longer digit run
# is REVIEW, never an int() past Python's integer string limit.
_MAX_AGE_DIGITS = 12


@dataclass(frozen=True, slots=True)
class Grade:
    verdict: Verdict
    reason: PassiveReason
    # Public-safe observations for the private artifacts (no body text, no secret value).
    facts: Mapping[str, Any] = field(default_factory=dict)
    # Raw matched values the host must register in the run secret index before it publishes.
    matched_secrets: tuple[str, ...] = ()


def _review(reason: PassiveReason, **facts: Any) -> Grade:
    return Grade(Verdict.REVIEW, reason, facts)


# --------------------------------------------------------------------------- record access


def name_tokens(name: str) -> list[str]:
    """camelCase / snake_case / kebab-case name -> lower-case word tokens."""
    return [token for token in _SPLIT.split(_CAMEL.sub(r"\1_\2", name).lower()) if token]


def is_credential_field(name: str) -> bool:
    return any(token in CREDENTIAL_FIELD_TOKENS for token in name_tokens(name))


def header_pairs(section: Mapping[str, Any] | None) -> list[tuple[str, str]] | None:
    """The section's header lines, or None when they are not a well-formed list."""
    if not isinstance(section, Mapping):
        return None
    headers = section.get("headers")
    if not isinstance(headers, list):
        return None
    pairs = []
    for header in headers:
        if (
            not isinstance(header, Mapping)
            or type(header.get("name")) is not str
            or type(header.get("value")) is not str
        ):
            return None
        pairs.append((header["name"], header["value"]))
    return pairs


def header_values(section: Mapping[str, Any] | None, name: str) -> list[str]:
    return [value.strip() for key, value in header_pairs(section) or () if key.lower() == name]


def response_gate(record: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The response when the common gate holds (a real status, complete headers, no transport
    error or timeout), else None (REVIEW RESPONSE_UNCLASSIFIED)."""
    response = record.get("response")
    execution = record.get("execution")
    if not isinstance(response, Mapping) or not isinstance(execution, Mapping):
        return None
    status = response.get("status")
    if (
        type(status) is not int
        or not 200 <= status <= 599
        or execution.get("error") is not None
        or execution.get("timeout")
        or response.get("headers_truncated")
        or header_pairs(response) is None
    ):
        return None
    return response


def complete_body(response: Mapping[str, Any]) -> str | None:
    """The complete decoded body text, or None (truncated, unread, lossy)."""
    body = response.get("body")
    if not isinstance(body, Mapping) or body.get("state") != "captured":
        return None
    text = body.get("text")
    if body.get("truncated") is not False or type(text) is not str or "�" in text:
        return None
    if response.get("truncated"):
        return None
    return text


def media_types(response: Mapping[str, Any]) -> list[str]:
    return [
        value.split(";", 1)[0].strip().lower() for value in header_values(response, "content-type")
    ]


def _is_json_type(media: str) -> bool:
    return media == "application/json" or (
        media.startswith("application/") and media.endswith("+json")
    )


def _masked(values: Iterable[str]) -> bool:
    return any(MASK in value for value in values)


def _contract_sample(record: Mapping[str, Any]) -> ContractSample:
    return ContractSample(0, "", "", "", str(record.get("transaction_id", "")), "tool", record)


def json_pairs(text: str) -> Any:
    """Parse JSON keeping every key/value pair (a duplicate key cannot hide a value)."""
    return json.loads(text, object_pairs_hook=lambda pairs: ("__pairs__", pairs))


def walk_scalars(
    document: Any, path: tuple[str, ...] = ()
) -> Iterator[tuple[tuple[str, ...], Any]]:
    """(key path, scalar) for every string, int, float, bool and null leaf."""
    if isinstance(document, tuple) and len(document) == 2 and document[0] == "__pairs__":
        for key, value in document[1]:
            yield from walk_scalars(value, (*path, key))
    elif isinstance(document, list):
        for index, item in enumerate(document):
            yield from walk_scalars(item, (*path, str(index)))
    else:
        yield path, document


def _nearest_key(path: tuple[str, ...]) -> str:
    for part in reversed(path):
        if not part.isdigit():
            return part
    return ""


def _pointer(path: tuple[str, ...]) -> str:
    return "/" + "/".join(part.replace("~", "~0").replace("/", "~1") for part in path)


def token_hit(text: str, value: str) -> bool:
    """M1: `value` occurs in `text` not preceded or followed by a letter or digit."""
    if not value:
        return False
    start = text.find(value)
    while start >= 0:
        end = start + len(value)
        before = text[start - 1] if start else ""
        after = text[end] if end < len(text) else ""
        if not before.isalnum() and not after.isalnum():
            return True
        start = text.find(value, start + 1)
    return False


def is_short_secret(secret: str) -> bool:
    return len(secret) < SHORT_SECRET_LENGTH or secret.isdigit()


def _collapse(text: str) -> str:
    return " ".join(text.split())


# --------------------------------------------------------------------------- run input (M3)

# A literal every TRACE_PATTERN match contains (whitespace-collapsed): the Python header, or
# the `.java:` of a Java frame. Any run input that could contain a witness therefore contains
# one of these, so a retired input without either can never explain a witness. The parity
# test in tests/test_passive_http_verify.py fails when TRACE_PATTERN and these drift.
TRACE_INPUT_MARKERS = ("Traceback (most recent call last):", ".java:")
# The response witness is a substring of a whitespace-collapsed input. Lookaheads also
# catch an embedded frame, such as a Java frame inside a Python filename.
_INPUT_PYTHON = re.compile(rf"(?=({_PYTHON_FRAME})(\d+))")
_INPUT_JAVA = re.compile(rf"(?=({_JAVA_FRAME}))")
_TRACE_KEY = secrets.token_bytes(32)


def _trace_hash(text: str) -> hashlib.blake2b:
    return hashlib.blake2b(text.encode("utf-8", "surrogatepass"), key=_TRACE_KEY, digest_size=32)


def _trace_fingerprints(text: str) -> Iterator[bytes]:
    text = _collapse(text)
    if TRACE_INPUT_MARKERS[0] in text:
        for match in _INPUT_PYTHON.finditer(text):
            digest = _trace_hash(match[1])
            # A response ending in "line 4" is also a substring of input ending in "line 42".
            for digit in match[2]:
                digest.update(digit.encode())
                yield digest.digest()
    if TRACE_INPUT_MARKERS[1] in text:
        for match in _INPUT_JAVA.finditer(text):
            yield _trace_hash(match[1]).digest()


def _request_texts(request: Mapping[str, Any]) -> tuple[list[str], list[str], bool]:
    """(texts, exempt texts, complete) of one raw request (see `RunInputs`)."""
    texts: list[str] = []
    exempt: list[str] = []
    url = request.get("url")
    if isinstance(url, str):
        decoded = [url, unquote_plus(url)]
        texts.extend(decoded)
        exempt.extend(decoded)
    body = request.get("body")
    if not isinstance(body, Mapping):
        return texts, exempt, False
    raw = body.get("text")
    # A retained prefix can establish reflection, but cannot rule it out.
    complete = not (
        body.get("state") not in ("captured", "not_applicable")
        or body.get("truncated") is not False
        or body.get("text_lossy")
        or not isinstance(raw, str)
    )
    if not isinstance(raw, str) or not raw:
        return texts, exempt, complete
    texts.append(raw)
    values = _body_values(raw, header_values(request, "content-type"))
    if values is None:
        # Unstructured body: no field is known to be a credential field.
        exempt.append(raw)
        return texts, exempt, complete
    for credential, value in values:
        texts.append(value)
        if not credential:
            exempt.append(value)
    return texts, exempt, complete


@dataclass(frozen=True, slots=True)
class RetiredInput:
    """What survives of one request whose raw record was discarded at worker teardown
    (`TransactionStore.discard`): capture completeness and keyed fingerprints of possible
    trace witnesses. Even the filename or class name within a witness may contain a secret."""

    complete: bool
    trace_fingerprints: frozenset[bytes] = frozenset()


def retired_input(request: Mapping[str, Any], *, captured: bool = True) -> RetiredInput:
    """The `RetiredInput` of a raw request; `captured=False` for a copy that is not the raw
    capture (a masked durable row), which is never complete."""
    if not captured:
        return RetiredInput(False)
    texts, _exempt, complete = _request_texts(request)
    return RetiredInput(complete, frozenset(
        digest for text in set(texts) for digest in _trace_fingerprints(text)
    ))


@dataclass(frozen=True, slots=True)
class RunInputs:
    """What this run itself sent to the graded origin (M3): URLs, queries and request bodies,
    read raw from every worker of the run. `complete=False` means the host could not read
    them all, so the credential row must withhold FAIL.

    `trace_complete` (None: same as `complete`) is the narrower claim the stack-trace row
    needs: every same-origin input can be checked for trace reflection. It differs
    from `complete` only when same-origin requests were retired (`RetiredInput`): their
    trace fingerprints are kept."""

    # Every text the run sent: raw URL, decoded URL, raw body, every decoded body value.
    texts: tuple[str, ...] = ()
    # The same without the values of credential-named body fields (the M3 login exemption).
    exempt_texts: tuple[str, ...] = ()
    complete: bool = True
    trace_complete: bool | None = None
    trace_fingerprints: frozenset[bytes] = frozenset()

    @property
    def trace_inputs_complete(self) -> bool:
        return self.complete if self.trace_complete is None else self.trace_complete

    @classmethod
    def from_requests(
        cls, requests: Iterable[Mapping[str, Any]], *, complete: bool = True,
        retired: Iterable[RetiredInput] = (),
    ) -> RunInputs:
        """`complete` is the run-level answer (every capture of the run accounted for);
        `retired` the same-origin requests of workers that finished."""
        texts: list[str] = []
        exempt: list[str] = []
        inputs_complete = complete
        for request in requests:
            request_texts, request_exempt, request_complete = _request_texts(request)
            texts.extend(request_texts)
            exempt.extend(request_exempt)
            inputs_complete = inputs_complete and request_complete
        retired = tuple(retired)
        if not retired:
            return cls(tuple(texts), tuple(exempt), inputs_complete)
        fingerprints = frozenset(digest for item in retired for digest in item.trace_fingerprints)
        trace_complete = inputs_complete and all(item.complete for item in retired)
        # A retired request kept no secret-bearing text: no credential row can be complete.
        return cls(tuple(texts), tuple(exempt), False, trace_complete, fingerprints)

    def contains_text(self, text: str) -> bool:
        needle = _collapse(text)
        return bool(needle) and (
            _trace_hash(needle).digest() in self.trace_fingerprints
            or any(needle in _collapse(item) for item in self.texts)
        )

    def contains_secret(self, secret: str) -> bool:
        """Whole-token occurrence outside credential-named request fields."""
        return any(token_hit(item, secret) for item in self.exempt_texts)


def _body_values(raw: str, content_types: Sequence[str]) -> list[tuple[bool, str]] | None:
    """(under a credential-named field, value) for a JSON or form body; None otherwise."""
    media = content_types[0].split(";", 1)[0].strip().lower() if content_types else ""
    if _is_json_type(media) or (not media and raw.lstrip()[:1] in ("{", "[")):
        try:
            document = json_pairs(raw)
        except (ValueError, RecursionError):
            return None
        values = []
        for path, scalar in walk_scalars(document):
            if isinstance(scalar, bool) or scalar is None:
                continue
            credential = any(is_credential_field(part) for part in path if not part.isdigit())
            values.append((credential, scalar if isinstance(scalar, str) else str(scalar)))
            values.extend((False, part) for part in path)
        return values
    if media == "application/x-www-form-urlencoded":
        values = []
        for name, value in parse_qsl(raw, keep_blank_values=True):
            values.append((is_credential_field(name), value))
            values.append((False, name))
        return values
    return None


# --------------------------------------------------------------------------- header rows


def grade_hsts(record: Mapping[str, Any], url: str) -> Grade:
    response = response_gate(record)
    if response is None:
        return _review(R.RESPONSE_UNCLASSIFIED)
    if urlsplit(url).scheme != "https":
        return _review(R.NOT_APPLICABLE, scheme=urlsplit(url).scheme)
    values = header_values(response, "strict-transport-security")
    facts = {
        "status": response["status"],
        "header": "strict-transport-security",
        "count": len(values),
    }
    if len(values) > 1:
        return _review(R.DUPLICATE_HEADER, **facts)
    if _masked(values):
        return _review(R.MASKED_VALUE, **facts)
    if not values:
        if response["status"] < 400:
            return Grade(Verdict.FAIL, R.HSTS_MISSING, facts)
        return _review(R.STATUS_NOT_APPLICABLE, **facts)
    ages = [m.group(1) for d in values[0].split(";") if (m := _MAX_AGE.fullmatch(d))]
    if len(ages) != 1 or len(ages[0]) > _MAX_AGE_DIGITS:
        return _review(R.RESPONSE_UNCLASSIFIED, **facts)
    facts["max_age"] = int(ages[0])
    if int(ages[0]) == 0:
        return Grade(Verdict.FAIL, R.HSTS_MAX_AGE_ZERO, facts)
    return Grade(Verdict.PASS, R.HSTS_PRESENT, facts)


class _MetaCsp(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "meta":
            return
        values = {name.lower(): (value or "") for name, value in attrs}
        if (
            values.get("http-equiv", "").strip().lower() == "content-security-policy"
            and values.get("content", "").strip()
        ):
            self.found = True


def _html(response: Mapping[str, Any]) -> bool | None:
    """True / False for one Content-Type; None for several (ambiguous)."""
    types = media_types(response)
    if len(types) > 1:
        return None
    return types == ["text/html"]


def grade_csp(record: Mapping[str, Any]) -> Grade:
    response = response_gate(record)
    if response is None:
        return _review(R.RESPONSE_UNCLASSIFIED)
    enforcing = header_values(response, "content-security-policy")
    report_only = header_values(response, "content-security-policy-report-only")
    facts = {
        "status": response["status"],
        "csp_headers": len(enforcing),
        "report_only_headers": len(report_only),
        "content_type": media_types(response),
    }
    if _masked(enforcing):
        return _review(R.MASKED_VALUE, **facts)
    if any(enforcing):
        return Grade(Verdict.PASS, R.CSP_ENFORCED, facts)
    html = _html(response)
    if html is None:
        return _review(R.DUPLICATE_HEADER, **facts)
    if not html:
        return _review(R.NOT_HTML, **facts)
    if response["status"] != 200:
        return _review(R.STATUS_NOT_APPLICABLE, **facts)
    body = complete_body(response)
    if body is None:
        return _review(R.RESPONSE_UNCLASSIFIED, **facts)
    meta = _MetaCsp()
    try:
        meta.feed(body)
        meta.close()
    except Exception:  # HTMLParser is lenient; anything it raises is "unclassified"
        return _review(R.RESPONSE_UNCLASSIFIED, **facts)
    if meta.found:
        return _review(R.CSP_META_ONLY, **facts)
    if report_only:
        return _review(R.CSP_REPORT_ONLY, **facts)
    return Grade(Verdict.FAIL, R.CSP_MISSING, facts)


def grade_x_content_type_options(record: Mapping[str, Any]) -> Grade:
    response = response_gate(record)
    if response is None:
        return _review(R.RESPONSE_UNCLASSIFIED)
    values = header_values(response, "x-content-type-options")
    facts = {"status": response["status"], "header": "x-content-type-options", "count": len(values)}
    if len(values) > 1:
        return _review(R.DUPLICATE_HEADER, **facts)
    if _masked(values):
        return _review(R.MASKED_VALUE, **facts)
    if values and values[0].lower() == "nosniff":
        return Grade(Verdict.PASS, R.XCTO_NOSNIFF, facts)
    body = response.get("body")
    has_body = (
        isinstance(body, Mapping) and body.get("state") == "captured" and bool(body.get("text"))
    )
    # Acceptance note N5: only a 2xx with a body is something a browser would sniff.
    if not 200 <= response["status"] < 300 or not has_body:
        return _review(R.STATUS_NOT_APPLICABLE, **facts)
    return Grade(Verdict.FAIL, R.XCTO_MISSING, facts)


def _frame_ancestors(policies: Sequence[str]) -> bool:
    for policy in policies:
        for directive in policy.split(";"):
            name, _, sources = directive.strip().partition(" ")
            if name.lower() == "frame-ancestors":
                tokens = sources.split()
                if tokens and "*" not in tokens:
                    return True
    return False


def grade_clickjacking(record: Mapping[str, Any]) -> Grade:
    response = response_gate(record)
    if response is None:
        return _review(R.RESPONSE_UNCLASSIFIED)
    frame_options = header_values(response, "x-frame-options")
    policies = header_values(response, "content-security-policy")
    facts = {
        "status": response["status"],
        "x_frame_options": len(frame_options),
        "csp_headers": len(policies),
        "content_type": media_types(response),
    }
    if _masked(frame_options) or _masked(policies):
        return _review(R.MASKED_VALUE, **facts)
    options = {value.upper() for value in frame_options}
    if len(options) > 1:
        return _review(R.DUPLICATE_HEADER, **facts)
    if options & {"DENY", "SAMEORIGIN"} or _frame_ancestors(policies):
        return Grade(Verdict.PASS, R.CLICKJACKING_PROTECTED, facts)
    html = _html(response)
    if html is None:
        return _review(R.DUPLICATE_HEADER, **facts)
    if not html:
        return _review(R.NOT_HTML, **facts)
    if response["status"] != 200:
        return _review(R.STATUS_NOT_APPLICABLE, **facts)
    return Grade(Verdict.FAIL, R.CLICKJACKING_UNPROTECTED, facts)


# --------------------------------------------------------------------------- CORS


def grade_cors(record: Mapping[str, Any], probe_origin: str) -> Grade:
    response = response_gate(record)
    request = record.get("request")
    if response is None or not isinstance(request, Mapping):
        return _review(R.RESPONSE_UNCLASSIFIED)
    # The probe is graded only when the stored request carried exactly the host's Origin.
    if header_values(request, "origin") != [probe_origin]:
        return _review(R.RESPONSE_UNCLASSIFIED)
    allow = header_values(response, "access-control-allow-origin")
    credentials = header_values(response, "access-control-allow-credentials")
    facts = {"status": response["status"], "acao": len(allow), "acac": len(credentials)}
    if len(allow) > 1 or len(credentials) > 1:
        return _review(R.DUPLICATE_HEADER, **facts)
    if _masked(allow + credentials):
        return _review(R.MASKED_VALUE, **facts)
    if not allow or allow[0] != probe_origin:
        facts["acao_is_wildcard"] = allow == ["*"]
        return Grade(Verdict.PASS, R.CORS_ORIGIN_NOT_REFLECTED, facts)
    if credentials == ["true"]:
        # The contract grader must agree (no copied predicate decides alone).
        rule = ContractRule(kind="cors_credentials")
        if _passive_grade(rule, _contract_sample(record)) == ("fail", ""):
            return Grade(Verdict.FAIL, R.CORS_CREDENTIALED_REFLECTION, facts)
        return _review(R.RESPONSE_UNCLASSIFIED, **facts)
    return _review(R.ORIGIN_REFLECTED_WITHOUT_CREDENTIALS, **facts)


# --------------------------------------------------------------------------- cookies


@dataclass(frozen=True, slots=True)
class _Cookie:
    name: str
    attributes: tuple[tuple[str, str], ...]  # (lower-case name, value) in order
    live: bool
    flag: PassiveReason | None  # why this header cannot be graded


def _cookie_date(value: str) -> datetime | None:
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    return parsed if parsed.tzinfo is not None else None


def _parse_cookie(value: str, response_date: datetime | None) -> _Cookie:
    pair, *parts = value.split(";")
    name, equals, cookie_value = pair.partition("=")
    name, cookie_value = name.strip(), cookie_value.strip()
    attributes = []
    for part in parts:
        if not part.strip():
            continue
        key, _, attribute_value = part.partition("=")
        attributes.append((key.strip().lower(), attribute_value.strip()))
    names = [key for key, _ in attributes]
    flag: PassiveReason | None = None
    if MASK in value:
        flag = R.MASKED_VALUE
    elif len(names) != len(set(names)):
        flag = R.DUPLICATE_ATTRIBUTE
    found = dict(attributes)
    live = bool(equals) and cookie_value not in ("", '""')
    if live and "max-age" in found:
        if not re.fullmatch(r"-?\d{1,12}", found["max-age"]):
            flag = flag or R.RESPONSE_UNCLASSIFIED
        elif int(found["max-age"]) <= 0:
            live = False
    elif live and "expires" in found:
        expires = _cookie_date(found["expires"])
        if expires is None:
            flag = flag or R.RESPONSE_UNCLASSIFIED
        elif response_date is None:
            flag = flag or R.EXPIRES_WITHOUT_DATE
        elif expires <= response_date:
            live = False
    return _Cookie(name, tuple(attributes), live, flag)


def grade_cookie(record: Mapping[str, Any], check: str, url: str) -> Grade:
    attribute = COOKIE_ATTRIBUTES[check]
    response = response_gate(record)
    if response is None:
        return _review(R.RESPONSE_UNCLASSIFIED)
    if attribute == "secure" and urlsplit(url).scheme != "https":
        return _review(R.NOT_APPLICABLE, scheme=urlsplit(url).scheme)
    dates = header_values(response, "date")
    response_date = _cookie_date(dates[0]) if len(dates) == 1 else None
    # is_session_like_set_cookie only selects candidates (F15): it is fail-closed and also true
    # for clearing headers, so liveness is decided here.
    cookies = [
        _parse_cookie(value, response_date)
        for value in header_values(response, "set-cookie")
        if is_session_like_set_cookie(value)
    ]
    facts: dict[str, Any] = {"status": response["status"], "session_like_cookies": len(cookies)}
    if not cookies:
        return _review(R.NOT_OBSERVED, **facts)
    live: dict[str, list[_Cookie]] = {}
    for cookie in cookies:
        if cookie.live and cookie.flag is None:
            live.setdefault(cookie.name, []).append(cookie)
    unique = {name: found[0] for name, found in live.items() if len(found) == 1}
    missing = sorted(
        name
        for name, cookie in unique.items()
        if not _has_attribute(cookie, attribute) and _contract_agrees(record, name, attribute)
    )
    facts["cookie_names"] = sorted(unique)
    if missing:
        facts["missing_on"] = missing
        return Grade(Verdict.FAIL, R.COOKIE_ATTRIBUTE_MISSING, facts)
    # M4 withheld the FAIL of a live cookie that does lack the flag (the contract grader also
    # counted another header of that name, such as a clearing one): never a PASS.
    withheld = sorted(
        name for name, cookie in unique.items() if not _has_attribute(cookie, attribute)
    )
    if withheld:
        facts["withheld_on"] = withheld
        cleared = {cookie.name for cookie in cookies if not cookie.live and cookie.flag is None}
        reason = R.COOKIE_CLEARED if cleared & set(withheld) else R.RESPONSE_UNCLASSIFIED
        return _review(reason, **facts)
    flags = [cookie.flag for cookie in cookies if cookie.flag is not None]
    if flags:
        return _review(flags[0], **facts)
    if len(unique) != len(live):
        return _review(R.DUPLICATE_HEADER, **facts)
    if unique:
        if attribute == "samesite" and any(
            dict(cookie.attributes)["samesite"].lower() not in ("strict", "lax", "none")
            for cookie in unique.values()
        ):
            return _review(R.RESPONSE_UNCLASSIFIED, **facts)
        return Grade(Verdict.PASS, R.COOKIE_ATTRIBUTE_PRESENT, facts)
    return _review(R.COOKIE_CLEARED, **facts)


def _has_attribute(cookie: _Cookie, attribute: str) -> bool:
    return any(name == attribute for name, _ in cookie.attributes)


def _contract_agrees(record: Mapping[str, Any], name: str, attribute: str) -> bool:
    """M4: a missing HttpOnly or Secure flag FAILs only when the contracts.py cookie grader
    also fails that cookie (it keeps the non-empty value guard). SameSite carries a value the
    contract grader compares as a whole token, so it is decided here alone."""
    if attribute == "samesite":
        return True
    rule = ContractRule(kind="cookie_attributes", cookie_name=name, present=(attribute,))
    return _passive_grade(rule, _contract_sample(record)) == ("fail", "")


# --------------------------------------------------------------------------- content rows


def _body_scalars(response: Mapping[str, Any], body: str):
    """(document parsed, [(key path, scalar)]) of a JSON body; (False, []) otherwise."""
    types = media_types(response)
    if len(types) != 1 or not _is_json_type(types[0]) or not body.strip():
        return False, []
    try:
        document = json_pairs(body)
    except (ValueError, RecursionError):
        return False, []
    return True, list(walk_scalars(document))


def grade_stack_trace(record: Mapping[str, Any], inputs: RunInputs) -> Grade:
    response = response_gate(record)
    if response is None:
        return _review(R.RESPONSE_UNCLASSIFIED)
    body = complete_body(response)
    if body is None:
        return _review(R.RESPONSE_UNCLASSIFIED, status=response["status"])
    status = response["status"]
    parsed, scalars = _body_scalars(response, body)
    # (matched text, JSON pointer or "", under an error key)
    matches: list[tuple[str, str, bool]] = []
    if parsed:
        for path, scalar in scalars:
            if isinstance(scalar, str):
                key = _nearest_key(path).replace("_", "").replace("-", "").lower()
                matches.extend(
                    (m.group(0), _pointer(path), key in ERROR_KEYS)
                    for m in TRACE_PATTERN.finditer(scalar)
                )
    else:
        matches.extend((m.group(0), "", False) for m in TRACE_PATTERN.finditer(body))
    facts: dict[str, Any] = {"status": status, "json": parsed, "matches": len(matches)}
    if not matches:
        return Grade(Verdict.PASS, R.STACK_TRACE_ABSENT, facts)
    shaped = [m for m in matches if status >= 500 or m[2]]
    facts["error_shaped"] = len(shaped)
    if not shaped:
        return _review(R.TRACE_IN_CONTENT, **facts)
    witnesses = [m for m in shaped if not inputs.contains_text(m[0])]
    if not witnesses:
        return _review(R.REFLECTED_RUN_INPUT, **facts)
    # Known run input explains no witness; with history missing, neither can be ruled out.
    if not inputs.trace_inputs_complete:
        return _review(R.RUN_INPUT_UNAVAILABLE, **facts)
    facts["pointers"] = sorted({pointer for _, pointer, _ in witnesses if pointer})
    facts["kind"] = sorted(
        {"python" if text.startswith("Traceback") else "java" for text, _, _ in witnesses}
    )
    return Grade(Verdict.FAIL, R.STACK_TRACE_DISCLOSED, facts)


def _hash_value(value: str) -> bool:
    return any(pattern.fullmatch(value) for pattern in _HASH_FORMATS)


def grade_credential(
    record: Mapping[str, Any],
    secrets: Sequence[str],
    inputs: RunInputs,
) -> Grade:
    response = response_gate(record)
    if response is None:
        return _review(R.RESPONSE_UNCLASSIFIED)
    body = complete_body(response)
    if body is None:
        return _review(R.RESPONSE_UNCLASSIFIED, status=response["status"])
    declared = tuple(dict.fromkeys(s for s in secrets if isinstance(s, str) and s))
    parsed, scalars = _body_scalars(response, body)
    # (raw value, reason if FAIL, pointer) candidates and REVIEW reasons seen.
    fails: list[tuple[str, PassiveReason, str]] = []
    reviews: list[PassiveReason] = []
    matched: list[str] = []
    name_only: list[str] = []
    if parsed:
        for path, scalar in scalars:
            if isinstance(scalar, bool) or scalar is None:
                continue
            if isinstance(scalar, int):
                text = str(scalar)
            elif isinstance(scalar, str):
                text = scalar
            else:
                continue
            key = _nearest_key(path)
            credential_key = is_credential_field(key)
            hits = [secret for secret in declared if text == secret]
            for secret in hits:
                matched.append(secret)
                if not is_short_secret(secret) or credential_key:
                    fails.append((secret, R.CREDENTIAL_VALUE_DISCLOSED, _pointer(path)))
                else:
                    reviews.append(R.SHORT_SECRET_AMBIGUOUS)
            if (
                not hits
                and isinstance(scalar, str)
                and any(t in _HASH_FIELD_TOKENS for t in name_tokens(key))
                and _hash_value(scalar)
            ):
                matched.append(scalar)
                fails.append((scalar, R.CREDENTIAL_HASH_DISCLOSED, _pointer(path)))
            elif not hits and credential_key and text.strip() and MASK not in text:
                name_only.append(_pointer(path))
    else:
        for secret in declared:
            if token_hit(body, secret):
                matched.append(secret)
                if is_short_secret(secret):
                    reviews.append(R.SHORT_SECRET_AMBIGUOUS)
                else:
                    fails.append((secret, R.CREDENTIAL_VALUE_DISCLOSED, ""))
    facts: dict[str, Any] = {
        "status": response["status"],
        "json": parsed,
        "declared_secrets": len(declared),
        "matches": len(matched),
    }
    matched_secrets = tuple(dict.fromkeys(matched))
    if fails:
        witnesses = [f for f in fails if not inputs.contains_secret(f[0])]
        if witnesses and not inputs.complete:
            return Grade(Verdict.REVIEW, R.RUN_INPUT_UNAVAILABLE, facts, matched_secrets)
        if witnesses:
            facts["pointers"] = sorted({pointer for _, _, pointer in witnesses if pointer})
            reason = (
                R.CREDENTIAL_VALUE_DISCLOSED
                if any(r is R.CREDENTIAL_VALUE_DISCLOSED for _, r, _ in witnesses)
                else R.CREDENTIAL_HASH_DISCLOSED
            )
            return Grade(Verdict.FAIL, reason, facts, matched_secrets)
        reviews.insert(0, R.REFLECTED_RUN_INPUT)
    if reviews:
        return Grade(Verdict.REVIEW, reviews[0], facts, matched_secrets)
    if not parsed:
        return Grade(Verdict.REVIEW, R.BODY_NOT_JSON, facts, matched_secrets)
    if name_only:
        facts["pointers"] = sorted(set(name_only))
        return Grade(Verdict.REVIEW, R.SENSITIVE_FIELD_NAME_ONLY, facts, matched_secrets)
    if not declared:
        return Grade(Verdict.REVIEW, R.NO_DECLARED_SECRET, facts, matched_secrets)
    return Grade(Verdict.PASS, R.CREDENTIAL_VALUE_ABSENT, facts, matched_secrets)


# --------------------------------------------------------------------------- dispatch


def grade(
    check: str,
    record: Mapping[str, Any],
    *,
    url: str,
    probe_origin: str = "",
    secrets: Sequence[str] = (),
    inputs: RunInputs | Callable[[], RunInputs] = RunInputs(),
) -> Grade:
    """Grade one fresh host capture for one check string of `PASSIVE_HTTP_CHECKS`."""
    resolve = inputs if callable(inputs) else (lambda: inputs)
    if check == "missing_hsts":
        return grade_hsts(record, url)
    if check == "missing_csp":
        return grade_csp(record)
    if check == "missing_x_content_type_options":
        return grade_x_content_type_options(record)
    if check == "missing_clickjacking_protection":
        return grade_clickjacking(record)
    if check == "cors_credentialed_origin_reflection":
        return grade_cors(record, probe_origin)
    if check in COOKIE_ATTRIBUTES:
        return grade_cookie(record, check, url)
    if check == "debug_stack_trace_disclosure":
        return grade_stack_trace(record, resolve())
    if check == "credential_value_disclosure":
        return grade_credential(record, secrets, resolve())
    raise ValueError(f"unknown passive check {check!r}")


__all__ = [
    "COOKIE_ATTRIBUTES",
    "CREDENTIAL_FIELD_TOKENS",
    "ERROR_KEYS",
    "HEADER_CHECKS",
    "SHORT_SECRET_LENGTH",
    "TRACE_INPUT_MARKERS",
    "TRACE_PATTERN",
    "Grade",
    "PassiveReason",
    "RetiredInput",
    "RunInputs",
    "grade",
    "is_credential_field",
    "retired_input",
    "token_hit",
]
