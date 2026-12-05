"""The recorded request a machine oracle call is rebuilt from."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from base_harness.redaction import MASK, is_sensitive_name, mask_known_secrets, mask_text
from base_harness.tools.transactions import REFERENCE_KEY, TransactionStore
from base_harness.types import ToolContext

# The only request headers copied from a record. Credentials never are: authentication
# enters through an auth context.
REPLAY_HEADERS: tuple[str, ...] = ("Accept", "Accept-Language", "X-Requested-With")

BASELINE_NOT_FOUND = "BASELINE_NOT_FOUND"
BASELINE_AMBIGUOUS = "BASELINE_AMBIGUOUS"
BASELINE_NOT_A_REAL_EXCHANGE = "BASELINE_NOT_A_REAL_EXCHANGE"
BASELINE_METHOD_UNSUPPORTED = "BASELINE_METHOD_UNSUPPORTED"
BASELINE_OUT_OF_SCOPE = "BASELINE_OUT_OF_SCOPE"
TARGET_PARAM_NOT_FOUND = "TARGET_PARAM_NOT_FOUND"
TARGET_PARAM_REPEATED = "TARGET_PARAM_REPEATED"


@dataclass(frozen=True, slots=True)
class BaselineRequest:
    """One recorded normal request, reduced to what the host may replay.

    It holds no credential: `headers` is the fixed allowlist of non-secret request headers,
    and authentication enters only through an auth context the gateway injects in process."""

    call_id: str
    owned: bool  # False: a read-only reference copy of another worker's record
    method: str
    scheme: str
    host: str
    port: int
    path: str  # as it appears in the recorded URL (still percent-encoded)
    query: tuple[tuple[str, str], ...]  # decoded name/value pairs, in recorded order
    headers: tuple[tuple[str, str], ...]  # allowlisted names only
    status: int  # the recorded response status
    content_type: str

    @property
    def origin(self) -> str:
        """Scheme and authority of the real target, with the port only when it is not default."""
        default = {"http": 80, "https": 443}.get(self.scheme)
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}" + ("" if self.port == default else f":{self.port}")

    @property
    def url_without_query(self) -> str:
        return f"{self.origin}{self.path or '/'}"

    def value_of(self, name: str) -> str | None:
        """The recorded value of a query parameter that occurs exactly once, else None."""
        values = [value for key, value in self.query if key == name]
        return values[0] if len(values) == 1 else None


@dataclass(frozen=True, slots=True)
class BaselineError:
    """Why no baseline was resolved. A tool error the model may correct; nothing was sent."""

    code: str
    detail: str


def _glob(pattern: str, value: str) -> bool:
    """Whole-string match where `*` stands for any run of characters."""
    head, *rest = pattern.split("*")
    if not rest:
        return pattern == value
    if not value.startswith(head):
        return False
    position = len(head)
    for part in rest[:-1]:
        found = value.find(part, position)
        if found < 0:
            return False
        position = found + len(part)
    tail = rest[-1]
    return len(value) - position >= len(tail) and value.endswith(tail)


def _port(parts: Any) -> int | None:
    try:
        return parts.port or {"http": 80, "https": 443}.get(parts.scheme.lower())
    except ValueError:
        return None


def in_approved_scope(approval_url: str, url: str) -> bool:
    """Same scheme, host and port as the approval URL, and a path its pattern covers."""
    approved, actual = urlsplit(approval_url), urlsplit(url)
    return (
        approved.scheme.lower() in {"http", "https"}
        and approved.scheme.lower() == actual.scheme.lower()
        and bool(approved.hostname)
        and (approved.hostname or "").lower() == (actual.hostname or "").lower()
        and _port(approved) is not None
        and _port(approved) == _port(actual)
        and _glob(approved.path or "/", actual.path or "/")
    )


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


def resolve_baseline(
    store: TransactionStore,
    context: ToolContext,
    arguments: Mapping[str, Any],
    spec: Any,
    *,
    approval_url: str,
    methods: Sequence[str] = ("GET",),
) -> BaselineRequest | BaselineError:
    """Turn `baseline_call_id` into the request the host may replay (design 5.3).

    This worker's own record first, else a read-only reference to another worker's record of
    the same run (masked, scope-checked by the store). Reads only: nothing is sent."""
    call_id = str(arguments["baseline_call_id"])
    target_param = str(arguments["target_param"])
    record: Mapping[str, Any] | None = store.get(context.run_id, call_id)
    owned = record is not None
    if record is None:
        record, reason = store.resolve_reference(
            context.run_id, call_id, arguments.get("source_worker_run_id")
        )
        if record is None:
            if reason.startswith("ambiguous"):
                return BaselineError(BASELINE_AMBIGUOUS, reason)
            if "outside this run's objective scope" in reason:
                return BaselineError(BASELINE_OUT_OF_SCOPE, reason)
            return BaselineError(BASELINE_NOT_FOUND, reason)
    owned = owned and REFERENCE_KEY not in record

    request, response = record.get("request"), record.get("response")
    execution = record.get("execution")
    status = response.get("status") if isinstance(response, Mapping) else None
    if (
        record.get("synthetic")
        or not isinstance(request, Mapping)
        or type(status) is not int
        or not 200 <= status <= 599
        or not isinstance(execution, Mapping)
        or execution.get("error") is not None
        or execution.get("timeout")
    ):
        return BaselineError(
            BASELINE_NOT_A_REAL_EXCHANGE,
            "the baseline must be a recorded request with a real HTTP response",
        )
    url = request.get("url")
    parts = urlsplit(url) if isinstance(url, str) else None
    if (
        parts is None
        or parts.scheme.lower() not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or _port(parts) is None
    ):
        return BaselineError(
            BASELINE_NOT_A_REAL_EXCHANGE, "the baseline URL is not a plain HTTP(S) URL"
        )
    method = str(request.get("method", "")).upper()
    if method not in spec.methods or method not in methods:
        return BaselineError(
            BASELINE_METHOD_UNSUPPORTED,
            f"oracle kind {spec.kind} replays {'/'.join(spec.methods)} requests only",
        )
    if not in_approved_scope(approval_url, url):
        return BaselineError(
            BASELINE_OUT_OF_SCOPE, "the baseline request is outside the approved oracle scope"
        )
    raw_query = request.get("query")
    if not isinstance(raw_query, Sequence) or isinstance(raw_query, str) or not all(
        isinstance(item, Mapping)
        and isinstance(item.get("name"), str)
        and isinstance(item.get("value"), str)
        for item in raw_query
    ):
        return BaselineError(BASELINE_NOT_A_REAL_EXCHANGE, "the baseline query is not recorded")
    query = tuple((item["name"], item["value"]) for item in raw_query)
    occurrences = sum(1 for name, _ in query if name == target_param)
    if occurrences == 0:
        return BaselineError(
            TARGET_PARAM_NOT_FOUND, "target_param is not a query parameter of the baseline"
        )
    if occurrences > 1:
        return BaselineError(
            TARGET_PARAM_REPEATED, "target_param occurs more than once in the baseline query"
        )
    headers = tuple(
        (name, value)
        for name in REPLAY_HEADERS
        if (value := _header(request.get("headers"), name)) and MASK not in value
    )
    return BaselineRequest(
        call_id=call_id,
        owned=owned,
        method=method,
        scheme=parts.scheme.lower(),
        host=parts.hostname.lower(),
        port=int(_port(parts) or 0),
        path=parts.path or "/",
        query=query,
        headers=headers,
        status=status,
        content_type=_header(response.get("headers"), "Content-Type"),
    )


_BASE64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


def _is_jwt(segment: str) -> bool:
    parts = segment.split(".")
    return (
        len(parts) == 3
        and parts[0].startswith("eyJ")
        and len(parts[0]) >= 11
        and len(parts[1]) >= 8
        and all(set(part) <= _BASE64URL for part in parts)
    )


def path_holds_secret(path: str, known_secrets: Sequence[str] = ()) -> bool:
    """True when the URL path carries a secret the host can recognise.

    Recognised, in the path as recorded and percent-decoded, whole and segment by segment: a
    known secret of the run or of the baseline record (`/reset/<token>` when the token is
    one), anything the redaction rules mask, a JSON Web Token, and a path parameter with a
    credential name (`;jsessionid=...`). An opaque token that is registered nowhere and is
    no credential of the record cannot be told from an object ID and is not recognised."""
    whole = {path, unquote(path)}
    segments = {segment for form in whole for segment in form.split("/") if segment}
    for form in whole | segments:
        if mask_known_secrets(form, known_secrets) != form or mask_text(form) != form:
            return True
    for segment in segments:
        if _is_jwt(segment):
            return True
        for parameter in segment.split(";")[1:]:
            name, separator, value = parameter.partition("=")
            if separator and value and (is_sensitive_name(name) or "session" in name.lower()):
                return True
    return False


def is_replayable(baseline: BaselineRequest, known_secrets: Sequence[str] = ()) -> bool:
    """False when the host must not rebuild the request for a child process: a masking mark
    stands where a value the replay needs was (a reference copy), or the path itself holds a
    secret. The path is given to the child and written into the capsule, unlike credentials,
    so a secret in it has no safe way through."""
    return (
        MASK not in baseline.path
        and not any(MASK in name or MASK in value for name, value in baseline.query)
        and not path_holds_secret(baseline.path, known_secrets)
    )
