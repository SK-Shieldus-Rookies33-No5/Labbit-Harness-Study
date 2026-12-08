"""범용 sqlmap SQLi 검사 Tool.

OWASP Benchmark 사례, 정답 라벨, 특정 DBMS 오류 문구를 알지 않는다. 승인된 HTTP 요청 하나를
외부 sqlmap 실행기에 전달하고 JSON 판정과 HAR 원문을 공통 Finding/Transaction 계약으로 바꾼다.
오류·Boolean·UNION 기법과 그 셋을 한 번에 도는 `auto`만 제공한다. 시간 기반(T)과 스택 쿼리(S)
기법은 의도적으로 인터페이스에서 제외한다.

주입 지점은 이름 있는 파라미터 하나(쿼리·폼·JSON·헤더) 또는 URL 경로 세그먼트 하나다. 요청은
직접 적거나(`url`/`method`) 이 실행에 기록된 정상 요청(`baseline_call_id`)에서 호스트가 읽는다.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import json
import math
import os
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import InitVar, asdict, dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qsl, quote, unquote_plus, unquote_to_bytes, urlsplit, urlunsplit

from base_harness.redaction import binds_recorded_context, harvest_record_secrets, is_sensitive_name
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.refusal import (
    INPUT_REJECTION_STATUSES,
    names_a_waf,
    rejected_like_control,
)
from base_harness.tools.transactions import REFERENCE_KEY, SCHEMA_VERSION, TransactionStore
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict

# sqlmap --technique letters. Only error (E), boolean (B) and UNION (U) probes are offered;
# `auto` runs those three in one call. Time-based (T), stacked (S) and inline (Q) are prohibited.
_TECHNIQUES = {"error": "E", "boolean": "B", "union": "U", "auto": "EBU"}
_PERMITTED_TECHNIQUE_LETTERS = frozenset("EBU")
if any(set(letters) - _PERMITTED_TECHNIQUE_LETTERS for letters in _TECHNIQUES.values()):
    raise RuntimeError("sqlmap technique table offers a prohibited technique")
_SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "x-api-key"}
_MASK = "[masked]"
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_PARAMETER = re.compile(r"^[^,\s=\x00-\x1f\x7f]+$")
_SAFE_COMPONENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SENSITIVE_NAME = re.compile(r"(?:passw(?:or)?d|token|secret|api[_-]?key|session|auth)", re.I)
_CLEANUP_GRACE_S = 5.0
_MAX_PATH_SEGMENT_INDEX = 63
# Headers sqlmap must not be pointed at: credentials and the ones the gateway owns.
_UNTESTABLE_HEADERS = _SECRET_HEADERS | {
    "host", "content-length", "connection", "content-type", "transfer-encoding",
}
# Request headers of a recorded baseline the host may carry into the scan. Credentials never
# come from the record: they come from `auth_context_id` or an explicit header.
_BASELINE_HEADERS = (
    "content-type", "accept", "accept-language", "user-agent", "referer", "origin",
    "x-requested-with",
)
_RECORD_MASKS = (_MASK, "[redacted]")
# sqlmap -p aliases that select a header place (lib/core/settings.py USER_AGENT_ALIASES,
# REFERER_ALIASES): `-p ua` would inject into User-Agent besides any query field named `ua`.
# The real header names (`user-agent`, `referer`) stay testable and are counted as headers.
_SQLMAP_HEADER_ALIASES = frozenset({"ua", "useragent", "ref", "referrer"})
# Responses that mean the scanner did not exercise the input: unauthenticated, forbidden,
# not acceptable (a filter's refusal), proxy-auth, rate-limited. 5xx is handled alongside
# (a server or gateway failure).
_BLOCKED_STATUSES = frozenset({401, 403, 406, 407, 429})
# Byte sequences that some servers or frameworks normalise into a dot or a separator:
# overlong UTF-8 (2- and 3-byte) and fullwidth forms of '.', '/' and '\\'.
_ESCAPING_SEQUENCES = (
    b"/", b"\\",
    b"\xc0\xae", b"\xc0\xaf", b"\xc1\x9c",
    b"\xe0\x80\xae", b"\xe0\x80\xaf", b"\xe0\x81\x9c",
    b"\xef\xbc\x8e", b"\xef\xbc\x8f", b"\xef\xbc\xbc",
)
_PERCENT_U_ESCAPE = re.compile(rb"%u(?:002e|002f|005c|ff0e|ff0f|ff3c)", re.I)
# The host's benign control: one request after the scan, with the injection point set to an
# inert alphanumeric value, sent when probes were refused (403/406) while the baseline was not.
# The same refusal for it means the application rejects the input form, not the attack.
_CONTROL_VALUE = "bhctl7319"
_CONTROL_COMMENT = "base-harness benign control"
_CONTROL_SUFFIX = ".control"
# A recorded baseline answered with one of these is not scanned: sqlmap stops on a failing
# original request (404 prompts and --batch quits) and a negative would prove nothing.
_UNUSABLE_BASELINE_FROM = 400
# Seconds the control needs at least; with less left before the scan deadline it is not sent.
_CONTROL_MIN_TIME_S = 1.0
# Request headers a control may carry, and persist in clear, when no credential is involved.
# Origin, Referer and X-Requested-With are left out: an application may trust them as a
# credential (CSRF or same-origin checks), so a changed-path control refuses them and the
# control HAR masks them.
_CONTROL_SAFE_HEADERS = frozenset({"accept", "accept-language", "user-agent", "content-type"})


def sqlmap_scan_tool(
    store: TransactionStore,
    *,
    executable: Path,
    artifact_root: Path,
    auth_store: AuthContextStore | None = None,
    max_request_cap: int = 100,
    timeout_s: float = 600,
) -> ToolSpec:
    """승인된 단일 요청을 오류·불리언·UNION 기반으로 검사하는 ToolSpec을 만든다."""

    if max_request_cap < 1:
        raise ValueError("max_request_cap must be positive")

    def resolve(arguments: dict[str, Any], context: ToolContext) -> dict[str, Any]:
        resolved = _resolve_request(store, arguments, context)
        # An auth context the handler could not inject must not cost an approval. The id is
        # not echoed: a free-form context name can itself be a credential.
        # It must also be usable here: this run, the scanned origin, not invalidated.
        context_id = resolved.get("auth_context_id")
        if context_id is not None and (
            auth_store is None
            or not auth_store.usable_for(
                context_id, run_id=store.cookie_run_id(context.run_id), origin=resolved["url"]
            )
        ):
            raise ValueError("auth_context_id does not name an auth context of this run")
        return resolved

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        # The executor already resolved the call before the policy guard saw it; resolving
        # again is idempotent and refuses a URL or method that differs from the baseline.
        arguments = resolve(arguments, context)
        scan_arguments = {k: v for k, v in arguments.items() if k != "auth_context_id"}
        if "auth_context_id" in arguments:
            if auth_store is None:
                return ToolOutput("auth context is unavailable", is_error=True)
            scan_arguments["headers"] = auth_store.inject(
                arguments["auth_context_id"], arguments["url"],
                dict(arguments.get("headers", {})),
            )
        _validate_arguments(scan_arguments, urlsplit(arguments["url"]))
        directory = _artifact_directory(artifact_root, context.run_id, context.call_id)
        if directory.exists():
            return ToolOutput(f"artifact directory already exists: {directory}", is_error=True)
        directory.mkdir(parents=True)
        request_limit = min(arguments["max_requests"], max_request_cap)
        context_id = arguments.get("auth_context_id")

        def control_allowed() -> bool:
            # The scan may have outlived its auth context: a control is sent with the injected
            # credentials only while that context is still usable for this run and origin.
            return context_id is None or (
                auth_store is not None
                and auth_store.usable_for(
                    context_id, run_id=store.cookie_run_id(context.run_id),
                    origin=arguments["url"],
                )
            )

        # Once the scan reaches the gateway it may forward traffic even if the HAR ends up
        # absent or unparsable. Run-secret coverage stays complete only when the raw HAR
        # attested every forwarded request and its secrets were registered; every other path
        # after launch, an exception included, marks the coverage incomplete. A failure before
        # launch (a missing executable) sent nothing and leaves the coverage as it was.
        launched = attested = registered = False

        def on_launch() -> None:
            nonlocal launched
            launched = True

        def on_raw_secrets(secrets: tuple[str, ...]) -> None:
            # Called before the raw HAR is sanitized or any artifact is written, so a later
            # failure still leaves every harvested credential excluded.
            nonlocal registered
            if secrets:
                store.register_run_secrets(context.run_id, *secrets)
            registered = True

        try:
            result = _run_scan(
                scan_arguments,
                context,
                executable=executable,
                directory=directory,
                request_limit=request_limit,
                scan_timeout_s=timeout_s,
                control_allowed=control_allowed,
                on_launch=on_launch,
                on_raw_secrets=on_raw_secrets,
            )
            # A scan that returned a result ran, whether or not it reported its launch.
            launched = True
            if result.raw_secrets is not None:
                if not registered:
                    on_raw_secrets(result.raw_secrets)
                attested = True
            records = _import_har(
                result.har, store, context, result.techniques,
                provenance="pre_attested" if attested else "sanitized",
                primary_index=result.primary_index,
            )
        finally:
            if launched and not attested:
                store.mark_run_secret_coverage_incomplete(context.run_id)
        # Every value the auth context injected is a secret of the finding as well, whatever
        # its header is named: an opaque header may carry the credential.
        supplied = arguments.get("headers", {})
        injected = [
            str(value)
            for name, value in scan_arguments.get("headers", {}).items()
            if value and supplied.get(name) != value
            and len(str(value)) >= _MIN_AUTH_CREDENTIAL
        ]
        finding = _finding(
            arguments, result, records,
            secrets=_sensitive_values(scan_arguments) + injected,
        )
        summary = {
            "verdict": finding.verdict,
            "reason_code": finding.reason_code,
            "requests": result.request_count,
            "return_code": result.return_code,
            "techniques": result.techniques,
            "artifacts": str(directory),
        }
        return ToolOutput(
            json.dumps(summary, ensure_ascii=False),
            findings=(finding,),
            verifier_artifact_sha256=result.manifest_sha256,
        )

    return ToolSpec(
        name="sqlmap_sqli_scan",
        description=(
            "Run one approved, bounded active SQL injection scan with sqlmap and RECORD exactly "
            "one PASS, FAIL, or REVIEW finding. technique: auto (error+boolean+UNION in one "
            "call), error, boolean, or union; time-based and stacked-query testing are "
            "unavailable. Name exactly one injection point: parameter (a query, form, JSON, or "
            "header name) or path_segment_index (0-based non-empty URL path segment). Give the "
            "request as url+method (with headers/body), or as baseline_call_id of a recorded "
            "normal request, from which the host reads URL, method, body and non-secret "
            "headers. Stores sanitized HAR/JSON/console artifacts and imports HTTP exchanges "
            "into the common transaction store. Do not call report_finding after this tool."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "minLength": 1},
                "method": {"type": "string", "enum": ["GET", "POST"]},
                "baseline_call_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": (
                        "Recorded normal request to scan instead of url/method/body. "
                        "url and method may be omitted; if given they must equal the record."
                    ),
                },
                "source_worker_run_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 64,
                    "description": "Earlier worker that captured baseline_call_id, if any.",
                },
                "headers": {
                    "type": "object",
                    "propertyNames": {
                        "type": "string",
                        "pattern": r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$",
                    },
                    "additionalProperties": {
                        "type": "string",
                        "pattern": r"^[^\r\n\u0000]*$",
                    },
                    "default": {},
                },
                "auth_context_id": {"type": "string", "minLength": 1},
                "body": {"type": "string", "default": ""},
                "parameter": {
                    "type": "string",
                    "minLength": 1,
                    "pattern": r"^[^,\s=\u0000-\u001f\u007f]+$",
                },
                "path_segment_index": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": _MAX_PATH_SEGMENT_INDEX,
                    "description": (
                        "0-based index of the non-empty URL path segment to test, instead of "
                        "parameter (/api/users/5 -> 2 tests the 5)."
                    ),
                },
                "technique": {"type": "string", "enum": sorted(_TECHNIQUES)},
                "level": {"type": "integer", "minimum": 1, "maximum": 3, "default": 1},
                "sensitive_values": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "uniqueItems": True,
                    "default": [],
                    "description": "Additional exact values to mask in durable artifacts.",
                },
                "ca_bundle": {
                    "type": "string",
                    "default": "",
                    "description": "Optional CA bundle for HTTPS targets; system trust is default.",
                },
                "max_requests": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": max_request_cap,
                },
            },
            # url+method or baseline_call_id, and parameter or path_segment_index: checked by
            # `resolve_arguments` before the policy guard, so the schema stays flat.
            "required": ["technique", "max_requests"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        timeout_s=timeout_s + _CLEANUP_GRACE_S,
        url_params=("url",),
        path_params=("ca_bundle",),
        resolve_arguments=resolve,
    )


def _resolve_request(
    store: TransactionStore, arguments: dict[str, Any], context: ToolContext
) -> dict[str, Any]:
    """Turn a call into the direct form (`url`, `method`, headers, body). Reads only.

    A direct call is returned unchanged. With `baseline_call_id` the URL and method come from
    the recorded request: this worker's own capture first, else a read-only, scope-checked
    reference to an earlier worker's capture of the same run. The policy guard then checks the
    resolved URL and method exactly as it checks a direct call."""
    if ("parameter" in arguments) == ("path_segment_index" in arguments):
        raise ValueError("give exactly one of parameter or path_segment_index")
    if "baseline_call_id" not in arguments:
        if "source_worker_run_id" in arguments:
            raise ValueError("source_worker_run_id is only valid with baseline_call_id")
        if "url" not in arguments or "method" not in arguments:
            raise ValueError("url and method are required unless baseline_call_id is given")
        # Refuse a call the handler would refuse before the guard can spend an approval on it.
        _validate_arguments(arguments, urlsplit(arguments["url"]))
        return arguments
    call_id = arguments["baseline_call_id"]
    record: Any = store.get(context.run_id, call_id)
    if record is None:
        record, reason = store.resolve_reference(
            context.run_id, call_id, arguments.get("source_worker_run_id")
        )
        if record is None:
            raise ValueError(f"baseline_call_id could not be resolved: {reason}")
    request = record.get("request")
    response = record.get("response")
    execution = record.get("execution")
    status = response.get("status") if isinstance(response, dict) else None
    if (
        record.get("synthetic")
        or not isinstance(request, dict)
        or type(status) is not int
        or not 100 <= status <= 599
        or not isinstance(execution, dict)
        or execution.get("error") is not None
        or execution.get("timeout")
    ):
        raise ValueError("the baseline must be a recorded request with a real HTTP response")
    if status >= _UNUSABLE_BASELINE_FROM:
        raise ValueError(
            f"the baseline call was answered with HTTP {status}; a scan needs a baseline the "
            "application answers normally (2xx or 3xx): sqlmap stops on a not-found original "
            "response, and probes compared with an error response cannot show a differential. "
            "Record the request again with values that return a normal result (for example an "
            "existing record) and scan that call; nothing was sent"
        )
    url = request.get("url")
    method = str(request.get("method", "")).upper()
    if not isinstance(url, str) or not url or any(mask in url for mask in _RECORD_MASKS):
        raise ValueError("the baseline URL is masked or missing; pass url and method directly")
    for name, recorded in (("url", url), ("method", method)):
        if name in arguments and arguments[name] != recorded:
            raise ValueError(
                f"{name} differs from the baseline transaction; omit it or use the recorded value"
            )
    resolved = {**arguments, "url": url, "method": method}
    if "body" not in arguments:
        body = request.get("body")
        captured = isinstance(body, dict) and body.get("state") == "captured"
        text = str(body.get("text", "")) if captured else ""
        if (captured and body.get("truncated")) or any(mask in text for mask in _RECORD_MASKS):
            raise ValueError("the baseline body is truncated or masked; pass body explicitly")
        resolved["body"] = text
    explicit = dict(arguments.get("headers", {}))
    taken = {name.lower() for name in explicit}
    carried: dict[str, str] = {}
    recorded_headers = request.get("headers")
    for item in recorded_headers if isinstance(recorded_headers, list) else []:
        if not isinstance(item, dict):
            continue
        name, value = str(item.get("name", "")), str(item.get("value", ""))
        lowered = name.lower()
        if (
            lowered in _BASELINE_HEADERS
            and lowered not in taken
            and _HEADER_NAME.fullmatch(name)
            and not any(char in value for char in "\r\n\x00")
            and not any(mask in value for mask in _RECORD_MASKS)
            # A `*` would become a second injection point (an Accept of `image/*`).
            and "*" not in value.replace("*/*", "")
        ):
            carried[name] = value
            taken.add(lowered)
    resolved["headers"] = {**carried, **explicit}
    # The run the durable copy's context_ref was issued under: the capturing worker's.
    reference = record.get(REFERENCE_KEY)
    # Fail closed: a reference without its source worker binds no masked context (no
    # substitute run is guessed for the context_ref).
    if isinstance(reference, dict):
        scope = str(reference.get("source_worker_run_id") or "").strip()
    else:
        scope = context.run_id
    _require_baseline_credentials(request, arguments, taken, scope)
    # Same pre-guard refusal as a direct call: a recorded PUT, a non-HTTP URL or a parameter
    # absent from the record must not reach the approval ledger.
    _validate_arguments(resolved, urlsplit(url))
    return resolved


def _require_baseline_credentials(
    request: dict[str, Any], arguments: dict[str, Any], given_headers: set[str],
    context_scope: str = "",
) -> None:
    """Never scan a credentialed baseline without credentials. The record's own credential
    values are not carried, so the call must name the same auth context, or the credential
    headers explicitly; otherwise the scan would silently run unauthenticated.

    An own record holds the raw context id; another worker's (durable, masked) record holds
    the mask and a context_ref, matched against the given id under `context_scope`. The
    recorded id is never echoed: a free-form context name can itself be a credential."""
    recorded_context = request.get("auth_context_id")
    if recorded_context:
        if not binds_recorded_context(
            request, arguments.get("auth_context_id"), context_scope
        ):
            raise ValueError(
                "the baseline was sent with an auth context; pass the auth_context_id it was "
                "sent with so the scan keeps the baseline's credentials"
            )
        return
    if "auth_context_id" in arguments:
        return
    recorded_headers = request.get("headers")
    credentials = {
        str(item.get("name", "")).lower()
        for item in (recorded_headers if isinstance(recorded_headers, list) else [])
        if isinstance(item, dict) and _credential_header(item)
    }
    missing = sorted(credentials - given_headers)
    if missing:
        raise ValueError(
            f"the baseline carried credential headers ({', '.join(missing)}) that are never "
            "copied from the record; pass auth_context_id or those headers explicitly"
        )


def _credential_header(item: dict[str, Any]) -> bool:
    """A recorded request header the scan must not silently lose: a standard credential
    header, one named like a credential (`X-Auth-Token`, `X-CSRF-Token`), or one whose value
    the record's redaction masked. The headers the host carries itself are not credentials."""
    name, value = str(item.get("name", "")), str(item.get("value", ""))
    lowered = name.lower()
    if lowered in _BASELINE_HEADERS:
        return False
    return (
        lowered in _SECRET_HEADERS
        or is_sensitive_name(name)
        or any(mask in value for mask in _RECORD_MASKS)
    )


class _RawSecretsSlot:
    """Private storage for `_ScanResult.raw_secrets`, outside the dataclass fields.

    Not a field, so `repr`, `dataclasses.fields`/`asdict` and `to_jsonable` never see it, and a
    slot, so there is no `__dict__` (`vars(result)`) to carry it either."""

    __slots__ = ("_raw_secrets",)


@dataclass(slots=True, kw_only=True, frozen=True, eq=False)
class _ScanResult(_RawSecretsSlot):
    """What one sqlmap run left behind, as `_finding` and the tool handler read it.

    Frozen: nothing assigns a field after `_run_scan` builds it. `eq=False` keeps the identity
    comparison and hash the plain class had. `raw_secrets` is an init-only value read back
    through a property: it holds cleartext credentials, so it is not a field and no repr,
    `asdict` or `to_jsonable` of the result can emit it."""

    report: dict[str, Any] | None
    console: str
    har: dict[str, Any] | None
    request_count: int
    return_code: int
    timed_out: bool
    budget_exceeded: bool
    scope_violation: str
    transport_mismatch: bool
    techniques: list[dict[str, Any]]
    version: str
    directory: Path
    # SHA-256 of the manifest.json bytes as written: the per-call artifact digest.
    manifest_sha256: str = ""
    # Secrets harvested from the raw (unsanitized) HAR when it attests every request the
    # gateway forwarded; None when it cannot (absent, unparsable, short, or a timeout).
    # Init-only: stored in the private slot, read through the `raw_secrets` property below.
    raw_secrets: InitVar[tuple[str, ...] | None] = None
    # The HAR entry the report payload names, matched on the raw HAR before masking.
    primary_index: int | None = None

    def __post_init__(self, raw_secrets: tuple[str, ...] | None) -> None:
        object.__setattr__(self, "_raw_secrets", raw_secrets)


def _scan_raw_secrets(result: _ScanResult) -> tuple[str, ...] | None:
    return result._raw_secrets


# The InitVar default left `raw_secrets = None` on the class; the generated `__init__` keeps
# its own copy of that default, so the class attribute is free for the read-only property.
_ScanResult.raw_secrets = property(_scan_raw_secrets)  # type: ignore[assignment,method-assign]

def _ascii_url(url: str) -> str:
    """Percent-encode (UTF-8) non-ASCII characters of the path and query once.

    sqlmap's request file, the gateway's request line and http.client are ASCII/Latin-1 on
    the wire; a raw `keyword=고객` would never match the approved target. ASCII text is
    returned unchanged, so existing percent-escapes are not encoded again."""
    if url.isascii():
        return url
    parts = urlsplit(url)

    def encode(text: str) -> str:
        return re.sub(r"[^\x00-\x7f]+", lambda match: quote(match.group(), safe=""), text)

    return urlunsplit(parts._replace(path=encode(parts.path), query=encode(parts.query)))


def _run_scan(
    arguments: dict[str, Any],
    context: ToolContext,
    *,
    executable: Path,
    directory: Path,
    request_limit: int,
    scan_timeout_s: float,
    control_allowed: Callable[[], bool] | None = None,
    on_launch: Callable[[], None] | None = None,
    on_raw_secrets: Callable[[tuple[str, ...]], None] | None = None,
) -> _ScanResult:
    """Run sqlmap behind the bounded gateway and write the sanitized artifacts.

    `on_launch` is called once the gateway has opened (its socket bound and serving), the
    first point at which traffic becomes possible; a failure before that (a missing executable,
    a gateway that could not bind) sent nothing. `on_raw_secrets` receives the attested raw-HAR
    secrets before the HAR is sanitized or any traffic artifact is written; it is not called
    when the HAR cannot attest the scan (`raw_secrets` is then None)."""
    arguments = {**arguments, "url": _ascii_url(arguments["url"])}
    parts = urlsplit(arguments["url"])
    _validate_arguments(arguments, parts)
    if not executable.is_file():
        raise FileNotFoundError(f"sqlmap executable not found: {executable}")

    secrets = _sensitive_values(arguments)
    safe_request = {
        **arguments,
        "headers": _mask_headers(arguments.get("headers", {})),
        "request_limit": request_limit,
    }
    _atomic_json(
        directory / "request.json",
        _redact_json(safe_request, secrets),
    )

    with tempfile.TemporaryDirectory(prefix="base-harness-sqlmap-") as temporary:
        temp = Path(temporary)
        request_path = temp / "request.txt"
        raw_report_path = temp / "report.json"
        raw_har_path = temp / "traffic.har"
        raw_traffic_path = temp / "traffic.txt"
        raw_console_path = temp / "console.log"
        started = time.monotonic()
        timed_out = False
        segment_index = arguments.get("path_segment_index")
        with _BoundedGateway(
            parts,
            arguments["method"],
            request_limit,
            arguments.get("ca_bundle", ""),
            path_segment_index=segment_index,
        ) as gateway:
            if on_launch is not None:
                on_launch()
            raw_request = _raw_request(arguments, authority=gateway.authority)
            _validate_raw_request_scope(raw_request, parts, gateway.authority, segment_index)
            request_path.write_bytes(raw_request)
            command = [
                sys.executable,
                str(executable),
                "-r",
                str(request_path),
                # A path-segment scan has no -p: the `*` marker in the request line is the
                # only injection point. Without -p sqlmap would also test every body field,
                # so the scan is confined to the URI place.
                *(
                    ["-p", arguments["parameter"]]
                    if segment_index is None
                    else ["--param-filter=URI"]
                ),
                f"--technique={_technique_letters(arguments['technique'])}",
                f"--level={arguments.get('level', 1)}",
                "--risk=1",
                "--batch",
                "--threads=1",
                "--fresh-queries",
                "--skip-waf",
                "--ignore-redirects",
                "--disable-coloring",
                f"--output-dir={temp / 'output'}",
                "-t",
                str(raw_traffic_path),
                f"--har={raw_har_path}",
                f"--report-json={raw_report_path}",
            ]
            with raw_console_path.open("wb") as console_file:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=console_file,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
                while process.poll() is None:
                    if gateway.budget_exceeded or gateway.scope_violation:
                        _stop(process)
                        break
                    if time.monotonic() - started >= scan_timeout_s:
                        timed_out = True
                        _stop(process)
                        break
                    time.sleep(0.05)
                return_code = process.wait(timeout=_CLEANUP_GRACE_S)
            if not timed_out and return_code == 0:
                _send_benign_control(
                    arguments, gateway, request_limit, raw_har_path, raw_report_path,
                    deadline=started + scan_timeout_s, allowed=control_allowed,
                )
            # Mark bodies the HAR itself shows as incomplete before any masking changes them.
            _mark_incomplete_bodies(raw_har_path)
            request_count = gateway.request_count
            budget_exceeded = gateway.budget_exceeded
            scope_violation = gateway.scope_violation

        raw_console = _read_text(raw_console_path)
        raw_traffic = _read_text(raw_traffic_path)
        raw_report = _read_json(raw_report_path)
        raw_har = _read_json(raw_har_path)
        # Counted before `_canonicalize_har` drops a malformed (non-dict) entry in place.
        raw_entry_count = len(_har_entry_list(raw_har))
        # Before sanitizing: _sanitize_har masks the raw HAR in place.
        raw_secrets = _attest_raw_har(raw_har, context, request_count, timed_out)
        if raw_secrets is not None and on_raw_secrets is not None:
            on_raw_secrets(raw_secrets)
        secrets.extend(_masking_secrets(raw_har, raw_traffic, context))
        # The report payload names its HAR entry on the raw values: the masking below may
        # rewrite the very credential the payload carries, in the HAR and the report alike.
        primary_index = _raw_primary_har_index(raw_har, raw_report)
        console = _redact_text(raw_console, secrets)
        traffic = _redact_traffic(raw_traffic, secrets)
        report = _redact_json(raw_report, secrets) if raw_report is not None else None
        har = (
            _redact_json(_sanitize_har(_canonicalize_har(raw_har, parts), secrets), secrets)
            if raw_har is not None
            else None
        )

        _atomic_text(directory / "console.log", console)
        _atomic_text(directory / "traffic.txt", traffic)
        if report is not None:
            _atomic_json(directory / "report.json", report)
        elif raw_report_path.exists():
            _atomic_text(
                directory / "report.invalid.txt", _redact_text(_read_text(raw_report_path), secrets)
            )
        if har is not None:
            _atomic_json(directory / "traffic.har", har)
        elif raw_har_path.exists():
            _atomic_text(
                directory / "traffic.har.invalid.txt",
                _redact_text(_read_text(raw_har_path), secrets),
            )

    har_log = (har or {}).get("log", {})
    har_entries = har_log.get("entries", []) if isinstance(har_log, dict) else []
    # An entry the sanitizer dropped is a transport record the artifact HAR no longer holds.
    transport_mismatch = (
        not isinstance(har_entries, list)
        or len(har_entries) != request_count
        or len(har_entries) != raw_entry_count
    )
    techniques = _techniques(report)
    meta = (report or {}).get("meta")
    version = str(meta.get("sqlmap_version", "unknown")) if isinstance(meta, dict) else "unknown"
    manifest = {
        "schema_version": "base-harness-sqlmap-1",
        "run_id": context.run_id,
        "call_id": context.call_id,
        "technique": arguments["technique"],
        "request_limit": request_limit,
        "request_count": request_count,
        "return_code": return_code,
        "timed_out": timed_out,
        "budget_exceeded": budget_exceeded,
        "scope_violation": scope_violation,
        "transport_mismatch": transport_mismatch,
        "sqlmap_version": version,
        "techniques": techniques,
        "files": [p.name for p in directory.iterdir() if p.is_file()],
    }
    # Keys of the newer call forms appear only when used, so a parameter scan of a directly
    # given request keeps the manifest it always had.
    if segment_index is not None:
        manifest["path_segment_index"] = segment_index
    if "baseline_call_id" in arguments:
        manifest["baseline_call_id"] = arguments["baseline_call_id"]
    _atomic_json(directory / "manifest.json", manifest)
    manifest_sha256 = hashlib.sha256((directory / "manifest.json").read_bytes()).hexdigest()
    return _ScanResult(
        report=report,
        console=console,
        har=har,
        request_count=request_count,
        return_code=return_code,
        timed_out=timed_out,
        budget_exceeded=budget_exceeded,
        scope_violation=scope_violation,
        transport_mismatch=transport_mismatch,
        techniques=techniques,
        version=version,
        directory=directory,
        manifest_sha256=manifest_sha256,
        raw_secrets=raw_secrets,
        primary_index=primary_index,
    )


def _attest_raw_har(
    raw_har: dict[str, Any] | None,
    context: ToolContext,
    request_count: int,
    timed_out: bool,
) -> tuple[str, ...] | None:
    """Harvest the run secrets of the raw HAR, or None when it cannot attest the traffic.

    The HAR attests the scan only when it was read whole after a scan that did not time out,
    holds at least one entry per request the gateway forwarded, and every entry is a complete
    exchange (`_attestable_entry`). The values are `_har_secret_sources` read over the whole
    HAR (records built exactly as `_import_har` builds them, from the unsanitized entries; the
    structured fields the artifact sanitizer recognizes; sensitive form parameters), in that
    order, at least _MIN_HAR_SECRET characters, longest first."""
    if timed_out or raw_har is None:
        return None
    log = raw_har.get("log")
    entries = log.get("entries") if isinstance(log, dict) else None
    if (
        not isinstance(entries, list)
        or request_count > len(entries)
        or not all(_attestable_entry(entry) for entry in entries)
    ):
        return None
    try:
        sources = _har_secret_sources(raw_har, context, per_entry=False)
    except _HARVEST_ERRORS:
        return None
    found = [*sources.records, *sources.structured, *sources.form]
    unique = dict.fromkeys(
        value for value in found if len(value) >= _MIN_HAR_SECRET and value != _MASK
    )
    # A stable sort: values of equal length keep the order of `found`.
    return tuple(sorted(unique, key=len, reverse=True))


def _attestable_entry(entry: Any) -> bool:
    """Whether a raw HAR entry is a complete exchange whose credential-bearing data is whole.

    Both sides must be present (a request with its method and URL, a response with an integer
    status), no request or response body may be marked truncated, and no plain text may hold
    a U+FFFD replacement character (nor base64 fail to decode): the bytes behind a lossy
    decode cannot be harvested, so their absence of secrets is not attested."""
    if not isinstance(entry, dict):
        return False
    request, response = entry.get("request"), entry.get("response")
    if not isinstance(request, dict) or not isinstance(response, dict):
        return False
    method, url = request.get("method"), request.get("url")
    if not (isinstance(method, str) and method and isinstance(url, str) and url):
        return False
    if "\ufffd" in url:
        return False
    try:
        urlsplit(url)
    except ValueError:  # `http://[::1/a`: the import could not read its query as sent
        return False
    status = response.get("status")
    if type(status) is not int or status <= 0:
        return False
    # The record import reads an unreadable duration as 0 (`_har_int`) so the masking harvest
    # still reaches the entry's credentials; the duration itself is then not attested.
    if "time" in entry and _strict_int(entry["time"]) is None:
        return False
    # Every header, cookie and form parameter is a closed HAR 1.2 field object: string name and
    # value, no member outside its kind's HAR 1.2 members, other members scalar
    # (`_is_valid_har_field`, the rule the artifact sanitizer keeps fields by). A non-string
    # name or value would be harvested as its Python repr (Mythos 5.2 F1); an extra member
    # (`"sid": ...`) or a mapping without name and value is never harvested as a field at all
    # (Mythos 5.2 R3-1).
    fields: list[dict[str, Any]] = []
    for section in (request, response):
        for kind in ("headers", "cookies"):
            items = section.get(kind, [])
            if not isinstance(items, list) or not all(
                _is_valid_har_field(item, kind) for item in items
            ):
                return False
            fields.extend(items)
    post = request.get("postData", {})
    if not isinstance(post, dict) or post.get("truncated") is True:
        return False
    # A closed HAR 1.2 `postData` and `content` (`_extra_body_members`): a member beside the
    # body (`"sid": ...`) is never harvested as one (Mythos 5.2 R5).
    if _extra_body_members(post, "postData"):
        return False
    params = post.get("params", [])
    if not isinstance(params, list) or not all(
        _is_valid_har_field(param, "params") for param in params
    ):
        return False
    fields.extend(params)
    # A credential-bearing structured field (header, cookie, form parameter) that holds U+FFFD
    # lost bytes before it was written: the harvested value would not be the one sent.
    if any(
        "\ufffd" in str(field.get(key, "")) for field in fields for key in ("name", "value")
    ):
        return False
    if not _whole_text(post.get("text", ""), post.get("encoding")):
        return False
    if post.get("encoding") == "base64" and _utf8_base64(post.get("text", "")) is None:
        # The request body is harvested as decoded text; bytes that are not UTF-8 would be
        # replaced, so the secrets they carry could not be attested.
        return False
    content = response.get("content")
    if not isinstance(content, dict) or content.get("truncated") is True:
        return False
    if _extra_body_members(content, "content"):
        return False
    return _whole_text(content.get("text", ""), content.get("encoding"))


# ---------------------------------------------------------------------------------------------
# HAR body codec
#
# One primitive (`_b64_bytes`) and five policies on top of it. They differ on purpose:
# attestation is strict, artifact masking reads a MIME-wrapped body, and the record import
# never drops a body (an unreadable response body is recorded empty and incomplete). Pinned
# by tests/test_sqlmap_characterization.py.
#
# | Function             | Non-str       | MIME whitespace       | Non-UTF-8       | Bad base64 |
# |----------------------|---------------|-----------------------|-----------------|------------|
# | _utf8_base64         | str()-coerced | rejected              | None            | None       |
# | _lenient_utf8_base64 | None          | stripped (ASCII only) | None            | None       |
# | _request_body_text   | str()-coerced | rejected -> raw text  | U+FFFD replaced | raw text   |
# | _whole_text          | False         | rejected              | True (validity) | False      |
# | _response_body_text  | str()-coerced | stripped (ASCII only) | U+FFFD replaced | incomplete |
#
# `_mark_incomplete_bodies` reads `_b64_bytes` strictly (validity only), as `_whole_text` does.
# "Bad base64" includes bad padding and any non-ASCII character (U+00A0 too). An empty string
# is valid base64 of no bytes.
# ---------------------------------------------------------------------------------------------

# Only the ASCII whitespace a MIME line break inserts: Unicode `str.split()` would also drop
# U+00A0 and other non-ASCII spaces, which no base64 encoder writes.
_ASCII_WHITESPACE = {9: None, 10: None, 13: None, 32: None}


def _b64_bytes(text: str, *, mime_whitespace: bool) -> bytes | None:
    """The bytes a base64 text encodes, or None when it is not valid base64.

    Validating: a character outside the alphabet or bad padding is invalid. With
    `mime_whitespace`, the ASCII whitespace of MIME line breaks is removed first."""
    if mime_whitespace:
        text = text.translate(_ASCII_WHITESPACE)
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:  # binascii.Error, and a str holding non-ASCII characters
        return None


def _whole_text(text: Any, encoding: Any) -> bool:
    """A HAR text field that holds its bytes losslessly.

    sqlmap base64-encodes a body that is not UTF-8 instead of decoding it lossily, so valid
    base64 is whole (its ASCII credential bytes survive the import's decode); plain text that
    already holds U+FFFD lost bytes before it was written."""
    if not isinstance(text, str):
        return False
    if encoding == "base64":
        return _b64_bytes(text, mime_whitespace=False) is not None
    return encoding in (None, "") and "\ufffd" not in text


def _utf8_base64(text: Any) -> str | None:
    """The UTF-8 text a base64 HAR field encodes, or None when it is not valid base64 of
    UTF-8 bytes. Strict: attestation and the artifact unwrap (`_unwrap_base64_body`)."""
    data = _b64_bytes(str(text), mime_whitespace=False)
    try:
        return None if data is None else data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _lenient_utf8_base64(text: object) -> str | None:
    """The UTF-8 text a base64 HAR field encodes once ASCII whitespace (MIME line breaks)
    is removed, or None when it is not a string, not valid base64, or not UTF-8 bytes.

    For masking only, and the single decoder of it: the harvest reads exactly the text this
    returns, and an entry whose request body it cannot read has its response withheld
    (`_sanitize_har`). Attestation stays strict (`_attestable_entry`), so a wrapped body
    still leaves the HAR unattested."""
    if not isinstance(text, str):
        return None
    data = _b64_bytes(text, mime_whitespace=True)
    try:
        return None if data is None else data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _request_body_text(post: Any) -> str:
    """The text of a HAR request body, a base64 body decoded as sqlmap sent it.

    The raw HAR only attests a base64 request body that decodes to UTF-8 (`_attestable_entry`),
    so the harvester reads the same form bytes whichever representation the HAR chose. Bytes
    that do not decode are replaced (an unattested HAR's sanitized import keeps a record), and
    text that is not valid base64 is returned as it is."""
    if not isinstance(post, dict):
        return ""
    text = str(post.get("text", ""))
    if post.get("encoding") != "base64":
        return text
    data = _b64_bytes(text, mime_whitespace=False)
    return text if data is None else data.decode("utf-8", errors="replace")


def _response_body_text(text: str) -> tuple[str, bool]:
    """The text of a base64 HAR response body for the record import, and whether it read.

    MIME line breaks are tolerated (as the non-validating decoder this replaced did), other
    characters outside the alphabet are not: a body that is not valid base64 is recorded
    empty and incomplete, never as bytes the decoder guessed. Bytes that are not UTF-8 are
    replaced (the record keeps the response)."""
    data = _b64_bytes(text, mime_whitespace=True)
    if data is None:
        return "", False
    return data.decode("utf-8", errors="replace"), True


# ---------------------------------------------------------------------------------------------
# Raw-HAR secret sources
#
# Two compositions read the same three sources: `_attest_raw_har` (whole HAR, all or None,
# records first) and `_masking_secrets` (per entry, tolerant, structured first). Their orders
# differ and are pinned: `raw_secrets` is a stable length sort, so insertion order breaks ties.
# ---------------------------------------------------------------------------------------------

# A HAR value shorter than this is neither attested nor masked on its own (form values,
# harvested record values): short words would corrupt unrelated artifact text.
_MIN_HAR_SECRET = 4
# What a malformed raw HAR raises while it is read; the whole-HAR harvest fails attestation
# on it, the per-entry harvest drops that entry.
# OverflowError: a JSON number past the float range (`1e400`) loads as inf, and int(inf) raises.
_HARVEST_ERRORS = (
    AttributeError, KeyError, TypeError, ValueError, OverflowError, RecursionError, UnicodeError
)


@dataclass(slots=True, kw_only=True, frozen=True)
class _HarSecretSources:
    # Credential headers, Set-Cookie values and cookie arrays (`_artifact_secrets`, no traffic).
    structured: list[str]
    # Sensitive form values given as `postData.params` (`_har_form_secrets`), unfiltered.
    form: list[str]
    # `harvest_record_secrets` over the records `_har_records` builds, unique, mask excluded.
    records: list[str]


def _har_secret_sources(
    raw_har: Any, context: ToolContext, *, per_entry: bool
) -> _HarSecretSources:
    """The run secrets a raw HAR carries, by source.

    `per_entry=False` (attestation) builds the records of the whole HAR at once, so one
    malformed entry raises (`_HARVEST_ERRORS`, for the caller to refuse). `per_entry=True`
    (masking) builds them entry by entry from `_lenient_request_entry`, and an entry that
    raises drops only its own record values. The structured harvest is not guarded in either
    mode. Sources are read in the order each composition lists them, so an exception surfaces
    from the same source it did before the two shared this helper."""
    if per_entry:
        structured = _artifact_secrets(raw_har, "")
        form = _har_form_secrets(_har_entry_list(raw_har))
        records = _har_record_secrets(raw_har, context, per_entry=True)
    else:
        records = _har_record_secrets(raw_har, context, per_entry=False)
        structured = _artifact_secrets(raw_har, "")
        form = _har_form_secrets(_har_entry_list(raw_har))
    return _HarSecretSources(structured=structured, form=form, records=records)


def _har_record_secrets(raw_har: Any, context: ToolContext, *, per_entry: bool) -> list[str]:
    if per_entry:
        found: list[str] = []
        for entry in _har_entry_list(raw_har):
            try:
                lenient = {"log": {"entries": [_lenient_request_entry(entry)]}}
                records = _har_records(lenient, context, [])
                found.extend(harvest_record_secrets(records, min_length=_MIN_HAR_SECRET))
            except _HARVEST_ERRORS:
                continue
    else:
        records = _har_records(raw_har, context, [])
        found = list(harvest_record_secrets(records, min_length=_MIN_HAR_SECRET))
    return [value for value in dict.fromkeys(found) if value != _MASK]


def _masking_secrets(raw_har: Any, raw_traffic: str, context: ToolContext) -> list[str]:
    """The raw HAR and traffic values every artifact of the scan is masked with.

    Read even when the HAR cannot attest the scan: structured fields (HAR, then traffic
    headers), form-only credentials (`postData.params`), and body-only credentials (form or
    JSON text, a base64 body as sent, a MIME-wrapped one included), per entry. A value is
    masked even when a technique payload of the report carries it: the payload is matched to
    its HAR entry on the raw HAR (`_raw_primary_har_index`), before masking."""
    sources = _har_secret_sources(raw_har, context, per_entry=True)
    return [
        # Equal to `_artifact_secrets(raw_har, raw_traffic)`: HAR values first, deduplicated.
        *dict.fromkeys([*sources.structured, *_artifact_secrets(None, raw_traffic)]),
        *(value for value in sources.form if len(value) >= _MIN_HAR_SECRET),
        *sources.records,
    ]


def _har_body_secrets(raw_har: Any, context: ToolContext) -> list[str]:
    """Credentials the raw HAR carries in its bodies, URL and headers, for artifact masking:
    the per-entry record harvest of `_har_secret_sources` (a malformed entry drops only its
    own values, so an unattested HAR still masks what the others carry)."""
    return _har_record_secrets(raw_har, context, per_entry=True)


def _lenient_request_entry(entry: Any) -> Any:
    """A copy of a raw HAR entry whose base64 request body is re-encoded from the text
    `_lenient_utf8_base64` reads, so the masking harvest reads the form a MIME-wrapped body
    carries. Anything else as is (a body it cannot read gets its response withheld)."""
    request = entry.get("request") if isinstance(entry, dict) else None
    post = request.get("postData") if isinstance(request, dict) else None
    if not isinstance(post, dict) or post.get("encoding") != "base64":
        return entry
    decoded = _lenient_utf8_base64(post.get("text", ""))
    if decoded is None:
        return entry
    post = {**post, "text": base64.b64encode(decoded.encode("utf-8")).decode("ascii")}
    return {**entry, "request": {**request, "postData": post}}


def _har_entry_list(har: Any) -> list[Any]:
    log = har.get("log") if isinstance(har, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    return entries if isinstance(entries, list) else []


def _sensitive_form_param(param: Any) -> bool:
    if not isinstance(param, dict):
        return False
    name = str(param.get("name", ""))
    return bool(_SENSITIVE_NAME.search(name) or is_sensitive_name(name))


def _form_params(entry: Any) -> list[Any]:
    request = entry.get("request") if isinstance(entry, dict) else None
    post = request.get("postData") if isinstance(request, dict) else None
    params = post.get("params") if isinstance(post, dict) else None
    return params if isinstance(params, list) else []


def _har_form_secrets(entries: list[Any]) -> list[str]:
    """Sensitive form values given only as HAR `postData.params` (not in `postData.text`).

    Tolerates a malformed HAR: the artifact masking list is built from it even when it
    cannot attest the scan."""
    found: list[str] = []
    for entry in entries:
        for param in _form_params(entry):
            value = param.get("value") if isinstance(param, dict) else None
            if isinstance(value, str) and value and _sensitive_form_param(param):
                found.append(value)
    return found

def _control_arguments(arguments: dict[str, Any]) -> dict[str, Any] | None:
    """The scanned request with only its injection point set to the benign control value.

    None when the point cannot be rewritten exactly once (the control is then not sent)."""
    url, body = arguments["url"], arguments.get("body", "")
    headers = dict(arguments.get("headers", {}))
    parts = urlsplit(url)
    segment_index = arguments.get("path_segment_index")
    if segment_index is not None:
        pieces = (parts.path or "/").split("/")
        pieces[_segment_position(parts.path or "/", segment_index)] = _CONTROL_VALUE
        return {**arguments, "url": urlunsplit(parts._replace(path="/".join(pieces)))}
    parameter = arguments["parameter"]

    def swap_pairs(text: str, separator: str) -> tuple[str, int]:
        pieces, count = text.split(separator), 0
        for index, piece in enumerate(pieces):
            name, equals, _ = piece.partition("=")
            if equals and unquote_plus(name) == parameter:
                pieces[index] = f"{name}={_CONTROL_VALUE}"
                count += 1
        return separator.join(pieces), count

    query, in_query = swap_pairs(parts.query, "&") if parts.query else ("", 0)
    in_headers = [name for name in headers if name.lower() == parameter.lower()]
    in_body = 0
    if body:
        content_type = next(
            (value for name, value in headers.items() if name.lower() == "content-type"),
            "application/x-www-form-urlencoded",
        ).split(";", 1)[0].strip().lower()
        if content_type == "application/x-www-form-urlencoded":
            body, in_body = swap_pairs(body, "&")
        elif content_type == "application/json" or content_type.endswith("+json"):
            try:
                document = json.loads(body)
            except json.JSONDecodeError:
                return None
            in_body = _json_swap(document, parameter)
            body = json.dumps(document, ensure_ascii=False)
    if in_query + len(in_headers) + in_body != 1:
        return None
    for name in in_headers:
        headers[name] = _CONTROL_VALUE
    return {
        **arguments,
        "url": urlunsplit(parts._replace(query=query)),
        "body": body,
        "headers": headers,
    }


def _json_swap(value: Any, parameter: str) -> int:
    """Set every member named `parameter` to the control value; the number set."""
    count = 0
    if isinstance(value, dict):
        for name in list(value):
            if name == parameter:
                value[name] = _CONTROL_VALUE
                count += 1
            else:
                count += _json_swap(value[name], parameter)
    elif isinstance(value, list):
        count += sum(_json_swap(item, parameter) for item in value)
    return count


def _credential_header_name(name: str) -> bool:
    """A request header whose value is a credential: the fixed secret headers, any name the
    shared redaction calls sensitive, and names such as X-Auth-Token or X-Session-Id."""
    return (
        name.lower() in _SECRET_HEADERS
        or is_sensitive_name(name)
        or bool(_SENSITIVE_NAME.search(name))
    )


def _masked_url(url: str, secrets: list[str]) -> str:
    """The URL with each query value masked whose name is sensitive or whose value is a
    known secret, matched on the decoded pair so a percent-encoded secret is caught too."""
    parts = urlsplit(url)
    if not parts.query:
        return _redact_text(url, secrets)
    pieces = parts.query.split("&")
    known = set(secrets)
    for index, piece in enumerate(pieces):
        name, equals, value = piece.partition("=")
        decoded = unquote_plus(value)
        if equals and value and (
            _SENSITIVE_NAME.search(unquote_plus(name))
            or is_sensitive_name(unquote_plus(name))
            or decoded in known
            or value in known
        ):
            pieces[index] = f"{name}={_MASK}"
    return _redact_text(urlunsplit(parts._replace(query="&".join(pieces))), secrets)


def _har_status(entry: Any) -> int:
    response = entry.get("response") if isinstance(entry, dict) else None
    status = response.get("status") if isinstance(response, dict) else None
    return status if type(status) is int else 0


def _send_benign_control(
    arguments: dict[str, Any],
    gateway: _BoundedGateway,
    request_limit: int,
    har_path: Path,
    report_path: Path,
    *,
    deadline: float,
    allowed: Callable[[], bool] | None = None,
) -> None:
    """Send one benign control through the gateway and append it to sqlmap's HAR.

    Only after a completed scan that confirmed nothing, whose probes were refused with 403 or
    406 while the original request was not, with one request left in the budget and time
    left before the scan deadline. The gateway counts it like any scanner request, so the HAR
    and the count stay one to one. A path-segment control changes the request path, so it is
    never sent with credentials (cookies are path-scoped, and the context was issued for the
    scanned request). Credential header values are masked in the HAR entry it writes."""
    remaining = deadline - time.monotonic()
    if remaining < _CONTROL_MIN_TIME_S:
        return
    har = _read_json(har_path)
    # The HAR's own entry list (appended to below), or a new empty one when `log` is not an
    # object or `entries` not a list: no control is then sent.
    entries = _har_entry_list(har)
    if (
        len(entries) < 2
        or len(entries) != gateway.request_count
        or gateway.request_count >= request_limit
        or gateway.budget_exceeded
        or gateway.scope_violation
        or _techniques(_read_json(report_path))
        or _blocked_status(_har_status(entries[0]))
        or _har_status(entries[0]) >= _UNUSABLE_BASELINE_FROM
        or not any(_har_status(entry) in INPUT_REJECTION_STATUSES for entry in entries[1:])
    ):
        return
    control = _control_arguments(arguments)
    if control is None:
        return
    parts = urlsplit(control["url"])
    headers = {
        name: value
        for name, value in control.get("headers", {}).items()
        if name.lower() not in {"host", "content-length", "connection"}
    }
    if (parts.path or "/") != (urlsplit(arguments["url"]).path or "/") and any(
        name.lower() not in _CONTROL_SAFE_HEADERS for name in headers
    ):
        # A changed path never carries a header that may authenticate, named or opaque
        # (cookies are path-scoped, a context was issued for the scanned request). Without
        # them the control would not be comparable with the authenticated probes, so none
        # is sent.
        return
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    body = control.get("body", "")
    if control["method"] == "POST" and body and not any(
        name.lower() == "content-type" for name in headers
    ):
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    host, port = gateway.authority.rsplit(":", 1)
    # Checked again right before sending: the HAR work above takes time, and the scan's auth
    # context may have been invalidated meanwhile.
    if deadline - time.monotonic() < _CONTROL_MIN_TIME_S or (
        allowed is not None and not allowed()
    ):
        return
    started = time.monotonic()
    before = gateway.request_count
    connection = http.client.HTTPConnection(
        host, int(port), timeout=max(0.1, min(20.0, deadline - time.monotonic()))
    )
    try:
        connection.request(
            control["method"], target, body=body.encode("utf-8") if body else None,
            headers=headers,
        )
        response = connection.getresponse()
        data = response.read()
        status, reason = response.status, response.reason
        response_headers = response.getheaders()
    except (OSError, http.client.HTTPException):
        if gateway.request_count == before:
            return
        # Counted by the gateway but not read: recorded without a response, so the scan's
        # evidence is incomplete rather than silently one request short.
        status, reason, response_headers, data = 0, "", [], b""
    finally:
        connection.close()
    entries.append({
        "comment": _CONTROL_COMMENT,
        "startedDateTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "time": int((time.monotonic() - started) * 1000),
        "request": {
            "method": control["method"],
            "url": f"http://{gateway.authority}{target}",
            "httpVersion": "HTTP/1.1",
            "headers": [
                {
                    "name": name,
                    "value": value if name.lower() in _CONTROL_SAFE_HEADERS else _MASK,
                }
                for name, value in headers.items()
            ],
            "postData": {"text": body},
        },
        "response": {
            "status": status,
            "statusText": reason,
            "httpVersion": "HTTP/1.1",
            "headers": [{"name": name, "value": value} for name, value in response_headers],
            "content": {
                "size": len(data),
                "text": data.decode("utf-8", errors="replace"),
                # No response was read: the entry is recorded, but never as a complete one.
                **({"truncated": True} if status == 0 else {}),
            },
        },
    })
    _atomic_json(har_path, har)


def _mark_incomplete_bodies(har_path: Path) -> None:
    """Set `content.truncated` on HAR responses whose text holds fewer bytes than their
    recorded size (or whose base64 does not decode), so the import keeps them incomplete."""
    har = _read_json(har_path)
    changed = False
    for entry in _har_entry_list(har):
        response = entry.get("response") if isinstance(entry, dict) else None
        content = response.get("content") if isinstance(response, dict) else None
        if not isinstance(content, dict) or content.get("truncated") is True:
            continue
        text = content.get("text", "")
        size = content.get("size")
        if content.get("encoding") == "base64":
            data = _b64_bytes(str(text), mime_whitespace=False)
        else:
            try:
                data = str(text).encode("utf-8")
            except UnicodeEncodeError:  # a lone surrogate JSON can carry ("\ud800")
                data = None
        if data is None or (type(size) is int and size > len(data)):
            content["truncated"] = True
            changed = True
    if changed:
        _atomic_json(har_path, har)


def _stop(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            process.kill()
        process.wait(timeout=2)


def _technique_letters(technique: str) -> str:
    letters = _TECHNIQUES[technique]
    if not letters or set(letters) - _PERMITTED_TECHNIQUE_LETTERS:
        raise ValueError("prohibited sqlmap technique")
    return letters


def _segment_position(path: str, index: int) -> int:
    """Position in `path.split("/")` of the 0-based `index`-th non-empty segment."""
    positions = [position for position, piece in enumerate(path.split("/")) if piece]
    if not 0 <= index < len(positions):
        raise ValueError("path_segment_index is outside the URL path")
    return positions[index]


def _segment_escapes(piece: str) -> bool:
    """True when a path segment, at any level of percent-decoding, could leave its position:
    an empty or dot segment (also with a `;` path parameter), a path separator, a control
    byte, or an overlong UTF-8 dot or slash. Decoding that does not settle is refused."""
    if not piece:
        return True
    raw = piece.encode("utf-8", errors="surrogatepass")
    for _ in range(5):
        if (
            raw.split(b";", 1)[0] in {b"", b".", b".."}
            or any(sequence in raw for sequence in _ESCAPING_SEQUENCES)
            or _PERCENT_U_ESCAPE.search(raw)
            or any(byte < 0x20 or byte == 0x7F for byte in raw)
        ):
            return True
        decoded = unquote_to_bytes(raw)
        if decoded == raw:
            return False
        raw = decoded
    return True


def _request_target(parts: Any, segment_index: int | None) -> str:
    """The request line target; a path-segment scan carries sqlmap's `*` on that segment only."""
    path = parts.path or "/"
    if segment_index is not None:
        pieces = path.split("/")
        pieces[_segment_position(path, segment_index)] += "*"
        path = "/".join(pieces)
    if parts.query:
        path += "?" + parts.query
    return path


class _GatewayState:
    def __init__(
        self,
        parts: Any,
        method: str,
        limit: int,
        ca_bundle: str,
        *,
        path_segment_index: int | None = None,
    ) -> None:
        self.parts = parts
        self.method = method
        self.limit = limit
        self.ca_bundle = ca_bundle
        # Path-segment scans: the baseline path split on "/" and the one position that may vary.
        self._pieces = (parts.path or "/").split("/")
        self._segment_position = (
            None
            if path_segment_index is None
            else _segment_position(parts.path or "/", path_segment_index)
        )
        # A path-segment scan varies the path only: the query must keep its decoded pairs.
        self._query = parse_qsl(parts.query, keep_blank_values=True)
        self._request_count = 0
        self._lock = threading.Lock()
        self.budget_exceeded = False
        self.scope_violation = ""

    @property
    def request_count(self) -> int:
        with self._lock:
            return self._request_count

    def admit(self, method: str, target: str) -> bool:
        parsed = urlsplit(target)
        with self._lock:
            if parsed.scheme or parsed.netloc:
                self.scope_violation = self.scope_violation or "blocked absolute redirect target"
                return False
            if (
                method != self.method
                or not self._path_admitted(parsed.path or "/")
                or not self._query_admitted(parsed)
            ):
                self.scope_violation = self.scope_violation or (
                    f"blocked gateway request {method} {parsed.path or '/'}"
                )
                return False
            if self._request_count >= self.limit:
                self.budget_exceeded = True
                return False
            self._request_count += 1
            return True

    def _query_admitted(self, parsed: Any) -> bool:
        if self._segment_position is None:
            return True
        return not parsed.fragment and (
            parse_qsl(parsed.query, keep_blank_values=True) == self._query
        )

    def _path_admitted(self, path: str) -> bool:
        if self._segment_position is None:
            return path == (self.parts.path or "/")
        # Same segment count, every other segment verbatim, and a tested segment that cannot
        # turn into a separator or a dot segment on the way to the target.
        pieces = path.split("/")
        return (
            len(pieces) == len(self._pieces)
            and all(
                piece == expected
                for position, (piece, expected) in enumerate(zip(pieces, self._pieces, strict=True))
                if position != self._segment_position
            )
            and not _segment_escapes(pieces[self._segment_position])
        )


class _GatewayServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, state: _GatewayState) -> None:
        self.state = state
        super().__init__(("127.0.0.1", 0), _GatewayHandler)


class _GatewayHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _GatewayServer

    def do_GET(self) -> None:
        self._forward()

    def do_POST(self) -> None:
        self._forward()

    def _forward(self) -> None:
        state = self.server.state
        if not state.admit(self.command, self.path):
            self.send_error(429 if state.budget_exceeded else 403)
            return
        if self.headers.get("Transfer-Encoding"):
            state.scope_violation = "chunked scanner requests are unsupported"
            self.send_error(400)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            state.scope_violation = "invalid scanner Content-Length"
            self.send_error(400)
            return
        if length < 0 or length > 10_000_000:
            state.scope_violation = "scanner request body exceeded gateway limit"
            self.send_error(413)
            return
        body = self.rfile.read(length)
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower()
            not in {"host", "connection", "proxy-connection", "content-length", "transfer-encoding"}
        }
        headers["Host"] = _authority(state.parts)
        headers["Connection"] = "close"
        connection: http.client.HTTPConnection
        if state.parts.scheme == "https":
            context = ssl.create_default_context(cafile=state.ca_bundle or None)
            connection = http.client.HTTPSConnection(
                state.parts.hostname,
                state.parts.port or 443,
                timeout=15,
                context=context,
            )
        else:
            connection = http.client.HTTPConnection(
                state.parts.hostname,
                state.parts.port or 80,
                timeout=15,
            )
        try:
            connection.request(self.command, self.path, body=body or None, headers=headers)
            response = connection.getresponse()
            response_body = response.read()
            self.send_response(response.status, response.reason)
            for name, value in response.getheaders():
                if name.lower() not in {
                    "connection",
                    "content-length",
                    "keep-alive",
                    "proxy-authenticate",
                    "proxy-authorization",
                    "te",
                    "trailer",
                    "transfer-encoding",
                    "upgrade",
                }:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(response_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(response_body)
        except (OSError, http.client.HTTPException):
            self.send_error(502)
        finally:
            connection.close()
            self.close_connection = True

    def log_message(self, *_: Any) -> None:
        return


class _BoundedGateway:
    def __init__(
        self,
        parts: Any,
        method: str,
        limit: int,
        ca_bundle: str,
        *,
        path_segment_index: int | None = None,
    ) -> None:
        self._state = _GatewayState(
            parts, method, limit, ca_bundle, path_segment_index=path_segment_index
        )
        self._server = _GatewayServer(self._state)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _BoundedGateway:
        try:
            self._thread.start()
        except BaseException:
            self._server.server_close()  # the with block never runs __exit__ for us
            raise
        return self

    def __exit__(self, *_: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)

    @property
    def authority(self) -> str:
        host, port = self._server.server_address
        return f"{host}:{port}"

    @property
    def request_count(self) -> int:
        return self._state.request_count

    @property
    def budget_exceeded(self) -> bool:
        return self._state.budget_exceeded

    @property
    def scope_violation(self) -> str:
        return self._state.scope_violation


def _artifact_directory(root: Path, run_id: str, call_id: str) -> Path:
    resolved_root = root.resolve()
    directory = resolved_root / _safe_component(run_id) / _safe_component(call_id)
    if not directory.resolve().is_relative_to(resolved_root):
        raise ValueError("artifact directory escaped artifact_root")
    return directory


def _safe_component(value: str) -> str:
    if _SAFE_COMPONENT.fullmatch(value) and value not in {".", ".."}:
        return value
    prefix = re.sub(r"[^A-Za-z0-9_.-]", "_", value)[:24].strip("._-") or "id"
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}-{digest}"


def _validate_arguments(arguments: dict[str, Any], parts: Any) -> None:
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.fragment:
        raise ValueError("url must be an absolute HTTP(S) URL without a fragment")
    if parts.username or parts.password:
        raise ValueError("credentials in URL are not supported; use a masked header")
    method = arguments.get("method")
    if method not in {"GET", "POST"}:
        raise ValueError("method must be GET or POST")
    if method == "GET" and arguments.get("body", ""):
        raise ValueError("GET scan body must be empty")
    headers = arguments.get("headers", {})
    if not isinstance(headers, dict):
        raise ValueError("headers must be an object")
    for name, value in headers.items():
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
            raise ValueError(f"invalid HTTP header name: {name!r}")
        if not isinstance(value, str) or any(char in value for char in "\r\n\x00"):
            raise ValueError(f"invalid HTTP header value for {name!r}")
    segment_index = arguments.get("path_segment_index")
    if segment_index is not None:
        if "parameter" in arguments:
            raise ValueError("give exactly one of parameter or path_segment_index")
        _validate_path_segment(arguments, parts, segment_index)
    else:
        parameter = arguments.get("parameter", "")
        if not isinstance(parameter, str) or not _PARAMETER.fullmatch(parameter):
            raise ValueError("parameter must name exactly one parameter and contain no delimiters")
        # sqlmap matches -p against header names, its header aliases and cookie names too,
        # whatever else carries the name: a credential or gateway-owned header, an alias or a
        # cookie must never become an injection point through a same-named query field.
        lowered = parameter.lower()
        if lowered in _UNTESTABLE_HEADERS or lowered in _SQLMAP_HEADER_ALIASES:
            raise ValueError(
                "parameter must not name a credential or gateway-owned header or a sqlmap "
                "header alias (ua, useragent, ref, referrer)"
            )
        if lowered in _cookie_names(headers):
            raise ValueError("parameter must not name a cookie; cookies are not scanned")
        # With a `*` anywhere in the request sqlmap tests that mark and ignores -p, so the
        # named parameter would go untested and a clean result would say nothing about it.
        _refuse_injection_marks(
            arguments,
            "the request must not contain '*': sqlmap would test that mark instead of the "
            "named parameter; write it as %2A or leave that header out",
        )
    if arguments.get("technique") not in _TECHNIQUES:
        raise ValueError(f"technique must be one of {', '.join(sorted(_TECHNIQUES))}")
    ca_bundle = arguments.get("ca_bundle", "")
    if not isinstance(ca_bundle, str):
        raise ValueError("ca_bundle must be a path string")
    if ca_bundle and not Path(ca_bundle).is_file():
        raise ValueError("ca_bundle must identify a readable file")
    if ca_bundle and parts.scheme != "https":
        raise ValueError("ca_bundle is only valid for HTTPS targets")
    if segment_index is None and _parameter_occurrences(arguments, parameter) != 1:
        raise ValueError(
            "the named parameter must occur exactly once in the URL query, form body, JSON body, "
            "or request header names"
        )


def _validate_path_segment(arguments: dict[str, Any], parts: Any, index: Any) -> None:
    if type(index) is not int or not 0 <= index <= _MAX_PATH_SEGMENT_INDEX:
        raise ValueError("path_segment_index must be a non-negative integer")
    path = parts.path or "/"
    _segment_position(path, index)
    if any(_segment_escapes(piece) for piece in path.split("/") if piece):
        raise ValueError(
            "a path-segment scan needs a URL path without dot segments or encoded separators"
        )
    # sqlmap treats every `*` as an injection point; only the one the host places may exist.
    _refuse_injection_marks(
        arguments, "a path-segment scan request must not contain '*' of its own"
    )


def _refuse_injection_marks(arguments: dict[str, Any], message: str) -> None:
    """Refuse a request that carries sqlmap's custom injection mark (`*`) in its URL, body,
    a header name or a header value. `*/*` in a header value is not a mark to sqlmap."""
    headers = arguments.get("headers", {})
    marked = [arguments["url"], arguments.get("body", ""), *headers] + [
        value.replace("*/*", "") for value in headers.values()
    ]
    if any("*" in value for value in marked):
        raise ValueError(message)


def _parameter_occurrences(arguments: dict[str, Any], parameter: str) -> int:
    count = sum(
        name == parameter
        for name, _ in parse_qsl(urlsplit(arguments["url"]).query, keep_blank_values=True)
    )
    # sqlmap matches -p against header names too, case-insensitively.
    count += sum(
        name.lower() == parameter.lower() and name.lower() not in _UNTESTABLE_HEADERS
        for name in arguments.get("headers", {})
    )
    # sqlmap sends its own User-Agent when the request has none, and -p user-agent tests it.
    if parameter.lower() == "user-agent" and not any(
        name.lower() == "user-agent" for name in arguments.get("headers", {})
    ):
        count += 1
    body = arguments.get("body", "")
    if not body:
        return count
    headers = {name.lower(): value for name, value in arguments.get("headers", {}).items()}
    content_type = (
        headers.get("content-type", "application/x-www-form-urlencoded")
        .split(";", 1)[0]
        .strip()
        .lower()
    )
    if content_type == "application/x-www-form-urlencoded":
        return count + sum(name == parameter for name, _ in parse_qsl(body, keep_blank_values=True))
    if content_type == "application/json" or content_type.endswith("+json"):
        try:
            document = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ValueError("JSON scan body is invalid") from exc
        return count + _json_key_count(document, parameter)
    raise ValueError("only query, form, and JSON parameters are supported")


def _cookie_names(headers: dict[str, str]) -> set[str]:
    names: set[str] = set()
    for name, value in headers.items():
        if name.lower() == "cookie":
            for pair in str(value).split(";"):
                cookie = pair.partition("=")[0].strip().lower()
                if cookie:
                    names.add(cookie)
    return names


def _json_key_count(value: Any, parameter: str) -> int:
    if isinstance(value, dict):
        return sum(name == parameter for name in value) + sum(
            _json_key_count(item, parameter) for item in value.values()
        )
    if isinstance(value, list):
        return sum(_json_key_count(item, parameter) for item in value)
    return 0


def _authority(parts: Any) -> str:
    host = str(parts.hostname)
    if ":" in host:
        host = f"[{host}]"
    default_port = 443 if parts.scheme == "https" else 80
    return f"{host}:{parts.port}" if parts.port and parts.port != default_port else host


def _validate_raw_request_scope(
    raw: bytes, parts: Any, authority: str, segment_index: int | None = None
) -> None:
    head, separator, _ = raw.partition(b"\r\n\r\n")
    if not separator:
        raise ValueError("serialized request has no header terminator")
    # _raw_request encodes UTF-8; decode the same way so a non-ASCII target compares equal.
    lines = head.decode("utf-8").split("\r\n")
    if len(lines[0].split(" ", 2)) != 3:
        raise ValueError("serialized request line is invalid")
    _, target, _ = lines[0].split(" ", 2)
    if target != _request_target(parts, segment_index):
        raise ValueError("serialized request target differs from approved URL")
    hosts = [
        line.partition(":")[2].strip() for line in lines[1:] if line.lower().startswith("host:")
    ]
    if hosts != [authority]:
        raise ValueError("serialized scanner request did not target the enforcing gateway")


def _atomic_text(path: Path, content: str) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    temporary.write_text(content, encoding="utf-8")
    os.replace(temporary, path)


def _atomic_json(path: Path, value: Any) -> None:
    """Write strict JSON: a non-finite number (`1e400` in a raw report or HAR loads as inf)
    becomes null in place (`_drop_non_finite`, so `value` itself is changed), never the bare
    `Infinity`/`NaN` literal.

    Two kinds of callers: the scan artifacts (`request.json`, `report.json`, `traffic.har`,
    `manifest.json`), which are written from redacted copies (`_redact_json`), and the raw
    HAR in the scan's temporary directory, rewritten unredacted by `_send_benign_control` and
    `_mark_incomplete_bodies` before it is harvested. Masking is the caller's duty."""
    _atomic_text(
        path, json.dumps(_drop_non_finite(value), ensure_ascii=False, indent=2, allow_nan=False)
    )


def _read_text(path: Path) -> str:
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _raw_request(arguments: dict[str, Any], *, authority: str) -> bytes:
    path = _request_target(urlsplit(arguments["url"]), arguments.get("path_segment_index"))
    headers = {
        name: value
        for name, value in arguments.get("headers", {}).items()
        if name.lower() not in {"host", "content-length", "connection"}
    }
    if (
        arguments["method"] == "POST"
        and arguments.get("body")
        and not any(name.lower() == "content-type" for name in headers)
    ):
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    lines = [f"{arguments['method']} {path} HTTP/1.1", f"Host: {authority}"]
    lines.extend(f"{name}: {value}" for name, value in headers.items())
    lines.extend(["Connection: close", "", arguments.get("body", "")])
    return "\r\n".join(lines).encode("utf-8")


def _mask_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        name: _MASK if name.lower() in _SECRET_HEADERS else value for name, value in headers.items()
    }


# A cookie value shorter than this is not scrubbed on its own: masking every occurrence of a
# short cookie value ("1", "en", "true") would corrupt unrelated artifact text.
_MIN_CREDENTIAL_PART = 8
# The credential after an Authorization scheme is a secret by construction; only a value too
# short to be told from ordinary text (under 4 characters) is left to the whole-header mask.
_MIN_AUTH_CREDENTIAL = 4


def _credential_parts(name: str, value: str) -> list[str]:
    """A secret header value, plus the parts that can appear without it in an artifact: the
    credential after an auth scheme (`Bearer <tok>` -> `<tok>`, at least
    _MIN_AUTH_CREDENTIAL characters) and each cookie value (`a=x; b=y` -> `x`, `y`, at
    least _MIN_CREDENTIAL_PART characters)."""
    if not value:
        return []
    lowered = name.lower()
    parts: list[str] = []
    if lowered in {"authorization", "proxy-authorization"}:
        _, separator, credential = value.strip().partition(" ")
        credential = credential.strip()
        if separator and len(credential) >= _MIN_AUTH_CREDENTIAL:
            parts.append(credential)
    elif lowered == "cookie":
        for pair in value.split(";"):
            _, separator, cookie = pair.strip().partition("=")
            cookie = cookie.strip().strip('"')
            if separator and len(cookie) >= _MIN_CREDENTIAL_PART:
                parts.append(cookie)
    return [value, *parts]


def _sensitive_values(arguments: dict[str, Any]) -> list[str]:
    values = [str(value) for value in arguments.get("sensitive_values", []) if value]
    for name, value in arguments.get("headers", {}).items():
        if name.lower() in _SECRET_HEADERS and value:
            values.extend(_credential_parts(name, value))
        elif _credential_header_name(name) and len(value) >= _MIN_AUTH_CREDENTIAL:
            # A custom credential header (X-Auth-Token, an injected context header).
            values.append(value)
    for name, value in parse_qsl(urlsplit(arguments["url"]).query, keep_blank_values=True):
        if _SENSITIVE_NAME.search(name) and value:
            values.append(value)
    body = arguments.get("body", "")
    headers = {name.lower(): value for name, value in arguments.get("headers", {}).items()}
    content_type = headers.get("content-type", "application/x-www-form-urlencoded").lower()
    if body and "json" in content_type:
        with suppress(json.JSONDecodeError):
            _collect_json_secrets(json.loads(body), values)
    elif body:
        for name, value in parse_qsl(body, keep_blank_values=True):
            if _SENSITIVE_NAME.search(name) and value:
                values.append(value)
    return list(dict.fromkeys(value for value in values if value))


def _collect_json_secrets(value: Any, found: list[str]) -> None:
    if isinstance(value, dict):
        for name, item in value.items():
            if _SENSITIVE_NAME.search(str(name)) and isinstance(item, (str, int, float)):
                found.append(str(item))
            _collect_json_secrets(item, found)
    elif isinstance(value, list):
        for item in value:
            _collect_json_secrets(item, found)


# A bearer credential anywhere in the text of a malformed HAR section, not only on a header
# line (a request list item "token: Bearer <tok>", a raw response quoting one).
_BEARER_TEXT = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]+=*)")


def _malformed_section(section: Any) -> bool:
    """A HAR request or response that is present but not an object (a list, a string, a
    number). Null is absent, not malformed: it carries nothing."""
    return section is not None and not isinstance(section, dict)


# Bounds on JSON serialized into a string leaf of a malformed HAR section (a `postData.text`
# or a bare JSON string): the longest string decoded, and how many decodes may nest (JSON in a
# string in JSON). The walk is iterative and `json.loads` raising RecursionError on a deeply
# nested document is caught, so a hostile section cannot exhaust the stack.
_MAX_EMBEDDED_JSON_CHARS = 1 << 20
_MAX_EMBEDDED_JSON_DECODES = 4
# A "Name: Value" header line in the text of a malformed section (RFC 9110 token names). The
# value is captured to the end of its line and stripped in Python (`_header_line_value`): a lazy
# value before a trailing `[ \t\r]*$` retried that run at every character of a whitespace run
# inside the line (quadratic: 5.9 s on a 64 KB run, four times as long per doubling, Mythos
# 5.2 R5). No two quantifiers here can match the same character, so a match is linear.
_HEADER_LINE = re.compile(r"(?m)^([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \t]*:(.*)$")


def _header_line_value(match: re.Match[str]) -> str:
    """The value of a `_HEADER_LINE` match, as the lazy pattern read it: the spaces and tabs
    before it and the spaces, tabs and CR after it removed."""
    return match.group(2).lstrip(" \t").rstrip(" \t\r")


def _embedded_json(text: str) -> Any:
    """The object or array a string leaf serializes, or None: only a bounded string that
    starts with `{` or `[` is decoded, and a decode error is not a harvest error."""
    stripped = text.strip()
    if not stripped.startswith(("{", "[")) or len(stripped) > _MAX_EMBEDDED_JSON_CHARS:
        return None
    try:
        parsed = json.loads(stripped)
    except (ValueError, RecursionError):
        return None
    return parsed if isinstance(parsed, (dict, list)) else None


def _section_text(section: Any) -> tuple[list[str], list[str]]:
    """The text lines a malformed HAR section holds, in order, and the values under its
    sensitive JSON keys. Each string leaf is split into lines, each {"name", "value"} item is
    read as the header line "name: value", and a string leaf serializing a JSON object or
    array is walked the same way (Astra Iter4 R3 #1)."""
    lines: list[str] = []
    keyed: list[str] = []
    stack: list[tuple[Any, int]] = [(section, 0)]
    while stack:
        value, decodes = stack.pop()
        if isinstance(value, str):
            lines.extend(value.splitlines())
            if decodes < _MAX_EMBEDDED_JSON_DECODES:
                parsed = _embedded_json(value)
                if parsed is not None:
                    stack.append((parsed, decodes + 1))
        elif isinstance(value, dict):
            name = value.get("name")
            if isinstance(name, str) and "value" in value:
                # One header line per string or number the value holds, never the value's
                # Python repr (`Cookie: ['sid=...']` masked "['sid=...']", Mythos 5.2 R3-3). A
                # non-string name is no header name: its leaves are read as text below.
                lines.extend(f"{name}: {leaf}" for leaf in _scalar_leaves(value["value"]))
            for name, item in value.items():
                # `True` is an int too: a flag is not a credential (Mythos 5.2 F3).
                if isinstance(item, bool):
                    continue
                if _SENSITIVE_NAME.search(str(name)) and isinstance(item, (str, int, float)):
                    keyed.append(str(item))
            stack.extend((item, decodes) for item in reversed(list(value.values())))
        elif isinstance(value, list):
            stack.extend((item, decodes) for item in reversed(value))
    return lines, keyed


def _header_text_secrets(text: str) -> list[str]:
    """Credential header and Set-Cookie values on the header lines of raw HTTP text."""
    found: list[str] = []
    for match in re.finditer(
        r"(?im)^(authorization|proxy-authorization|cookie|x-api-key)\s*:\s*(.+)$",
        text,
    ):
        found.extend(_credential_parts(match.group(1), match.group(2).strip()))
    for match in re.finditer(r"(?im)^set-cookie\s*:\s*[^=;\r\n]+=([^;\r\n]*)", text):
        if match.group(1):
            found.append(match.group(1))
    return found


def _malformed_section_secrets(section: Any) -> list[str]:
    """Credentials recognizable in a malformed HAR section. Its fields cannot be read as a
    request or response, so its text is read as header lines (any credential header name,
    as `_credential_header_name`), bearer tokens and sensitive JSON keys, including JSON
    serialized into a string; the section itself is replaced (`_sanitize_har`), but a copy
    echoed in another entry or field is masked with these."""
    lines, keyed = _section_text(section)
    text = "\n".join(lines)
    found = _header_text_secrets(text)
    for match in _HEADER_LINE.finditer(text):
        name, value = match.group(1), _header_line_value(match)
        # The fixed secret headers and Set-Cookie are split into parts above.
        if name.lower() in _SECRET_HEADERS or name.lower() == "set-cookie":
            continue
        if _credential_header_name(name) and len(value) >= _MIN_AUTH_CREDENTIAL:
            found.append(value)
    found.extend(
        token for token in _BEARER_TEXT.findall(text) if len(token) >= _MIN_AUTH_CREDENTIAL
    )
    # As the header-line and bearer values: a short keyed value (`5`, `"a"`) would corrupt
    # unrelated artifact text (Mythos 5.2 F3).
    found.extend(value for value in keyed if len(value) >= _MIN_AUTH_CREDENTIAL)
    return found


# The members a HAR 1.2 header, cookie and form parameter object may hold, by list field
# (`_is_valid_har_field`). `sameSite` is not in HAR 1.2 itself; browsers write it.
_HAR_FIELD_MEMBERS = {
    "headers": frozenset({"name", "value", "comment"}),
    "cookies": frozenset({
        "name", "value", "path", "domain", "expires", "httpOnly", "secure", "sameSite", "comment",
    }),
    "params": frozenset({"name", "value", "fileName", "contentType", "comment"}),
}
# The optional HAR members of a field object: attributes of the field, never its credential.
# A dropped item's values under these keys are not harvested, so a cookie's domain
# ("127.0.0.1") or path ("/account") never masks the target URL (Mythos 5.2 R3-3).
_HAR_METADATA_KEYS = frozenset({
    "domain", "path", "expires", "httpOnly", "secure", "sameSite", "fileName", "contentType",
    "comment",
})
_METADATA_KEYS_LOWER = frozenset(key.lower() for key in _HAR_METADATA_KEYS)


def _is_valid_har_field(item: object, kind: str) -> bool:
    """A HAR 1.2 header, cookie or form parameter object (`kind` "headers", "cookies" or
    "params"): a string `name` and a string `value`, no member outside the HAR 1.2 members
    of its kind, and every other member a scalar (a string, a boolean or null).

    The one shape the artifact sanitizer keeps and reads as a field, and the one shape the
    attestation accepts (`_attestable_entry`): anything else would be read as its Python repr
    (Mythos 5.2 F1) or carry a credential in a member the sanitizer never masks, such as
    `{"name": "pref", "value": "x", "sid": ...}` (Mythos 5.2 R3-1). It is dropped from the
    artifact, harvested leaf by leaf (`_dropped_leaf_secrets`), and withholds its entry's
    response (`_sanitize_har`). sqlmap writes `{"name", "value"}` string pairs only."""
    if not isinstance(item, dict):
        return False
    if not (isinstance(item.get("name"), str) and isinstance(item.get("value"), str)):
        return False
    allowed = _HAR_FIELD_MEMBERS[kind]
    return all(
        key in allowed
        and (key in ("name", "value") or member is None or isinstance(member, (str, bool)))
        for key, member in item.items()
    )


def _field_items(value: Any, kind: str) -> list[dict[str, Any]]:
    """The valid HAR fields (`_is_valid_har_field`) of a HAR list field; nothing when the
    field is not a list."""
    if not isinstance(value, list):
        return []
    return [item for item in value if _is_valid_har_field(item, kind)]


def _dropped_items(value: Any, kind: str) -> list[Any]:
    """What `_keep_field_items` drops from a HAR list field: the whole field when it is present
    but not a list, else its items that are not valid HAR fields (`_is_valid_har_field`).
    Null carries nothing (as `_malformed_section`)."""
    if value is None:
        return []
    if not isinstance(value, list):
        return [value]
    return [item for item in value if not _is_valid_har_field(item, kind)]


def _malformed_post_text(post: Any) -> bool:
    """A request `postData.text` that is present but neither a string nor null: never read
    as a body (`_request_body_text` would read its repr), so it is harvested as text and
    replaced (`_sanitize_har`)."""
    text = post.get("text") if isinstance(post, dict) else None
    return text is not None and not isinstance(text, str)


# The members of a HAR 1.2 request `postData` and response `content` object (Mythos 5.2 R5).
_HAR_POSTDATA_KEYS = frozenset({"mimeType", "params", "text", "comment"})
_HAR_CONTENT_KEYS = frozenset({"size", "compression", "mimeType", "text", "encoding", "comment"})
# The members whose value this module reads, by the values it reads. `encoding` is a HAR 1.2
# member of `content` only; sqlmap writes `postData.encoding` "base64" for a request body
# that is not UTF-8 (sqlmap lib/utils/har.py). `truncated` is in neither: it marks a body as
# incomplete (`_har_records` reads it, `_withhold_body` writes it). Any other value is never
# read as these members, so it is an extra member too: `"truncated": "<token>"` would
# otherwise attest and be written as it is.
_BODY_MEMBER_VALUES: dict[str, tuple[object, ...]] = {
    "encoding": (None, "", "base64"),
    "truncated": (True, False),
}
# The HAR 1.2 members of a body that are metadata, by the type HAR 1.2 gives them: text or
# null, a number (an integer: sqlmap writes `len(...)`; a boolean is no size) or null. Any
# other value under one is never read as that member, so it is an extra member too:
# `"compression": {"sid": "<token>"}` or `"mimeType": ["<token>"]` would otherwise attest
# and be written as it is (Mythos Iter6 R1 P2-1).
_BODY_MEMBER_TYPES: dict[str, str] = {
    "mimeType": "text", "comment": "text", "size": "integer", "compression": "integer",
}


def _typed_body_member(key: str, value: Any) -> bool:
    """Whether `value` has the type HAR 1.2 gives the body member `key`
    (`_BODY_MEMBER_TYPES`); a member without one (`text`, `params`) is checked where it is
    read (`_malformed_post_text`, `_dropped_items`)."""
    kind = _BODY_MEMBER_TYPES.get(key)
    if kind is None or value is None:
        return True
    if kind == "text":
        return isinstance(value, str)
    return isinstance(value, int) and not isinstance(value, bool)


def _extra_body_members(body: Any, kind: str) -> dict[str, Any]:
    """The members of a request `postData` (`kind` "postData") or response `content`
    (`kind` "content") object that are neither HAR 1.2 members of it (`_HAR_POSTDATA_KEYS`,
    `_HAR_CONTENT_KEYS`) holding a value of the member's type (`_typed_body_member`) nor
    `encoding` and `truncated` holding a value this module reads (`_BODY_MEMBER_VALUES`);
    none for a body that is not an object (read whole instead).

    Such a member (`"sid": ...` beside the text) is never read as the body, so the raw HAR is
    unattested (`_attestable_entry`), the member is harvested leaf by leaf
    (`_dropped_leaf_secrets`) and dropped from the artifact, and its entry's response is
    withheld (`_sanitize_har`), as for an unclosed header, cookie or form parameter."""
    if not isinstance(body, dict):
        return {}
    members = _HAR_POSTDATA_KEYS if kind == "postData" else _HAR_CONTENT_KEYS
    extra: dict[str, Any] = {}
    for key, value in body.items():
        allowed = _BODY_MEMBER_VALUES.get(key)
        if allowed is not None:
            # `type(...)`: 1 == True and 0 == False, but a number is not the flag.
            if not any(type(value) is type(ok) and value == ok for ok in allowed):
                extra[key] = value
        elif key not in members or not _typed_body_member(key, value):
            extra[key] = value
    return extra


@dataclass(slots=True, kw_only=True, frozen=True)
class _DroppedField:
    # What `_keep_field_items` drops from one HAR field (`_dropped_items`).
    items: list[Any]
    # The field itself was not a list (`cookies: {"sid": ...}`): its one item is a mapping of
    # names to values, never a single {name, value} field object (Astra Iter5 R2 #1).
    whole: bool
    # Its dicts may hold HAR field metadata (a cookie's `path`, a header's `comment`), the
    # target's own, never harvested. The extra members of a body (`_members_field`) hold
    # none: a `comment` there is one of another type than text, a credential's container
    # (Mythos Iter6 R1 P2-1).
    metadata: bool = True


def _dropped_field(value: Any, kind: str) -> _DroppedField:
    return _DroppedField(
        items=_dropped_items(value, kind), whole=value is not None and not isinstance(value, list)
    )


def _section_dropped_items(section: dict[str, Any], *, request: bool) -> dict[str, _DroppedField]:
    """The dropped items (`_dropped_field`) of a well-formed section's headers, cookies and,
    for a request, `postData.params`, a malformed `postData.text` (key "postText") and the
    members of `postData` outside its HAR 1.2 schema (key "postDataMembers", one mapping), or a
    `postData` that is not an object (kept whole); for a response, the members of `content`
    outside its schema (key "contentMembers"), or a `content` that is not an object (kept
    whole). By field; a field that drops nothing is left out."""
    fields = {key: _dropped_field(section.get(key), key) for key in ("headers", "cookies")}
    post = section.get("postData")
    if request and isinstance(post, dict):
        fields["params"] = _dropped_field(post.get("params"), "params")
        if _malformed_post_text(post):
            fields["postText"] = _DroppedField(items=[post["text"]], whole=True)
        fields["postDataMembers"] = _members_field(_extra_body_members(post, "postData"))
    elif request and _malformed_section(post):
        # A request body that is not an object (`"user=a&password=..."`) is replaced by {}.
        fields["postData"] = _DroppedField(items=[post], whole=True)
    content = section.get("content")
    if not request and isinstance(content, dict):
        fields["contentMembers"] = _members_field(_extra_body_members(content, "content"))
    elif not request and _malformed_section(content):
        # A response body that is not an object (`"sid=..."`) is never read as one: replaced
        # by {} and withheld (`_sanitize_har`).
        fields["content"] = _DroppedField(items=[content], whole=True)
    return {key: dropped for key, dropped in fields.items() if dropped.items}


def _members_field(extra: dict[str, Any]) -> _DroppedField:
    # The extra members of a body, read as one mapping of names to values (`whole`): a member
    # named "name" is a value, never a field label, and one named "comment" is no metadata.
    return _DroppedField(items=[extra] if extra else [], whole=True, metadata=False)


# ---------------------------------------------------------------------------------------------
# Dropped-item leaf harvester (Mythos 5.2 R3-2, R3-3)
#
# A dropped item is never read as a field, so nothing tells which of its values was the
# credential: every scalar leaf of it is one, whatever shape holds it (a mapping, a pair list,
# a nested object, a list of strings, a number). Its response is withheld (`_sanitize_har`);
# these values mask an echo of it elsewhere in the scan's artifacts. What is not harvested:
# values under HAR metadata keys (`_HAR_METADATA_KEYS`) and Set-Cookie attributes, which are
# the target's own host and paths; the value of a benign header line (`Host: ...`); a field
# label (a field object's short `name`, or a word of `_FIELD_LABELS` where a name stands: a
# bare list item or the first of a `[name, value]` pair, never a value under a key or after
# `=` or `:`); a value shorter than _MIN_AUTH_CREDENTIAL. Never a Python repr: a container
# is walked, never formatted. A leaf under a key (a mapping member, the value of a field object
# or of a pair) is also read as the header line `key: leaf`, so an Authorization scheme
# credential (`{"Authorization": ["Basic ..."]}`) is split as in a header (Mythos 5.2 R4).
# Every regex here is linear in the leaf's length: a hostile HAR cannot stall the scan.
# ---------------------------------------------------------------------------------------------

# Field names a dropped item may hold as a leaf (`[["Cookie", "sid=..."]]`, a bare
# "Authorization" item). Harvesting one would mask that word in every artifact, header names
# included, so a leaf equal to one (case-insensitively) in a name position is never harvested
# whole. A value is harvested whatever word it is: `{"password": "secret"}` (Mythos 5.2 R4).
_FIELD_LABELS = frozenset({
    *_SECRET_HEADERS, "set-cookie", "x-auth-token", "x-csrf-token", "x-xsrf-token",
    "x-session-id", "accept", "accept-encoding", "accept-language", "content-type",
    "content-length", "user-agent", "host", "origin", "referer", "location", "connection",
    "cache-control", "pragma", "password", "passwd", "pwd", "pass", "token", "access_token",
    "refresh_token", "id_token", "secret", "client_secret", "api_key", "api-key", "apikey",
    "session", "sessionid", "session_id", "phpsessid", "jsessionid", "auth", "csrf",
    "csrf_token", "csrftoken", "xsrf", "credential", "credentials", "user", "username", "login",
    "email",
})
# Header lines whose value is never a credential and often the target's own URL or host
# (`Host: 127.0.0.1:9`, `Referer: http://...`): a dropped item's such line harvests nothing.
_BENIGN_HEADERS = frozenset({
    "accept", "accept-encoding", "accept-language", "accept-charset", "content-type",
    "content-length", "content-encoding", "user-agent", "host", "origin", "referer",
    "location", "connection", "cache-control", "pragma", "date", "server", "vary",
    "transfer-encoding", "keep-alive", "last-modified", "expires",
})
# Set-Cookie attributes: the value after one is the cookie's scope, never its credential.
_COOKIE_ATTRIBUTES = frozenset({
    "path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "priority",
    "partitioned", "comment", "version",
})
# A `name=value` pair inside text (a form, a cookie string, a sentence quoting one). The
# lookbehind starts a name only at the start of a run of name characters, so `finditer` is
# linear on a long run without `=` (it was quadratic: 6.5 s on 64 KB, Mythos 5.2 R4). The
# value stops at a space, comma or quote; `_text_pair_values` also reads it whole.
_TEXT_PAIR = re.compile(r"(?<![A-Za-z0-9_.\-\[\]%])([A-Za-z0-9_.\-\[\]%]+)=([^\s;&\"',]*)")
# A line that is an HTTP authentication scheme and its credential (`Basic dXNlcjpwYXNz`,
# `Token ...`, `ApiKey ...`, `Negotiate ...`): the credential is harvested apart from it.
_AUTH_SCHEME_LINE = re.compile(
    r"(?i)(?:basic|bearer|token|apikey|api-key|negotiate|digest|ntlm|hoba|mutual|dpop|"
    r"aws4-hmac-sha256|hawk|sharedkey)[ \t]+(\S.*)"
)
# Quoted text in a leaf that is not JSON (`{'sid': '...'}`, a log line quoting a value).
_QUOTED_TEXT = re.compile(r"'([^'\r\n]{4,})'|\"([^\"\r\n]{4,})\"")
_ABSOLUTE_URL = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://\S+$")
# A field object's `name` is a label (`pref`, `user`), harvested whole only from this length.
_MIN_LABEL_SECRET = _MIN_CREDENTIAL_PART


def _number_text(value: int | float) -> str:
    """A JSON number as the text an echo of it holds; "" when it has none (an int past the
    interpreter's digit limit)."""
    try:
        return str(value)
    except ValueError:
        return ""


def _url_secrets(url: str) -> list[str]:
    """The query and matrix values and the userinfo password of an absolute URL, never the URL
    itself, its host or its path: those are the target's (Mythos 5.2 R3-3)."""
    try:
        parts = urlsplit(url)
        password = parts.password
    except ValueError:
        return []
    found = [password] if password else []
    for piece in (parts.query, *parts.path.split(";")[1:]):
        found.extend(value for _, value in parse_qsl(piece, keep_blank_values=True))
    return found


def _pair_value_secrets(value: str) -> tuple[list[str], bool]:
    """The credentials of one `name=value` value (a URL value by `_url_secrets`), and
    whether they cover it (it was harvested whole or read as a URL). A value is never a label:
    `password=secret` harvests "secret" (Mythos 5.2 R4)."""
    found: list[str] = []
    covered = True
    raw = value.strip().strip('"')
    for candidate in dict.fromkeys((raw, unquote_plus(raw))):
        if _ABSOLUTE_URL.match(candidate):
            found.extend(_url_secrets(candidate))
        elif len(candidate) >= _MIN_AUTH_CREDENTIAL:
            found.append(candidate)
        else:
            covered = False
    return found, covered


def _attribute_values(text: str) -> set[str]:
    """The values of the Set-Cookie attributes in a text (`Path=/account`, `Domain=...`):
    a cookie's scope, the target's own path and host, never a credential (Mythos 5.2 R3-3)."""
    values: set[str] = set()
    for piece in re.split(r"[;&\r\n]", text):
        name, separator, value = piece.partition("=")
        if separator and name.strip().lower() in _COOKIE_ATTRIBUTES:
            values.update((value, value.strip(), value.strip().strip('"')))
    return values


def _scoped_header_secrets(text: str) -> list[str]:
    """`_header_text_secrets` of a dropped item's text without the values of Set-Cookie
    attributes it holds: `Cookie: sid=...; Domain=127.0.0.1` never masks the host."""
    attributes = _attribute_values(text)
    return [value for value in _header_text_secrets(text) if value not in attributes]


def _text_pair_values(text: str) -> list[str]:
    """The whole value of each `name=value` pair of a text, read as a cookie string (split on
    `;` and `&`, each piece partitioned at its first `=`) and as a form (`parse_qsl` of each
    `;` piece), Set-Cookie attributes excepted. Unlike `_TEXT_PAIR`, a value keeps its commas,
    spaces and quotes: `sid=abcd1234,efgh5678` -> `abcd1234,efgh5678` (Mythos 5.2 R4)."""
    values: list[str] = []
    for piece in re.split(r"[;&\r\n]", text):
        name, separator, value = piece.partition("=")
        if separator and name.strip().lower() not in _COOKIE_ATTRIBUTES:
            values.append(value)
    for piece in re.split(r"[;\r\n]", text):
        values.extend(
            value
            for name, value in parse_qsl(piece, keep_blank_values=False)
            if name.strip().lower() not in _COOKIE_ATTRIBUTES
        )
    return values


def _only_pairs(text: str) -> bool:
    """Text that is nothing but `name=value` pairs separated by `;` or `&` (a form or a
    cookie string), each value non-empty and not only base64 padding (`dGVzdA==` is a token,
    not a pair)."""
    pieces = [piece.strip() for piece in re.split(r"[;&]", text) if piece.strip()]
    if not pieces:
        return False
    for piece in pieces:
        name, separator, value = piece.partition("=")
        pair = bool(separator and _TEXT_PAIR.fullmatch(piece) and value.strip("="))
        # A bare Set-Cookie attribute (`Secure`, `HttpOnly`) is part of a cookie string.
        if not pair and name.strip().lower() not in _COOKIE_ATTRIBUTES:
            return False
    return True


def _line_secrets(line: str, *, role: str, depth: int = 0) -> list[str]:
    """The credentials of one line of a dropped item's string leaf.

    A header line yields its credential parts (`_header_text_secrets`) and, unless the header
    is benign (`_BENIGN_HEADERS`), its value read as a line; an absolute URL its query
    values; any other text its bearer tokens, the credential after an authentication scheme
    (`_AUTH_SCHEME_LINE`), the value of each `name=value` pair in it, cut at a space, comma or
    quote and whole (`_text_pair_values`; Set-Cookie attributes excepted), its quoted
    substrings, and itself unless it is nothing but pairs that were all harvested.

    `role` is where the line stands: "value" (under a key, or after `:` or `=`), "item" (a
    bare list item, the first of a `[name, value]` pair) or "label" (a field object's name).
    Only an item or a label equal to a word of `_FIELD_LABELS` is left out, and a label is
    harvested whole only from _MIN_LABEL_SECRET characters."""
    text = line.strip()
    if not text:
        return []
    found: list[str] = []
    if _ABSOLUTE_URL.match(text):
        # Before the header-line reading: `http://host/...` is no `Name: value` line.
        return [*_BEARER_TEXT.findall(text), *_url_secrets(text)]
    header = _HEADER_LINE.fullmatch(text) if depth < 2 else None
    if header:
        name, value = header.group(1), _header_line_value(header)
        found.extend(_scoped_header_secrets(text))
        if name.lower() not in _BENIGN_HEADERS:
            found.extend(_line_secrets(value, role="value", depth=depth + 1))
        return [*found, *_BEARER_TEXT.findall(text)]
    found.extend(_BEARER_TEXT.findall(text))
    scheme = _AUTH_SCHEME_LINE.fullmatch(text)
    if scheme and scheme.group(1).strip() not in found:  # `Bearer` is read above
        found.append(scheme.group(1).strip())
    covered = True
    for match in _TEXT_PAIR.finditer(text):
        if match.group(1).lower() in _COOKIE_ATTRIBUTES:
            continue
        values, whole = _pair_value_secrets(match.group(2))
        found.extend(values)
        covered = covered and whole
    # The whole values (commas, spaces, quotes kept), only where they add to the cut ones. A
    # set, not the list: `v not in found` was quadratic on a leaf of distinct pairs (4.5 s on
    # 512 KB, Mythos 5.2 R5).
    seen = set(found)
    for value in _text_pair_values(text):
        for candidate in _pair_value_secrets(value)[0]:
            if candidate not in seen:
                seen.add(candidate)
                found.append(candidate)
    for single, double in _QUOTED_TEXT.findall(text):
        found.append(single or double)
    minimum = _MIN_LABEL_SECRET if role == "label" else _MIN_AUTH_CREDENTIAL
    if (
        not (covered and _only_pairs(text))
        and (role == "value" or text.lower() not in _FIELD_LABELS)
        and len(text) >= minimum
    ):
        found.append(text)
    return found


def _text_leaf_secrets(text: str, *, role: str, key: str | None = None) -> list[str]:
    """The credentials of a dropped item's string leaf: each of its lines read by
    `_line_secrets`, a multi-line leaf harvested whole too, and, under a `key` that is a
    header name (not a benign one), each line read as the header line `key: line` as well
    (`_header_text_secrets`: an Authorization scheme credential, a cookie value). What the
    header reading adds is appended after the leaf's own values, never repeated."""
    lines = text.splitlines()
    found = [text] if len(lines) > 1 else []
    for line in lines:
        found.extend(_line_secrets(line, role=role))
    if key is not None and _HEADER_NAME.fullmatch(key) and key.lower() not in _BENIGN_HEADERS:
        seen = set(found)
        for line in lines:
            for value in _scoped_header_secrets(f"{key}: {line.strip()}"):
                if value not in seen:
                    seen.add(value)
                    found.append(value)
    return found


def _member_role(key: Any, *, mapping: bool) -> str:
    """The role of a dict member in a dropped item (`_dropped_leaf_secrets`). A `name` is a
    name either way: a field object's label, or in a field that is a mapping (`mapping`) a
    cookie or header named "name", whose value is still never a bare field name."""
    if key == "name":
        return "item" if mapping else "label"
    return "benign" if str(key).lower() in _BENIGN_HEADERS else "value"


# (value, embedded-JSON decodes so far, its role, the field's own mapping, the key it is under)
_LeafFrame = tuple[Any, int, str, bool, str | None]


def _member_frames(
    value: dict[str, Any], decodes: int, mapping: bool, *, metadata: bool = True
) -> list[_LeafFrame]:
    """The members of a dict in a dropped item, in order, each under its own key; a field
    object's `value` is under its `name` when that is a string, so
    `{"name": "Authorization", "value": ["Basic ..."]}` is read as that header. Values under
    a HAR metadata key (`_HAR_METADATA_KEYS`, case-insensitively) are skipped where the item
    may hold field metadata (`metadata`, `_DroppedField.metadata`)."""
    name = value.get("name")
    frames: list[_LeafFrame] = []
    for key, member in value.items():
        if metadata and str(key).lower() in _METADATA_KEYS_LOWER:
            continue
        under = name if key == "value" and isinstance(name, str) else str(key)
        frames.append((member, decodes, _member_role(key, mapping=mapping), False, under))
    return frames


def _list_frames(
    value: list[Any] | tuple[Any, ...], decodes: int, role: str, key: str | None
) -> list[_LeafFrame]:
    """The members of a list in a dropped item, in order. A `[name, value]` pair whose name
    is a string reads its value under that name (`[["Authorization", "Basic ..."]]`), and its
    name as an item; any other list passes its own role and key to its members.

    Under a key, a two-item list is read both ways, since nothing tells a pair from two
    values: its second item under the key and under its first, and its first under the key
    unless it is a field name (`_FIELD_LABELS`) and the key is not (`_names_a_field`), when it
    is read as an item instead. So `{"password": ["secret", "x"]}` harvests "secret" and
    `{"Authorization": ["Custom T", "x"]}` splits "Custom T" as that header (Mythos 5.2 R5),
    while `{"jar": [["Authorization", "Custom T"]]}` splits "T" as that header and never
    harvests the name "Authorization" (Mythos Iter6 R1 P1-2)."""
    if len(value) == 2 and isinstance(value[0], str):
        name, second = value
        pair = (second, decodes, "value", False, name)
        if key is None:
            return [(name, decodes, "item", False, None), pair]
        if name.strip().lower() in _FIELD_LABELS and not _names_a_field(key):
            first: _LeafFrame = (name, decodes, "item", False, None)
        else:
            first = (name, decodes, role, False, key)
        if isinstance(second, (dict, list, tuple)):
            # Walk a nested container once: pushing it twice per level is O(2^depth) (Mythos R2).
            chosen = pair if first[2] == "item" else (second, decodes, role, False, key)
            return [first, chosen]
        return [first, (second, decodes, role, False, key), pair]
    return [(member, decodes, role, False, key) for member in value]


def _names_a_field(key: str) -> bool:
    """A key that is itself a header, cookie or parameter name (`sid`, `password`,
    `PHPSESSID`, `Authorization`) rather than a container's (`jar`, `0`): a list under it
    holds its values, so even a field-name word in it is a value (`{"sid": ["password",
    "x"]}`)."""
    return _credential_header_name(key) or key.strip().lower() in _FIELD_LABELS


def _dropped_leaf_secrets(item: Any, *, whole: bool, metadata: bool = True) -> list[str]:
    """Every credential a dropped item may carry, read from each scalar leaf it holds.

    Dicts, lists and tuples are walked (iteratively, so a deep value cannot exhaust the
    stack); a dict's keys are names, never leaves, and its values under a HAR metadata key
    are skipped (`_member_frames`) unless the item holds no field metadata (`metadata` false:
    a body's extra members, `_members_field`). A string leaf is read by `_text_leaf_secrets`,
    under the key it sits under (a mapping member's key, a field object's name, a pair's
    name), and one serializing a JSON object or array is walked as well (at most
    _MAX_EMBEDDED_JSON_DECODES nested decodes); a number (never a boolean) is read as its
    text. The `name` member of a dict inside the item is a field label; in a field that is a
    mapping instead of a list (`whole`), `name` is a cookie or header named "name", its value
    a value (Astra Iter5 R2 #1). A value under a benign header name (`{"Host": ...}`,
    `_BENIGN_HEADERS`) yields only the query values of a URL, never the target's host. The
    top-level item stands where a name may ("item"): a bare "Authorization" is not
    harvested, a value under a key always."""
    found: list[str] = []
    # The role is "value", "item", "label" (under a field object's name) or "benign" (under a
    # benign header name).
    stack: list[_LeafFrame] = [(item, 0, "item", whole, None)]
    while stack:
        value, decodes, role, mapping, key = stack.pop()
        if role == "benign":
            if isinstance(value, str) and _ABSOLUTE_URL.match(value.strip()):
                found.extend(_url_secrets(value.strip()))
            elif isinstance(value, (list, tuple)):
                stack.extend((member, decodes, role, False, key) for member in reversed(value))
            continue
        if isinstance(value, str):
            found.extend(_text_leaf_secrets(value, role=role, key=key))
            if decodes < _MAX_EMBEDDED_JSON_DECODES:
                parsed = _embedded_json(value)
                if parsed is not None:
                    stack.append((parsed, decodes + 1, "item", False, None))
        elif isinstance(value, bool) or value is None:
            continue  # a flag or null is not a credential (Mythos 5.2 F3)
        elif isinstance(value, (int, float)):
            text = _number_text(value)
            if len(text) >= (_MIN_LABEL_SECRET if role == "label" else _MIN_AUTH_CREDENTIAL):
                found.append(text)
        elif isinstance(value, dict):
            stack.extend(reversed(_member_frames(value, decodes, mapping, metadata=metadata)))
        elif isinstance(value, (list, tuple)):
            stack.extend(reversed(_list_frames(value, decodes, role, key)))
    return found


def _dropped_field_secrets(dropped: _DroppedField) -> list[str]:
    """Credentials recognizable in the items a well-formed section's field drops (Mythos 5.2
    F2, R3-2): every leaf of every item (`_dropped_leaf_secrets`), whatever the field. Values
    shorter than _MIN_AUTH_CREDENTIAL are left out: the item itself is dropped from the
    artifact and its response withheld (`_sanitize_har`), so only an echo elsewhere is masked
    with these."""
    found: list[str] = []
    for item in dropped.items:
        found.extend(_dropped_leaf_secrets(item, whole=dropped.whole, metadata=dropped.metadata))
    return [value for value in found if len(value) >= _MIN_AUTH_CREDENTIAL]


def _scalar_leaves(value: Any) -> list[str]:
    """The strings and numbers (as text) a JSON value holds, in order; booleans and null are
    not credentials (Mythos 5.2 F3). Object keys are not leaves. Iterative, so a deeply nested
    value cannot exhaust the stack."""
    leaves: list[str] = []
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            leaves.append(item)
        elif isinstance(item, (int, float)) and not isinstance(item, bool):
            leaves.append(_number_text(item))
        elif isinstance(item, dict):
            stack.extend(reversed(list(item.values())))
        elif isinstance(item, list):
            stack.extend(reversed(item))
    return leaves


def _artifact_secrets(har: dict[str, Any] | None, traffic: str) -> list[str]:
    found = _malformed_container_secrets(har)
    for entry in _har_entry_list(har):
        if not isinstance(entry, dict):
            # Dropped from the artifact (`_sanitize_har`); what it quotes may be echoed in
            # another entry (Astra Iter5 R1 #2).
            found.extend(_malformed_section_secrets(entry))
            continue
        for section in (entry.get("request"), entry.get("response")):
            # A HAR entry may hold a null or malformed request or response (no answer read).
            # A malformed one is read as text (Astra Iter4 R2 #1): its fields are unreadable,
            # but a credential it quotes may be echoed elsewhere in the HAR.
            if _malformed_section(section):
                found.extend(_malformed_section_secrets(section))
            if not isinstance(section, dict):
                continue
            # A non-dict header or cookie is not read as a field: `_attestable_entry` leaves
            # such a HAR unattested, and `_sanitize_har` drops the item and withholds the
            # response. What it carries is harvested as text below, for an echo elsewhere.
            for header in _field_items(section.get("headers", []), "headers"):
                name = str(header.get("name", "")).lower()
                value = str(header.get("value", ""))
                if name in _SECRET_HEADERS and value:
                    found.extend(_credential_parts(name, value))
                elif name == "set-cookie" and value:
                    cookie = value.split(";", 1)[0].partition("=")[2]
                    if cookie:
                        found.append(cookie)
            found.extend(
                str(cookie.get("value"))
                for cookie in _field_items(section.get("cookies", []), "cookies")
                if cookie.get("value")
            )
            dropped = _section_dropped_items(section, request=section is entry.get("request"))
            for field in dropped.values():
                found.extend(_dropped_field_secrets(field))
    found.extend(_header_text_secrets(traffic))
    return list(dict.fromkeys(value for value in found if value))


def _malformed_container_secrets(har: Any) -> list[str]:
    """Credentials recognizable in a `log` that is not an object or `entries` that is not a
    list (`{"log": [{"Authorization": "Bearer ..."}]}`). No entry is read from either, and
    `_sanitize_har` replaces it by an empty one, so these mask an echo elsewhere in the scan's
    artifacts (Astra Iter5 R1 #2)."""
    log = har.get("log") if isinstance(har, dict) else None
    if _malformed_section(log):
        return _malformed_section_secrets(log)
    entries = log.get("entries") if isinstance(log, dict) else None
    if entries is not None and not isinstance(entries, list):
        return _malformed_section_secrets(entries)
    return []


def _redact_text(text: str, secrets: list[str]) -> str:
    # Longest first: a token that is also part of its own "Bearer <token>" header value must
    # not be masked first, which would leave the longer value unmatched around the mask.
    for secret in sorted(dict.fromkeys(s for s in secrets if s), key=len, reverse=True):
        text = text.replace(secret, _MASK)
    return text


def _redact_json(value: Any, secrets: list[str]) -> Any:
    if isinstance(value, dict):
        return {key: _redact_json(item, secrets) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_json(item, secrets) for item in value]
    if isinstance(value, str):
        return _redact_text(value, secrets)
    return value


def _redact_traffic(text: str, secrets: list[str]) -> str:
    text = _redact_text(text, secrets)
    for name in _SECRET_HEADERS:
        text = re.sub(rf"(?im)^({re.escape(name)}\s*:\s*).*$", rf"\1{_MASK}", text)
    text = re.sub(r"(?im)^(set-cookie\s*:\s*[^=;\r\n]+)=([^;\r\n]*)(.*)$", rf"\1={_MASK}\3", text)
    return text


def _dict_items(value: Any) -> list[dict[str, Any]]:
    """The dict items of a HAR list field; nothing when the field is not a list."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _keep_field_items(section: dict[str, Any], key: str) -> list[dict[str, Any]]:
    """Drop the items of a HAR list field (`key` "headers", "cookies" or "params") that are
    not valid HAR 1.2 fields (`_is_valid_har_field`), and a field that is not a list, in place.

    Such an item is never read as a field, only leaf by leaf (`_dropped_field_secrets`), so the
    artifact cannot keep it: a header written as the string "Authorization: ..." or with the
    value ["sid=..."], or a cookie carrying a sibling member `"sid": ...` beside its name and
    value, would otherwise survive unmasked, and its entry's response is withheld
    (`_sanitize_har`)."""
    if key not in section:
        return []
    kept = section[key] = _field_items(section[key], key)
    return kept


def _drop_unrepresentable_int(section: dict[str, Any], key: str) -> None:
    """Remove a numeric HAR field `int()` cannot read (`1e400` loads as inf, NaN, text), so
    the artifact keeps no value the record import (`_har_int`) would read as 0 anyway."""
    if key not in section:
        return
    try:
        int(section[key])
    except (TypeError, ValueError, OverflowError):
        del section[key]


def _sanitize_har(har: dict[str, Any], secrets: list[str]) -> dict[str, Any]:
    """Mask the credential fields of a canonical HAR in place.

    A malformed raw HAR never makes this raise: a `log` that is not an object or `entries`
    that is not a list is replaced by an empty one, non-dict entries are dropped (also by
    `_canonicalize_har`), a non-dict request or response is replaced by {}, every non-finite
    number becomes null (`_drop_non_finite`), headers, cookies and form parameters that are
    not valid HAR 1.2 fields (`_is_valid_har_field`) are dropped, and a body text that is neither a
    string nor null becomes "". The raw HAR stays unattested (`_attestable_entry`); only the
    artifact is made safe to write and import."""
    # A `log` that is not an object or `entries` that is not a list holds no entry the
    # sanitizer can read: it is replaced by an empty one, never written as it is (Astra Iter5
    # R1 #2; its credentials are harvested by `_malformed_container_secrets`).
    if "log" in har and not isinstance(har["log"], dict):
        har["log"] = {"entries": []}
    log = har.get("log")
    if isinstance(log, dict) and "entries" in log:
        # A non-dict entry is dropped (harvested by `_artifact_secrets`).
        entries = log["entries"]
        log["entries"] = _dict_items(entries) if isinstance(entries, list) else []
    for entry in _har_entry_list(har):
        _drop_unrepresentable_int(entry, "time")
        # A malformed request cannot tell which credentials it carried: only what
        # `_malformed_section_secrets` recognizes is masked, so an echo of anything else in
        # the response is withheld (as for an unreadable base64 request body).
        unreadable_request = _malformed_section(entry.get("request"))
        # A malformed section is never harvested, so it is replaced on the entry itself: a
        # request list or a response string holding "Authorization: ..." would otherwise be
        # written verbatim. An empty response keeps the exchange incomplete (`_har_records`).
        for key in ("request", "response"):
            if key in entry and not isinstance(entry[key], dict):
                entry[key] = {}
        request, response = _dict_section(entry, "request"), _dict_section(entry, "response")
        # A header, cookie or form parameter list holding what cannot be read as a field (a
        # string, an object instead of a list, Mythos 5.2 F2; a field whose name or value is
        # not a string, or a body text that is neither a string nor null, Astra Iter5 R1 #1) is
        # unreadable as well: its credentials are only what `_dropped_field_secrets`
        # recognizes. Read before `_keep_field_items` drops them; the response side too, as
        # its Set-Cookie may be echoed.
        unreadable_request = unreadable_request or any(
            _section_dropped_items(section, request=section is request)
            for section in (request, response)
        )
        _drop_unrepresentable_int(response, "status")
        for section in (request, response):
            for header in _keep_field_items(section, "headers"):
                name = str(header.get("name", "")).lower()
                if name in _SECRET_HEADERS:
                    header["value"] = _MASK
                elif name == "set-cookie":
                    value = str(header.get("value", ""))
                    cookie, separator, rest = value.partition(";")
                    key, equals, _ = cookie.partition("=")
                    header["value"] = f"{key}{equals}{_MASK}{separator}{rest}"
            for cookie in _keep_field_items(section, "cookies"):
                cookie["value"] = _MASK
        if _malformed_section(request.get("postData")):
            # Never read as a body (`_request_body_text`), so never masked: replaced, as a
            # malformed section is (its credentials harvested by `_dropped_field_secrets`).
            request["postData"] = {}
        post = request.get("postData")
        # Members outside the HAR 1.2 `postData` and `content` schema are dropped (Mythos 5.2
        # R5): read above as dropped items, so harvested (`_dropped_field_secrets`) and the
        # response withheld; a member beside the body would otherwise be written as it is.
        for key in _extra_body_members(post, "postData"):
            del post[key]
        for key in _extra_body_members(response.get("content"), "content"):
            del response["content"][key]
        if _malformed_post_text(post):
            # A body that is a list or an object is never read as one: replaced, as a
            # malformed `postData` is (its credentials harvested by `_dropped_field_secrets`).
            post["text"] = ""
        if isinstance(post, dict):
            for param in _keep_field_items(post, "params"):
                if _sensitive_form_param(param):
                    param["value"] = _MASK
        content = response.get("content")
        # A request body the masking decoder cannot read as UTF-8 text gave the masking list
        # nothing (or only what a lossy decode kept): an echo of it in the response could not
        # be redacted, so the response body is withheld too.
        opaque = (
            isinstance(post, dict)
            and post.get("encoding") == "base64"
            and _lenient_utf8_base64(post.get("text", "")) is None
        )
        for body in (post, content):
            if isinstance(body, dict) and body.get("encoding") == "base64":
                _unwrap_base64_body(body)
        if opaque or unreadable_request:
            if "content" in response and not isinstance(content, dict):
                content = response["content"] = {}
            if isinstance(content, dict):
                _withhold_body(content)
    _drop_non_finite(har)
    return har


def _drop_non_finite(value: Any) -> Any:
    """Replace every non-finite float (inf, -inf, NaN) of a JSON value by None, in place.

    A JSON number past the float range (`1e400`) loads as inf anywhere in the raw HAR
    (`timings.wait`, a custom field), and `json.dumps` would write the bare literal
    `Infinity`, which strict JSON readers reject."""
    if isinstance(value, dict):
        items = list(value.items())
    elif isinstance(value, list):
        items = list(enumerate(value))
    else:
        return value
    for key, item in items:
        if isinstance(item, float) and not math.isfinite(item):
            value[key] = None
        else:
            _drop_non_finite(item)
    return value


def _unwrap_base64_body(body: dict[str, Any]) -> None:
    """Leave no credential recoverable from a base64 HAR body (request or response).

    A UTF-8 body is stored as its text, so the artifact redaction that follows reaches the
    credentials inside it. Any other body is withheld and marked truncated: bytes that are
    not UTF-8 may carry a credential in another encoding (UTF-16, latin-1, compressed) that
    masking its UTF-8 bytes would miss, and a body that is not valid base64 could still be
    read by a lenient decoder."""
    decoded = _utf8_base64(body.get("text", ""))
    if decoded is None:
        _withhold_body(body)
        return
    body["text"] = decoded
    body.pop("encoding")


def _withhold_body(body: dict[str, Any]) -> None:
    """Replace a HAR body's text by the mask and mark it truncated (incomplete, not empty)."""
    body["text"] = _MASK
    body.pop("encoding", None)
    body["truncated"] = True


def _canonicalize_har(har: dict[str, Any], parts: Any) -> dict[str, Any]:
    """Rewrite each entry's URL to the target authority, in place.

    Non-dict entries are dropped (a raw HAR holding one is already unattested,
    `_attestable_entry`), and an entry whose request is not a dict keeps it as is."""
    log = har.get("log")
    if not isinstance(log, dict) or not isinstance(log.get("entries"), list):
        return har
    log["entries"] = _dict_items(log["entries"])
    for entry in log["entries"]:
        request = entry.get("request")
        if not isinstance(request, dict):
            continue
        try:
            scanner_url = urlsplit(str(request.get("url", "")))
        except ValueError:
            # `http://[::1/a` cannot be rewritten to the target: it is replaced by the masked
            # target path, never kept. Its query credentials were harvested (`_query` reads
            # an unparseable URL too), and the raw HAR is unattested (`_attestable_entry`).
            request["url"] = urlunsplit((parts.scheme, _authority(parts), f"/{_MASK}", "", ""))
            continue
        request["url"] = urlunsplit(
            (parts.scheme, _authority(parts), scanner_url.path, scanner_url.query, "")
        )
    return har


def _dbms(report: dict[str, Any] | None, console: str) -> str:
    """sqlmap이 결정한 back-end DBMS를 보고서 또는 콘솔에서 추출한다."""
    for item in _report_items(report):
        if not isinstance(item, dict) or item.get("type_name") != "DBMS":
            continue
        value = item.get("value", [])
        candidates = value if isinstance(value, list) else [value]
        for entry in candidates:
            if isinstance(entry, dict):
                name = str(entry.get("dbms", "")).strip()
                if name:
                    return name
    match = re.search(r"(?im)^back-end DBMS:\s*([A-Za-z][A-Za-z0-9 ._-]{0,48})$", console)
    if match:
        return match.group(1).strip()
    return "unknown"


def _report_items(report: Any) -> list[Any]:
    """The `data` items of a sqlmap JSON report; none when the report is not an object or
    its `data` not a list. Items are returned as they are (a caller skips a non-dict one)."""
    data = report.get("data") if isinstance(report, dict) else None
    return data if isinstance(data, list) else []


def _techniques(report: dict[str, Any] | None) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for item in _report_items(report):
        if not isinstance(item, dict) or item.get("type_name") != "TECHNIQUES":
            continue
        value = item.get("value", [])
        if not isinstance(value, list):
            continue
        for injection in value:
            if not isinstance(injection, dict):
                continue
            data = injection.get("data", [])
            # Only a list is read: null, a number or a boolean raised TypeError out of
            # `_run_scan` (Astra Iter5 R1 #3), and a string or an object holds no technique.
            if not isinstance(data, list):
                continue
            for technique in data:
                if isinstance(technique, dict):
                    found.append(
                        {
                            "place": injection.get("place", ""),
                            "parameter": injection.get("parameter", ""),
                            "technique": technique.get("technique", ""),
                            "title": technique.get("title", ""),
                            "payload": technique.get("payload", ""),
                        }
                    )
    return found


def _import_har(
    har: dict[str, Any] | None,
    store: TransactionStore,
    context: ToolContext,
    techniques: list[dict[str, Any]],
    *,
    provenance: Literal["sanitized", "pre_attested"] = "sanitized",
    primary_index: int | None = None,
) -> list[dict[str, Any]]:
    """Add the sanitized HAR records; "pre_attested" once the raw HAR's secrets are registered.

    `primary_index` is the entry the report payload names, matched on the raw HAR; without
    it the entry is matched on `har` itself."""
    records = _har_records(har, context, techniques, primary_index=primary_index)
    for record in records:
        store.add(context.run_id, record, secret_capture_provenance=provenance)
    return records


def _har_records(
    har: dict[str, Any] | None,
    context: ToolContext,
    techniques: list[dict[str, Any]],
    *,
    primary_index: int | None = None,
) -> list[dict[str, Any]]:
    records = []
    # A `log` that is not an object or `entries` that is not a list holds no entry.
    entries = _har_entry_list(har)
    if primary_index is None:
        primary_index = _primary_har_index(entries, techniques)
    for index, entry in enumerate(entries, start=1):
        # A malformed section (a list, a string, null) is read as empty: the sanitizer stores
        # it as {} (`_sanitize_har`), and the raw HAR holding it is unattested.
        request = _dict_section(entry, "request")
        response = entry.get("response")
        # An entry without a response is recorded, but never as a complete exchange.
        absent = not isinstance(response, dict) or not response
        response = response if isinstance(response, dict) else {}
        content = _dict_section(response, "content")
        body = str(content.get("text", ""))
        incomplete = absent or content.get("truncated") is True
        if content.get("encoding") == "base64":
            body, readable = _response_body_text(body)
            incomplete = incomplete or not readable
        url = str(request.get("url", ""))
        if entry.get("comment") == _CONTROL_COMMENT:
            transaction_id = context.call_id + _CONTROL_SUFFIX
        elif index == primary_index:
            transaction_id = context.call_id
        else:
            transaction_id = f"{context.call_id}.http.{index:04d}"
        record = {
            "schema_version": SCHEMA_VERSION,
            "transaction_id": transaction_id,
            "producer_call_id": context.call_id,
            "run_id": context.run_id,
            "request": {
                "method": str(request.get("method", "")),
                "url": url,
                "headers": _header_pairs(request.get("headers", [])),
                "query": [
                    {"name": name, "value": value, "occurrence": occurrence}
                    for name, value, occurrence in _query(url)
                ],
                "body": {
                    "state": "captured",
                    "text": _request_body_text(request.get("postData", {})),
                    "truncated": False,
                },
            },
            "response": {
                "status": _har_int(response.get("status", 0)),
                "reason": str(response.get("statusText", "")),
                "http_version": str(response.get("httpVersion", "")),
                "headers": _header_pairs(response.get("headers", [])),
                "body": {
                    "state": "captured",
                    "text": body,
                    "bytes": len(body.encode("utf-8")),
                    "truncated": incomplete,
                },
            },
            "timing": {
                "duration_ms": _har_int(entry.get("time", 0)),
                "definition": "sqlmap HAR total client-side request time",
            },
            "execution": {
                "sent_at": str(entry.get("startedDateTime", "")),
                "redirects": [],
                "error": None,
                "timeout": False,
            },
        }
        records.append(record)
    return records


def _dict_section(section: dict[str, Any], key: str) -> dict[str, Any]:
    value = section.get(key)
    return value if isinstance(value, dict) else {}


def _strict_int(value: Any) -> int | None:
    """`int(value)`, or None when it cannot be read (`1e400` loads as inf, NaN, text, null)."""
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _har_int(value: Any) -> int:
    """A numeric HAR field for the record import; 0 when `int()` cannot read it.

    Never raises, so one unreadable number does not cost the masking harvest the entry's
    query, header and body credentials (`_har_record_secrets`). Attestation stays strict:
    `_attestable_entry` refuses such a duration or status."""
    found = _strict_int(value)
    return 0 if found is None else found


def _primary_har_index(entries: list[dict[str, Any]], techniques: list[dict[str, Any]]) -> int:
    payload = str(techniques[0].get("payload", "")) if techniques else ""
    if payload:
        for index, entry in enumerate(entries, start=1):
            request = entry.get("request", {})
            haystack = unquote_plus(
                str(request.get("url", ""))
                + "\n"
                + _request_body_text(request.get("postData", {}))
            )
            if payload in haystack:
                return index
    return 1


def _raw_primary_har_index(raw_har: Any, raw_report: Any) -> int | None:
    """The HAR entry the raw report's first technique payload names, matched before any
    masking; None when the raw HAR or report is malformed (the import then matches on the
    sanitized HAR, as it always did)."""
    if raw_har is None:
        return None
    try:
        return _primary_har_index(_har_entry_list(raw_har), _techniques(raw_report))
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def _header_pairs(headers: Any) -> list[dict[str, str]]:
    if not isinstance(headers, list):
        return []
    return [
        {"name": str(item.get("name", "")), "value": str(item.get("value", ""))}
        for item in headers
        if isinstance(item, dict)
    ]


def _query(url: str) -> list[tuple[str, str, int]]:
    seen: dict[str, int] = {}
    result = []
    try:
        query = urlsplit(url).query
    except ValueError:
        # An unparseable URL (`http://[::1/a?token=...`) still has its query read, so the
        # masking harvest keeps its credentials and the record import does not raise.
        query = url.partition("#")[0].partition("?")[2]
    for name, value in parse_qsl(query, keep_blank_values=True):
        occurrence = seen.get(name, 0)
        result.append((name, value, occurrence))
        seen[name] = occurrence + 1
    return result


def _finding(
    arguments: dict[str, Any],
    result: _ScanResult,
    records: list[dict[str, Any]],
    *,
    secrets: list[str] | None = None,
) -> Finding:
    evidence = _evidence(result.techniques, records, arguments["technique"])
    secrets = list(dict.fromkeys(_sensitive_values(arguments) + list(secrets or ())))
    scope = (
        f"sqlmap {result.version}; technique={arguments['technique']}; "
        f"level={arguments.get('level', 1)}; requests={result.request_count}; "
        f"back-end DBMS: {_dbms(result.report, result.console)}"
    )

    def finding(
        verdict: Verdict,
        code: str,
        rationale: str,
        *,
        missing: tuple[str, ...] = (),
        next_checks: tuple[str, ...] = (),
        extra_evidence: tuple[EvidenceRef, ...] = (),
    ) -> Finding:
        return Finding(
            check="sqli",
            verdict=verdict,
            title=f"SQL Injection {arguments['technique']} scan",
            target=_masked_url(arguments["url"], secrets),
            rationale=rationale,
            reason_code=code,
            evidence=evidence + extra_evidence,
            remediation=(
                "Bind all SQL values with parameterized queries, validate request structure, "
                "and avoid exposing database errors."
            ),
            limitations=(
                scope,
                (
                    "The verdict covers only the named parameter, request context, "
                    "and selected technique."
                    if arguments.get("path_segment_index") is None
                    else f"The verdict covers only URL path segment "
                    f"{arguments['path_segment_index']}, request context, and selected technique."
                ),
                f"Sanitized scanner artifacts: {result.directory}",
            ),
            missing_evidence=missing,
            next_checks=next_checks,
        )

    if result.budget_exceeded:
        return finding(
            Verdict.REVIEW,
            "SCAN_REQUEST_BUDGET_EXCEEDED",
            "The active scan exceeded its HTTP request budget and was terminated.",
            missing=("A complete scan within an approved request budget is required.",),
            next_checks=(
                f"Repeat with a larger max_requests (this scan allowed {result.request_count}); "
                "level 2 and 3 send several times more requests than level 1, so give them "
                "200 or more where the cap allows, or scan one technique at a time.",
            ),
        )
    if result.scope_violation:
        return finding(
            Verdict.REVIEW,
            "SCAN_SCOPE_VIOLATION_BLOCKED",
            f"The enforcing proxy blocked an out-of-scope request: {result.scope_violation}",
            missing=("A completed scan confined to the approved endpoint is required.",),
        )
    if result.timed_out:
        return finding(
            Verdict.REVIEW,
            "SCAN_TIMEOUT",
            "The active scan exceeded its execution timeout and was terminated.",
            missing=("A complete scan result is required.",),
        )
    if result.transport_mismatch:
        return finding(
            Verdict.REVIEW,
            "SQLMAP_EVIDENCE_MISMATCH",
            "The enforcing proxy request count and captured HAR entries did not match.",
            missing=("A complete one-to-one HTTP capture is required.",),
        )
    baseline_status = int(records[0]["response"].get("status", 0)) if records else 0
    if (
        result.return_code != 0
        and baseline_status >= _UNUSABLE_BASELINE_FROM
        and len(records) <= 1
    ):
        return finding(
            Verdict.REVIEW,
            "SQLMAP_BASELINE_NOT_USABLE",
            f"The original request was answered with HTTP {baseline_status}, and sqlmap stopped "
            f"(exit status {result.return_code}) after that request alone. Only the baseline "
            "was recorded, so no injection test ran.",
            missing=(
                "A scan of a baseline request the application answers normally (2xx or 3xx).",
            ),
            next_checks=(
                "Record the request again with values that return a normal result (for "
                "example an existing record) with http_request, and scan that call.",
            ),
        )
    if result.return_code != 0:
        return finding(
            Verdict.REVIEW,
            "SQLMAP_EXECUTION_FAILED",
            f"sqlmap exited with status {result.return_code}; no conclusive verdict was accepted.",
            missing=("A successful scanner exit with complete HTTP evidence is required.",),
        )
    if not _observable_records(records):
        return finding(
            Verdict.REVIEW,
            "SQLMAP_HTTP_EVIDENCE_INCOMPLETE",
            "The scan did not preserve complete observable HTTP request/response evidence.",
            missing=("At least one complete, untruncated HTTP exchange is required.",),
        )
    in_scope = [item for item in result.techniques if _technique_in_scope(item, arguments)]
    if result.techniques and not in_scope:
        reported = "; ".join(
            f"{item['place']} {item['parameter']} [{item['technique']}]"
            for item in result.techniques
        )
        return finding(
            Verdict.REVIEW,
            "SQLMAP_INCONCLUSIVE",
            "sqlmap reported an injection point other than the one this scan was approved "
            f"for: {reported}",
            missing=("A confirmation on the requested injection point is required.",),
            next_checks=("Review the saved HAR and report.json.",),
        )
    if in_scope:
        description = "; ".join(
            f"{item['parameter']} [{item['technique']}]: {item['title']}"
            for item in in_scope
        )
        return finding(
            Verdict.FAIL,
            "SQLMAP_CONFIRMED_SQLI",
            "sqlmap confirmed an injection point and completed false-positive checks: "
            f"{description}",
        )
    report_errors = (result.report or {}).get("error", [])
    diagnostic = result.console + "\n" + "\n".join(map(str, report_errors))
    heuristic = bool(
        re.search(r"might be SQL injectable|heuristic test turned out positive", diagnostic, re.I)
    )
    standard_negative = bool(report_errors) and all(
        "all tested parameters do not appear to be injectable" in str(error)
        for error in report_errors
    )
    # The host's benign control is not a scanner request: it only explains refused probes.
    controls = [
        record for record in records
        if record["transaction_id"] == str(record.get("producer_call_id")) + _CONTROL_SUFFIX
    ]
    scanned = [record for record in records if record not in controls]
    # A clean result needs a usable baseline: an unauthenticated, forbidden or failing first
    # response means the scanner never exercised the input it was pointed at.
    statuses = [int(record["response"].get("status", 0)) for record in scanned]
    baseline_status = statuses[0]
    baseline_blocked = _blocked_status(baseline_status)
    # The same holds for the probes: a WAF, an expired session, rate limiting or a failing
    # upstream (the gateway answers 502) on payload requests is not evidence of absence.
    probe_blocked = sorted({status for status in statuses[1:] if _blocked_status(status)})
    # A 403/406 the benign control got as well (same status and body) is the application
    # rejecting the input form, not a block of the attack. It is still no evidence of absence.
    refused = [
        (int(record["response"].get("status", 0)), _response_text(record))
        for record in scanned[1:]
        if int(record["response"].get("status", 0)) in INPUT_REJECTION_STATUSES
    ]
    input_rejected = not baseline_blocked and rejected_like_control(
        refused,
        [(int(r["response"].get("status", 0)), _response_text(r)) for r in controls],
    )
    if input_rejected:
        probe_blocked = [
            status for status in probe_blocked if status not in INPUT_REJECTION_STATUSES
        ]
    attack_refused = bool(refused) and not input_rejected
    probe_sql_error_4xx = _probe_sql_error_4xx(baseline_status, scanned)
    empty_baseline = (
        arguments["technique"] in {"boolean", "union", "auto"}
        and 200 <= baseline_status < 300
        and _empty_collection_baseline(records[0])
    )
    if (
        result.report
        and result.report.get("success")
        and standard_negative
        and not heuristic
        and not baseline_blocked
        and not probe_blocked
        and not input_rejected
        and not attack_refused
        and not probe_sql_error_4xx
        and not empty_baseline
    ):
        return finding(
            Verdict.PASS,
            "NO_SQLI_OBSERVED_IN_SCOPE",
            "sqlmap completed the selected technique and found no injectable parameter in scope.",
            next_checks=("Other SQLi techniques require separately approved scans.",),
        )
    reasons = []
    if baseline_blocked:
        reasons.append(
            f"the baseline request returned HTTP {baseline_status}; a negative result on a "
            "blocked or failing baseline is not accepted"
        )
    if input_rejected:
        reasons.append(
            "scanner probes received HTTP "
            f"{', '.join(sorted({str(status) for status, _ in refused}))}, and a benign "
            "control value sent in the same parameter after the scan got the same status and "
            "body: the refusal does not tell the attack input from a benign one. Input "
            "validation or type conversion can cause this, and so can a block that began "
            "during the scan and also refuses the later control (an IP or session ban). The "
            "payloads are not shown to have reached a query, and this is not a negative result"
        )
    if probe_blocked:
        observed = []
        if attack_refused and controls:
            control_status = int(controls[0]["response"].get("status", 0))
            control_pair = (control_status, _response_text(controls[0]))
            if control_pair in set(refused):
                detail = "the same refusal"
            elif any(status == control_status for status, _ in refused):
                detail = "the same status with a different body"
            else:
                detail = "a different status"
            observed.append(f"the benign control got HTTP {control_status}, {detail}")
        if attack_refused and any(names_a_waf(body) for _, body in refused):
            observed.append("a refusal page names a WAF or security filter")
        reasons.append(
            "scanner probes received HTTP "
            f"{', '.join(map(str, probe_blocked))}"
            + (f" ({'; '.join(observed)})" if observed else "")
            + "; a negative result with blocked, rate-limited or failing probe responses is "
            "not accepted"
        )
    if probe_sql_error_4xx:
        reasons.append(
            "scanner probes returned HTTP 4xx with a SQL query error indicator while the "
            "baseline succeeded, without a true/false differential; a negative result is not "
            "accepted"
        )
    if empty_baseline:
        reasons.append(
            "the baseline response returned an empty JSON collection; differential SQLi "
            "absence cannot be concluded without a non-empty baseline"
        )
    if heuristic:
        reasons.append("heuristic evidence suggested possible injection without confirmation")
    if report_errors:
        reasons.extend(str(error) for error in report_errors[:3])
    if result.report is None:
        reasons.append("machine-readable scanner report is missing or invalid")
    if result.return_code:
        reasons.append(f"scanner exited with status {result.return_code}")
    level = int(arguments.get("level", 1) or 1)
    next_checks = ["Review the saved HAR and console log."]
    if probe_sql_error_4xx:
        next_checks.append(
            "A SQL error-coded 4xx answered the probes while the baseline succeeded: the value "
            "is likely parsed as SQL in a context the level-"
            f"{level} payloads cannot close, such as an identifier (ORDER BY or GROUP BY "
            "column) or a numeric list (IN (...)). "
            + (
                "Repeat sqlmap_sqli_scan on the same request and parameter with level=3, "
                "technique=boolean and max_requests of 200 or more where the cap allows (level "
                "3 sends several times more requests), which adds ORDER BY/GROUP BY and "
                "parameter-replace payloads; a sqlmap 'not injectable' at a lower level does "
                "not close this item."
                if level < 3
                else "Level 3 found no differential either: confirm by hand with a balanced "
                "versus unbalanced syntax pair around the original value (for example the "
                "value in parentheses versus an unclosed parenthesis)."
            )
        )
    if input_rejected:
        next_checks.append(
            "Send the original request again with http_request: if it is refused now too, a "
            "block of this client followed the scan; if it still succeeds, find the value "
            "type the parameter accepts (for example a number), since probes of another type "
            "are refused before any query."
        )
    next_checks.append("Run another SQLi technique only as a separate approved scan.")
    # A refusal judged against the benign control cites both: one refused probe and the control.
    extra: tuple[EvidenceRef, ...] = ()
    if controls and refused:
        probe = next(
            record for record in scanned[1:]
            if int(record["response"].get("status", 0)) in INPUT_REJECTION_STATUSES
        )
        extra = tuple(
            EvidenceRef(
                record["transaction_id"], note, "/response/body/text",
                _response_text(record)[:1000],
            )
            for record, note in (
                (probe, f"sqlmap probe refused with HTTP {probe['response'].get('status')}"),
                (controls[0], "host benign control sent after the scan"),
            )
            if record["transaction_id"] not in {ref.call_id for ref in evidence}
        )
    return finding(
        Verdict.REVIEW,
        "SQLMAP_INCONCLUSIVE",
        "; ".join(reasons) or "The scanner did not produce a conclusive result.",
        missing=("A completed scanner confirmation or controlled negative result is required.",),
        next_checks=tuple(next_checks),
        extra_evidence=extra,
    )


def _response_text(record: dict[str, Any]) -> str:
    body = (record.get("response") or {}).get("body")
    text = body.get("text", "") if isinstance(body, dict) else ""
    return text if isinstance(text, str) else ""


_SQL_ERROR_4XX_RE = re.compile(
    r"\b(?:sql_query_failed|sql\s*syntax|sql\s*error|sqlstate|sqlexception|"
    r"syntax\s+error\s+at\s+or\s+near|unterminated\s+quoted\s+string|"
    r"ora-\d{4,5}|pg_query|sqlite3?\.|mysql_|jdbc|hibernate|bad\s+sql\s+grammar)\b",
    re.IGNORECASE,
)


def _blocked_status(status: int) -> bool:
    return status in _BLOCKED_STATUSES or status >= 500


def _probe_sql_error_4xx(baseline_status: int, records: list[dict[str, Any]]) -> bool:
    """True when a 2xx baseline is followed by a 4xx probe carrying a SQL error indicator."""
    if not (200 <= baseline_status < 300):
        return False
    for record in records[1:]:
        response = record.get("response") or {}
        status = int(response.get("status", 0))
        if not (400 <= status < 500):
            continue
        body = response.get("body")
        text = body.get("text", "") if isinstance(body, dict) else ""
        if isinstance(text, str) and _SQL_ERROR_4XX_RE.search(text):
            return True
    return False


_EMPTY_COLLECTION_KEYS = frozenset({
    "items", "data", "results", "rows", "records", "list", "entries", "content",
    "accounts", "notices", "faqs", "transactions",
})


_EMPTY_ENVELOPE_META_KEYS = frozenset({
    "page", "meta", "metadata", "pagination", "paging", "pageable", "pageinfo", "page_info",
    "links", "_links", "sort", "cursor",
})


def _empty_collection_baseline(record: dict[str, Any]) -> bool:
    """True when the baseline is an empty JSON list or an envelope whose collection is empty.

    A detail object that merely carries an empty metadata list (`{"id": 1, "tags": []}`)
    is not an empty collection: a dict qualifies only when a known collection key holds an
    empty list and no other list or nested object carries payload. Pagination/meta objects
    (`{"items": [], "page": {"size": 10, "total": 0}}`) stay part of an empty envelope as
    long as they hold no non-empty list.
    """
    body = (record.get("response") or {}).get("body")
    text = body.get("text", "") if isinstance(body, dict) else ""
    if not isinstance(text, str) or not text.strip():
        return False
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return False
    if isinstance(parsed, list):
        return len(parsed) == 0
    if isinstance(parsed, dict):
        if not any(
            key in _EMPTY_COLLECTION_KEYS and isinstance(value, list) and not value
            for key, value in parsed.items()
        ):
            return False
        for key, value in parsed.items():
            if isinstance(value, list) and value:
                return False
            if isinstance(value, dict) and value and (
                key.lower() not in _EMPTY_ENVELOPE_META_KEYS or _holds_nonempty_list(value)
            ):
                return False
        return True
    return False


def _holds_nonempty_list(value: Any) -> bool:
    if isinstance(value, list):
        return bool(value)
    if isinstance(value, dict):
        return any(_holds_nonempty_list(item) for item in value.values())
    return False


def _technique_in_scope(item: dict[str, Any], arguments: dict[str, Any]) -> bool:
    """Whether a reported injection point is the one the scan was approved for."""
    if arguments.get("path_segment_index") is not None:
        return str(item.get("place", "")).strip().upper() == "URI"
    reported = str(item.get("parameter", "")).strip().lower()
    wanted = str(arguments.get("parameter", "")).lower()
    # sqlmap prefixes JSON body fields ("JSON id"); the name itself must still match.
    return bool(wanted) and (reported == wanted or reported.endswith(" " + wanted))


def _observable_records(records: list[dict[str, Any]]) -> bool:
    return bool(records) and all(
        record.get("response")
        and int(record["response"].get("status", 0)) > 0
        and not record.get("execution", {}).get("error")
        and not record["response"].get("body", {}).get("truncated", True)
        for record in records
    )


def _evidence(
    techniques: list[dict[str, Any]], records: list[dict[str, Any]], technique: str
) -> tuple[EvidenceRef, ...]:
    if not records:
        return ()
    primary = next(
        (
            record
            for record in records
            if record["transaction_id"] == record.get("producer_call_id")
        ),
        records[0],
    )
    body = primary["response"]["body"]["text"]
    confirmed = bool(techniques)
    note = f"sqlmap {technique} {'confirmed probe' if confirmed else 'baseline/probe'} response"
    return (
        EvidenceRef(
            primary["transaction_id"],
            note,
            "/response/body/text",
            body[:1000],
        ),
    )


def finding_as_json(finding: Finding) -> str:
    """Runner가 공통 Finding을 안정적으로 직렬화할 때 사용한다."""

    return json.dumps(asdict(finding), ensure_ascii=False)
