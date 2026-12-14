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
import codecs
import email.message
import hashlib
import http.client
import http.server
import json
import os
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from collections.abc import Callable
from contextlib import suppress
from dataclasses import InitVar, asdict, dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qsl, quote, unquote_plus, unquote_to_bytes, urlsplit, urlunsplit

from base_harness.redaction import binds_recorded_context, harvest_record_secrets, is_sensitive_name
from base_harness.supersession import REJECTED_SUBJECT, record_secrets, verifier_subject
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.refusal import (
    INPUT_REJECTION_STATUSES,
    names_a_waf,
    rejected_like_control,
)
from base_harness.tools.har_sanitize import _FIELD_LABELS as _FIELD_LABELS
from base_harness.tools.har_sanitize import _HAR_CONTENT_KEYS as _HAR_CONTENT_KEYS
from base_harness.tools.har_sanitize import _HAR_POSTDATA_KEYS as _HAR_POSTDATA_KEYS
from base_harness.tools.har_sanitize import _HEADER_LINE as _HEADER_LINE

# The HAR 1.2 validation, body codec, secret harvest (`_artifact_secrets`), artifact sanitizer
# and redaction live in `har_sanitize` (a leaf module: it never imports this one). A name
# imported `as` itself is not used here: it stays importable under this module's name because
# tests/test_sqlmap_characterization.py reads it from here. tests/test_har_sanitize.py pins
# that every name is the same object in both modules.
from base_harness.tools.har_sanitize import (
    _HEADER_NAME,
    _MASK,
    _MIN_AUTH_CREDENTIAL,
    _SECRET_HEADERS,
    _SENSITIVE_NAME,
    _artifact_secrets,
    _b64_bytes,
    _credential_header_name,
    _credential_parts,
    _dict_items,
    _dict_section,
    _drop_non_finite,
    _extra_body_members,
    _har_entry_list,
    _is_valid_har_field,
    _lenient_utf8_base64,
    _redact_json,
    _redact_text,
    _redact_traffic,
    _request_body_text,
    _response_body_text,
    _sanitize_har,
    _sensitive_form_param,
    _utf8_base64,
    _whole_text,
)
from base_harness.tools.har_sanitize import _MAX_EMBEDDED_JSON_CHARS as _MAX_EMBEDDED_JSON_CHARS
from base_harness.tools.har_sanitize import _TEXT_PAIR as _TEXT_PAIR
from base_harness.tools.har_sanitize import _dropped_field_secrets as _dropped_field_secrets
from base_harness.tools.har_sanitize import _dropped_leaf_secrets as _dropped_leaf_secrets
from base_harness.tools.har_sanitize import _DroppedField as _DroppedField
from base_harness.tools.har_sanitize import _header_line_value as _header_line_value
from base_harness.tools.har_sanitize import _malformed_section_secrets as _malformed_section_secrets
from base_harness.tools.har_sanitize import _members_field as _members_field
from base_harness.tools.secret_index import GapProducer
from base_harness.tools.transactions import REFERENCE_KEY, SCHEMA_VERSION, TransactionStore
from base_harness.types import (
    EvidenceRef,
    Finding,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
    VerifierSubjectRejection,
)

# sqlmap --technique letters. Only error (E), boolean (B) and UNION (U) probes are offered;
# `auto` runs those three in one call. Time-based (T), stacked (S) and inline (Q) are prohibited.
_TECHNIQUES = {"error": "E", "boolean": "B", "union": "U", "auto": "EBU"}
_PERMITTED_TECHNIQUE_LETTERS = frozenset("EBU")
if any(set(letters) - _PERMITTED_TECHNIQUE_LETTERS for letters in _TECHNIQUES.values()):
    raise RuntimeError("sqlmap technique table offers a prohibited technique")
# Detection-accuracy options a call may tune. None adds a technique letter or reaches past the
# approved injection point: -p (or --param-filter=URI) still confines the places at every level,
# since sqlmap adds the User-Agent, Referer and Host places under -p only for their aliases
# (lib/core/target.py), which a parameter may not name. Risk 3 is left out: its OR-based boolean
# payloads can rewrite every row an UPDATE or DELETE statement reaches.
_MAX_LEVEL = 5
_MAX_RISK = 2
# DBMS hints passed to --dbms; each is a name sqlmap's DBMS_ALIASES accept (lib/core/settings.py).
_DBMS_HINTS = (
    "db2", "firebird", "h2", "informix", "mariadb", "mssql", "mysql", "oracle", "postgresql",
    "sqlite", "sybase",
)
# Free-text options: argument name -> (sqlmap long option, maximum length). Each is passed as one
# `--option=value` token, so a value starting with '-' is the option's value, never an option.
_BOUNDARY_OPTIONS = {"prefix": ("--prefix", 16), "suffix": ("--suffix", 16)}
_MATCH_OPTIONS = {"match_string": ("--string", 128), "not_string": ("--not-string", 128)}
_TEXT_OPTIONS = {**_BOUNDARY_OPTIONS, **_MATCH_OPTIONS}
# Switches: argument name -> sqlmap switch, given only when the argument is true.
_SWITCH_OPTIONS = {
    "skip_heuristics": "--skip-heuristics",
    "titles": "--titles",
    "text_only": "--text-only",
}
# prefix and suffix go into every payload verbatim, so they may only close a context or open a
# comment: quotes, parentheses, brackets, '%', spaces and the comment markers --, #, /* and */.
# No letter, digit or ';' means no SQL keyword (SLEEP, WAITFOR, PG_SLEEP, BENCHMARK, UNION ...)
# and no stacked query can ride outside the E/B/U technique allowlist.
_BOUNDARY_TOKEN = r"(?:--|/\*|\*/|[#'\"()\[\]% ])"
_BOUNDARY = re.compile(f"{_BOUNDARY_TOKEN}+")
_BOUNDARY_PATTERN = f"^{_BOUNDARY_TOKEN}+$"
# Characters a match option may not hold: control characters (the value is one argv token and is
# echoed in logs); characters sqlmap's own argv pre-processing (lib/parse/cmdline.py) strips
# from a token's ends or exits on; and '\', since sqlmap decodes escapes such as \n, \r or \t in
# --string/--not-string (decodeStringEscape), so a value always reaches sqlmap unchanged.
_MATCH_REFUSED_CHARS = (
    r"\u0000-\u001f\u007f-\u009f\u00ab\u00bb\u2018-\u201f\u2039\u203a\u275b-\u275e"
    r"\u276e\u276f\u2e42\u301d-\u301f\uff02\uff0c\\"
)
_MATCH_REFUSED = re.compile(f"[{_MATCH_REFUSED_CHARS}]")
_MATCH_PATTERN = f"^[^{_MATCH_REFUSED_CHARS}]+$"
# Credential shapes harvested from match options, so an option-only secret is masked in every
# durable artifact (`_option_secrets`): a JWT, and a value keyed by a sensitive name
# (`token=...`, `"session": "..."`), and a bearer token. har_sanitize keeps its own bearer
# reading private (its `__all__` is exactly what this module imports).
_BEARER_VALUE = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]+=*)")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_KEYED_VALUE = re.compile(
    r"""([A-Za-z0-9_.-]+)["']?\s*[:=]\s*(?:"([^"]+)"|'([^']+)'|([^"'\s;&,}]+))"""
)
# sqlmap reads -p through urldecode ('%XX' decoded, '+' made a space), then splits it on ',', '|'
# and ';' (PARAMETER_SPLITTING_REGEX) and strips each piece: a name holding any of them could
# become another name or several, so none is accepted.
_PARAMETER = re.compile(r"^[^,|;%+\s=\x00-\x1f\x7f]+$")
_SAFE_COMPONENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_CLEANUP_GRACE_S = 5.0
# How long the gateway waits, once sealed, for exchanges still in flight to settle (an upstream
# connection has a 15 s timeout): an exchange still open after this leaves the log unattested.
_GATEWAY_SETTLE_S = 20.0
# The bytes the gateway's exchange log may hold (request bodies and decoded response bodies);
# past it, the exchange is unrecorded and the log cannot attest the scan.
_GATEWAY_LOG_MAX_BYTES = 64 * 1024 * 1024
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

    # The job's own cap (`private_tools.sqlmap_sqli_scan.max_requests`): no global ceiling, so
    # each job sizes its budget. It is the schema `maximum` and the gateway's request budget.
    if type(max_request_cap) is not int or max_request_cap < 1:
        raise ValueError("max_request_cap must be a positive integer")

    def resolve(arguments: dict[str, Any], context: ToolContext) -> dict[str, Any]:
        # First, so the directly callable handler (which bypasses the schema) refuses a
        # malformed budget before it reads the store, injects credentials or writes anything.
        _validate_max_requests(arguments)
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
        # A text option is written to request.json and echoed by sqlmap's console: one that
        # carries a credential this run has seen is refused before it costs an approval. None
        # (incomplete secret coverage) counts as a match, as the store's contract asks.
        texts = {
            name: value for name in _TEXT_OPTIONS
            if isinstance(value := resolved.get(name), str) and value
        }
        if texts:
            planner_run = store.cookie_run_id(context.run_id)
            for name, value in texts.items():
                if store.run_text_contains_secret(planner_run, value) is not False:
                    raise ValueError(f"{name} must not carry a credential of this run")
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
        # An omitted budget is the job's full cap; an explicit one (validated above) is
        # clamped to it, since a direct handler call bypasses the schema `maximum`.
        request_limit = min(arguments.get("max_requests", max_request_cap), max_request_cap)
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
        # absent or unparsable. Run-secret coverage stays complete only when every forwarded
        # request was attested (by the raw HAR, or, when sqlmap left none to read, by the
        # gateway's own exchange log, which a budget stop or timeout does not cut short) and
        # its secrets were registered; every other path after launch, an exception included,
        # marks the coverage incomplete. A failure before launch (a missing executable) sent
        # nothing and leaves the coverage as it was.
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
                request_cap=max_request_cap,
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
                store.mark_run_secret_coverage_incomplete(
                    context.run_id, producer=GapProducer.SQLMAP
                )
        # Every value the auth context injected is a secret of the finding as well, whatever
        # its header is named: an opaque header may carry the credential.
        supplied = arguments.get("headers", {})
        injected = [
            str(value)
            for name, value in scan_arguments.get("headers", {}).items()
            if value and supplied.get(name) != value
            and len(str(value)) >= _MIN_AUTH_CREDENTIAL
        ]
        secrets = _sensitive_values(scan_arguments) + injected
        finding = _finding(
            arguments, result, records,
            secrets=secrets,
            request_limit=request_limit, request_cap=max_request_cap,
        )
        summary = {
            "verdict": finding.verdict,
            "reason_code": finding.reason_code,
            "requests": result.request_count,
            # Every outcome (PASS, FAIL, REVIEW) carries its budget: what this call was allowed,
            # the job's cap, and what the gateway forwarded.
            "request_count": result.request_count,
            "max_requests_allowed": request_limit,
            "max_requests_cap": max_request_cap,
            "return_code": result.return_code,
            "techniques": result.techniques,
            "artifacts": str(directory),
        }
        if finding.verdict is Verdict.REVIEW:
            # A REVIEW without its remedy made workers repeat the same scan: tell the model
            # what the verifier recorded as missing (the budget it may ask for is above).
            summary["missing_evidence"] = list(finding.missing_evidence)
            summary["next_checks"] = list(finding.next_checks)
        return ToolOutput(
            json.dumps(summary, ensure_ascii=False),
            findings=(finding,),
            verifier_artifact_sha256=result.manifest_sha256,
            # The imported records are sanitized: the credentials harvested from the raw HAR or
            # gateway log before sanitizing are what still names them.
            verifier_subject=_subject(
                arguments, records, secrets + list(result.raw_secrets or ()),
            ),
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
            "into the common transaction store. Omit max_requests to use the job's full "
            f"request cap ({max_request_cap}); a smaller value can stop the scan early with "
            "SCAN_REQUEST_BUDGET_EXCEEDED. Do not call report_finding after this tool."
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
                    "pattern": r"^[^,|;%+\s=\u0000-\u001f\u007f]+$",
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
                "level": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": _MAX_LEVEL,
                    "default": 1,
                    "description": (
                        "sqlmap --level. Higher levels add payload boundaries and send several "
                        "times more requests; the tested injection point stays the named one."
                    ),
                },
                "risk": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": _MAX_RISK,
                    "default": 1,
                    "description": "sqlmap --risk; 3 (OR-based payloads) is unavailable.",
                },
                "dbms": {
                    "type": "string",
                    "enum": list(_DBMS_HINTS),
                    "description": "Back-end DBMS hint (--dbms) that limits payloads to it.",
                },
                "prefix": _text_option_schema(
                    "prefix",
                    "Payload prefix (--prefix) that closes the original context: only quotes, "
                    "parentheses, brackets, '%', spaces and comment markers (-- # /* */).",
                ),
                "suffix": _text_option_schema(
                    "suffix",
                    "Payload suffix (--suffix): the same characters as prefix, such as '-- '.",
                ),
                "match_string": _text_option_schema(
                    "match_string",
                    "Text only a TRUE response holds (--string), for boolean matching on "
                    "responses that change on their own; no backslash.",
                ),
                "not_string": _text_option_schema(
                    "not_string",
                    "Text only a FALSE response holds (--not-string); not with match_string.",
                ),
                "match_code": {
                    "type": "integer",
                    "minimum": 100,
                    "maximum": 599,
                    "description": (
                        "HTTP status of a TRUE response (--code); not with match_string or "
                        "not_string, which sqlmap would read first."
                    ),
                },
                "skip_heuristics": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Skip sqlmap's heuristic probes (--skip-heuristics), for targets that "
                        "refuse them before the real tests."
                    ),
                },
                "titles": {
                    "type": "boolean",
                    "default": False,
                    "description": "Compare responses by page title only (--titles).",
                },
                "text_only": {
                    "type": "boolean",
                    "default": False,
                    "description": "Compare responses by visible text only (--text-only).",
                },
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
                    "description": (
                        "Optional HTTP request budget for this scan. Omit it to use the job's "
                        f"full cap ({max_request_cap}); if provided, must be an integer in "
                        f"1..{max_request_cap} (values above the cap are rejected)."
                    ),
                },
            },
            # url+method or baseline_call_id, and parameter or path_segment_index: checked by
            # `resolve_arguments` before the policy guard, so the schema stays flat.
            "required": ["technique"],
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
    # gateway forwarded; when no HAR could be read (a budget stop or a timeout kills sqlmap
    # before it writes one), from the gateway's own exchange log (`_attest_gateway_log`).
    # None when neither attests the scan.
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
    request_cap: int | None = None,
    control_allowed: Callable[[], bool] | None = None,
    on_launch: Callable[[], None] | None = None,
    on_raw_secrets: Callable[[tuple[str, ...]], None] | None = None,
) -> _ScanResult:
    """Run sqlmap behind the bounded gateway and write the sanitized artifacts.

    `on_launch` is called once the gateway has opened (its socket bound and serving), the
    first point at which traffic becomes possible; a failure before that (a missing executable,
    a gateway that could not bind) sent nothing. `on_raw_secrets` receives the attested
    secrets (raw HAR, else gateway log) before the HAR is sanitized or any traffic artifact is
    written; it is not called when neither can attest the scan (`raw_secrets` is then None)."""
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
            observe=lambda entry: _masking_secrets({"log": {"entries": [entry]}}, "", context),
        ) as gateway:
            if on_launch is not None:
                on_launch()
            raw_request = _raw_request(arguments, authority=gateway.authority)
            _validate_raw_request_scope(raw_request, parts, gateway.authority, segment_index)
            request_path.write_bytes(raw_request)
            header_param = _header_parameter_name(arguments)
            command = [
                sys.executable,
                str(executable),
                "-r",
                str(request_path),
                # A path-segment or explicit header scan places sqlmap's `*` marker on that
                # single point so `-r` always parses it even without query/body params, and
                # confines testing to URI or HEADER so other fields are never touched.
                *(
                    ["--param-filter=URI"]
                    if segment_index is not None
                    else ["--param-filter=HEADER"]
                    if header_param is not None
                    else ["-p", arguments["parameter"]]
                ),
                f"--technique={_technique_letters(arguments['technique'])}",
                f"--level={arguments.get('level', 1)}",
                f"--risk={arguments.get('risk', 1)}",
                *_detection_options(arguments),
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
            # After the scan and its control: nothing is admitted any more, and the log holds
            # every forwarded exchange once those still in flight have settled.
            gateway_har, gateway_whole = gateway.seal(_GATEWAY_SETTLE_S)
            gateway_observed = gateway.observed()
            request_count = gateway.request_count
            budget_exceeded = gateway.budget_exceeded
            scope_violation = gateway.scope_violation

        raw_console = _read_text(raw_console_path)
        raw_traffic = _read_text(raw_traffic_path)
        raw_report = _read_json(raw_report_path)
        raw_har, gateway_may_attest = _read_raw_har(raw_har_path)
        # Counted before `_canonicalize_har` drops a malformed (non-dict) entry in place.
        raw_entry_count = len(_har_entry_list(raw_har))
        # The gateway's values mask the artifacts too, whether or not its log attests: sqlmap's
        # traffic log outlives a kill and carries response bodies no HAR is left to name, and
        # the gateway read every exchange, recorded in its log or not.
        masking = [*_masking_secrets(raw_har, raw_traffic, context), *gateway_observed]
        # Before sanitizing: _sanitize_har masks the raw HAR in place.
        raw_secrets = _attest_raw_har(raw_har, context, request_count, timed_out)
        gateway_attested = False
        if raw_secrets is None and gateway_may_attest:
            # sqlmap stopped for its budget or the deadline writes no HAR (postmortem 14f39847
            # 2.3); the gateway saw every request it forwarded and every response it relayed.
            # Only without a HAR (`_read_raw_har`): one that was read but cannot attest has
            # records of its own, which the gateway's log does not vouch for, so its gap stays.
            # Never as a timeout: the log is sealed, not cut short.
            raw_secrets = _attest_raw_har(
                gateway_har if gateway_whole else None, context, request_count, False
            )
            gateway_attested = raw_secrets is not None
        if raw_secrets is not None:
            # Whichever attested, the gateway's values are registered with it: a HAR that
            # attests may not carry a value the gateway relayed. A log that attests also
            # registers every masking value (no HAR names them).
            raw_secrets = _run_secrets(
                raw_secrets, masking if gateway_attested else gateway_observed
            )
        if raw_secrets is not None and on_raw_secrets is not None:
            on_raw_secrets(raw_secrets)
        secrets.extend(masking)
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
        "max_requests_allowed": request_limit,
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
    if gateway_attested:
        # The run secrets were attested by the gateway's exchange log, not by sqlmap's HAR.
        manifest["secret_attestation"] = "gateway_log"
    if request_cap is not None:
        # The job's cap beside the call's `request_limit`; the tool handler always passes it.
        manifest["max_requests_cap"] = request_cap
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


def _run_secrets(attested: tuple[str, ...], observed: list[str]) -> tuple[str, ...]:
    """The run secrets of an attested scan: the attested harvest (`_attest_raw_har` over the
    raw HAR, else over the gateway's exchange log) with the values `observed` beside it.

    Over a raw HAR those are the values of every exchange the gateway read: a HAR that attests
    may still not carry a value the gateway relayed (Astra 6.2 review of BUG-14, BLOCK 5).
    Over the gateway's log they are every value the artifacts are masked with (the log's own,
    the scanner's traffic log's), so nothing an artifact hides is left out of the run's index.
    Longest first; the attested values lead among equal lengths."""
    unique = dict.fromkeys(
        value
        for value in (*attested, *observed)
        if len(value) >= _MIN_HAR_SECRET and value != _MASK
    )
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


# The HAR body codec (`_b64_bytes` and the five policies on it, with their policy table) is in
# `base_harness.tools.har_sanitize`, section "HAR body codec".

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
        # The gateway's own exchange log: every admitted request settles exactly once, into a
        # recorded HAR entry (`_gateway_exchange`) or as unrecorded. `seal` reads it.
        self._settled = threading.Condition(self._lock)
        self._pending = 0
        self._sealed = False
        self._exchanges: list[dict[str, Any]] = []
        self._unrecorded = 0
        self._log_bytes = 0
        # Every value the gateway harvested from an exchange it read (`observe`), recorded in
        # the log or not: what the scanner was relayed masks its artifacts even when the log
        # cannot attest (an exchange past the log's limit, a body it cannot read cleanly).
        self.observe: Callable[[dict[str, Any]], list[str]] | None = None
        self._observed: dict[str, None] = {}

    @property
    def request_count(self) -> int:
        with self._lock:
            return self._request_count

    def admit(self, method: str, target: str) -> bool:
        parsed = urlsplit(target)
        with self._lock:
            if self._sealed:
                return False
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
            self._pending += 1
            return True

    def settle(
        self, exchange: dict[str, Any] | None, size: int, observed: tuple[str, ...] = ()
    ) -> None:
        """Close one admitted request: its recorded exchange, or None when the gateway could
        not record it whole (it then can never attest the scan), and the values harvested
        from what it read (`observed`), kept for masking either way."""
        with self._lock:
            self._pending -= 1
            self._observed.update(dict.fromkeys(observed))
            if exchange is None or self._log_bytes + size > _GATEWAY_LOG_MAX_BYTES:
                self._unrecorded += 1
            else:
                self._log_bytes += size
                self._exchanges.append(exchange)
            self._settled.notify_all()

    def observed(self) -> list[str]:
        """The values harvested from every exchange the gateway read, in the order seen."""
        with self._lock:
            return list(self._observed)

    def seal(self, timeout: float) -> tuple[dict[str, Any], bool]:
        """Admit nothing more, wait up to `timeout` for every admitted request to settle, and
        return the recorded exchanges as a HAR and whether they are all of them (none still in
        flight, none unrecorded): only a whole log can attest the scan."""
        with self._lock:
            self._sealed = True
            self._settled.wait_for(lambda: self._pending == 0, timeout=timeout)
            whole = (
                not self._pending
                and not self._unrecorded
                and len(self._exchanges) == self._request_count
            )
            return {"log": {"entries": list(self._exchanges)}}, whole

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
        recorded: tuple[dict[str, Any], int] | None = None
        observed: tuple[str, ...] = ()
        try:
            recorded = self._relay(state)
            if recorded is not None and state.observe is not None:
                try:
                    observed = tuple(state.observe(recorded[0]))
                except _HARVEST_ERRORS:
                    # Its values cannot be read, so its absence of secrets is not attested.
                    recorded = None
        finally:
            state.settle(*(recorded or (None, 0)), observed)

    def _relay(self, state: _GatewayState) -> tuple[dict[str, Any], int] | None:
        """Forward one admitted request; the exchange as recorded (`_gateway_exchange`), or
        None when the request was refused before its body was read whole."""
        if self.headers.get("Transfer-Encoding"):
            state.scope_violation = "chunked scanner requests are unsupported"
            self.send_error(400)
            return None
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            state.scope_violation = "invalid scanner Content-Length"
            self.send_error(400)
            return None
        if length < 0 or length > 10_000_000:
            state.scope_violation = "scanner request body exceeded gateway limit"
            self.send_error(413)
            return None
        body = self.rfile.read(length)
        # Every header as the scanner sent it (a superset of those forwarded), on the URL the
        # request was forwarded to.
        received = list(self.headers.items())
        url = f"{state.parts.scheme}://{_authority(state.parts)}{self.path}"
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower()
            not in {"host", "connection", "proxy-connection", "content-length", "transfer-encoding"}
        }
        headers["Host"] = _authority(state.parts)
        headers["Connection"] = "close"
        for name in [name for name in headers if name.lower() == "accept-encoding"]:
            # sqlmap asks for Brotli (and zstd), which it decodes and the gateway cannot.
            headers[name] = _gateway_accept_encoding(headers[name])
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
        # A head the upstream closed before it ended is not read whole (`_WholeHeadResponse`).
        connection.response_class = _WholeHeadResponse
        self.close_connection = True
        try:
            try:
                connection.request(self.command, self.path, body=body or None, headers=headers)
            except (OSError, http.client.HTTPException):
                # Not connected, or the request was not sent whole: nothing was read from the
                # upstream, so the scanner sees only the gateway's own 502, and that is the
                # response the exchange records.
                recorded = _gateway_exchange(self.command, url, received, body, 502,
                                             "Bad Gateway", [], b"")
                with suppress(OSError):
                    self.send_error(502)
                return recorded
            try:
                response = connection.getresponse()
                response_body = response.read()
                status, reason = response.status, response.reason
                response_headers = response.getheaders()
            except (OSError, http.client.HTTPException):
                # The upstream's answer was cut short (a status line, headers or a body read in
                # part, a timeout, a reset): the gateway read something it cannot record whole,
                # so the exchange is unrecorded and never attests as a clean empty 502.
                with suppress(OSError):
                    self.send_error(502)
                return None
        finally:
            connection.close()
        coding = ",".join(
            value for name, value in response_headers if name.lower() == "content-encoding"
        )
        if response_body and _gateway_decoded(coding, response_body) is None:
            # A coding the gateway cannot undo (Brotli, which sqlmap decodes in-tree), a stream
            # that does not end where the body does, or one past the log's limit: relayed, the
            # scanner could read a token the gateway never saw, so it is not relayed at all.
            # The scanner sees the gateway's 502 and the exchange is unrecorded.
            with suppress(OSError):
                self.send_error(502)
            return None
        # Recorded before it is relayed: a scanner stopped mid-response did not stop the
        # gateway from forwarding the request and reading the answer.
        recorded = _gateway_exchange(self.command, url, received, body, status, reason,
                                     response_headers, response_body)
        with suppress(OSError):
            self.send_response(status, reason)
            for name, value in response_headers:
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
        return recorded

    def log_message(self, *_: Any) -> None:
        return


# Content codings `_gateway_decoded` undoes: the only ones the gateway asks the upstream for.
_GATEWAY_CODINGS = frozenset({"gzip", "x-gzip", "deflate", "identity"})


def _gateway_accept_encoding(value: str) -> str:
    """The scanner's Accept-Encoding with only the codings the gateway undoes kept, each with
    its weight, else `identity` (as sqlmap filters a pasted header, lib/request/connect.py).
    `*` is dropped: it would let the upstream pick a coding the gateway cannot undo."""
    kept = [
        item.strip()
        for item in value.split(",")
        if item.split(";", 1)[0].strip().lower() in _GATEWAY_CODINGS
    ]
    return ", ".join(kept) or "identity"


class _WholeHeadResponse(http.client.HTTPResponse):
    """An upstream response whose head must end before the connection does.

    http.client reads the end of the stream as the end of the headers, so a status line and
    headers cut short by a close parse as a whole response (a 200 with an empty body, read to
    the close). Every line of the head must end in a line break; one that does not (or the
    end of the stream where the next line was due) raises, and the exchange is unrecorded."""

    def begin(self) -> None:
        reader = _HeadLines(self.fp)
        self.fp = reader  # type: ignore[assignment]
        try:
            super().begin()
        finally:
            if self.fp is reader:
                self.fp = reader.raw
        if reader.cut:
            raise http.client.HTTPException("upstream closed inside the response head")


class _HeadLines:
    """The response stream as `HTTPResponse.begin` reads it (line by line), noting whether a
    line ended without its line break."""

    def __init__(self, raw: Any) -> None:
        self.raw = raw
        self.cut = False

    def readline(self, limit: int = -1) -> bytes:
        line = self.raw.readline(limit)
        if not line.endswith(b"\n"):
            self.cut = True
        return line

    def __getattr__(self, name: str) -> Any:
        return getattr(self.raw, name)


def _gateway_exchange(
    method: str,
    url: str,
    request_headers: list[tuple[str, str]],
    request_body: bytes,
    status: int,
    reason: str,
    response_headers: list[tuple[str, str]],
    response_body: bytes,
) -> tuple[dict[str, Any], int]:
    """One forwarded exchange as the raw HAR entry sqlmap would write for it, and its size.

    Bodies follow sqlmap's HAR (lib/utils/har.py): UTF-8 text, else base64. A response body
    is recorded as the scanner reads it, after its Content-Encoding (gzip, deflate) is
    undone. A body that is not clean UTF-8 text (`_clean_text`: one the gateway cannot
    decode, non-UTF-8 bytes such as UTF-16, a BOM, a NUL) is not the text the harvest reads
    keyed values from, so it is marked truncated and the log does not attest; a response
    body keeps the gateway's best reading of it (`_masking_reading`), harvested for masking
    only."""
    request: dict[str, Any] = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "headers": [{"name": name, "value": value} for name, value in request_headers],
    }
    if request_body:
        request["postData"] = _gateway_body(request_body)
        if _clean_text(request_body) is None:
            request["postData"]["truncated"] = True
    coding = ",".join(
        value for name, value in response_headers if name.lower() == "content-encoding"
    )
    content_type = ",".join(
        value for name, value in response_headers if name.lower() == "content-type"
    )
    decoded = _gateway_decoded(coding, response_body)
    text = None if decoded is None else _clean_text(decoded)
    alt = None if decoded is None else _masking_reading(decoded, content_type)
    content: dict[str, Any]
    if decoded is not None and text is not None and alt == text:
        content = {"size": len(decoded), "text": text}
    else:
        unread = response_body if decoded is None else decoded
        masked_text = _masking_reading(unread, content_type) if alt is None else alt
        if text is not None and masked_text != text:
            masked_text = f"{text}\n{masked_text}"
        content = {
            "size": len(unread),
            "text": masked_text,
            "truncated": True,
        }
    entry = {
        "request": request,
        "response": {
            "status": status,
            "statusText": reason,
            "httpVersion": "HTTP/1.1",
            "headers": [{"name": name, "value": value} for name, value in response_headers],
            "content": content,
        },
    }
    size = len(request_body) + len(decoded if decoded is not None else response_body) + sum(
        len(name) + len(value) for name, value in (*request_headers, *response_headers)
    )
    return entry, size


def _gateway_body(data: bytes) -> dict[str, Any]:
    try:
        return {"text": data.decode("utf-8")}
    except UnicodeDecodeError:
        return {"encoding": "base64", "text": base64.b64encode(data).decode("ascii")}


def _clean_text(data: bytes) -> str | None:
    """`data` as UTF-8 text the secret harvest reads as sent, or None: bytes that are not
    UTF-8, a leading BOM, or a NUL (UTF-16 or UTF-32 text without a BOM is valid UTF-8 with
    NULs between its characters, so a token in it is never matched)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text.startswith("\ufeff") or "\x00" in text:
        return None
    return text


# Byte order marks, longest first (UTF-32LE begins with the UTF-16LE mark).
_BOM_CODECS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def _masking_reading(data: bytes, content_type: str) -> str:
    """The gateway's best reading of a body it cannot record cleanly, for masking only (it
    never attests): its BOM's codec, else its declared charset, else UTF-16 when it holds
    NULs (little-endian when they follow the characters), else UTF-8; the first that decodes
    it strictly, else UTF-8 with replacement. A scanner decodes the page by its charset, so its
    traffic log can carry a token in clear that only this reading finds."""
    candidates = [codec for bom, codec in _BOM_CODECS if data.startswith(bom)][:1]
    message = email.message.Message()
    message["Content-Type"] = content_type
    charset = message.get_content_charset()
    if charset:
        candidates.append(charset)
    if b"\x00" in data:
        odd = data[1::2].count(0) >= data[0::2].count(0)
        candidates.append("utf-16-le" if odd else "utf-16-be")
    candidates.append("utf-8")
    for codec in candidates:
        try:
            text = data.decode(codec)
        except (LookupError, UnicodeDecodeError):
            continue
        if "\x00" not in text:
            return text.removeprefix("\ufeff")
    return data.decode("utf-8", "replace")


def _gateway_decoded(coding: str, data: bytes) -> bytes | None:
    """`data` with its content codings undone (last applied first), or None for a coding the
    gateway does not know, a stream that does not end where the body does, or one that would
    inflate past the exchange log's limit."""
    codings = [item.strip().lower() for item in coding.split(",") if item.strip()]
    for item in reversed(codings):
        if item == "identity":
            continue
        if item in {"gzip", "x-gzip"}:
            inflated = _inflate(data, 16 + zlib.MAX_WBITS)
        elif item == "deflate":
            # RFC 9110 deflate is zlib-wrapped; some servers send the raw stream.
            inflated = _inflate(data, zlib.MAX_WBITS)
            if inflated is None:
                inflated = _inflate(data, -zlib.MAX_WBITS)
        else:
            return None
        if inflated is None:
            return None
        data = inflated
    return data


def _inflate(data: bytes, wbits: int) -> bytes | None:
    inflater = zlib.decompressobj(wbits)
    try:
        output = inflater.decompress(data, _GATEWAY_LOG_MAX_BYTES + 1)
    except zlib.error:
        return None
    if (
        not inflater.eof
        or inflater.unconsumed_tail
        or inflater.unused_data
        or len(output) > _GATEWAY_LOG_MAX_BYTES
    ):
        return None
    return output


class _BoundedGateway:
    def __init__(
        self,
        parts: Any,
        method: str,
        limit: int,
        ca_bundle: str,
        *,
        path_segment_index: int | None = None,
        observe: Callable[[dict[str, Any]], list[str]] | None = None,
    ) -> None:
        self._state = _GatewayState(
            parts, method, limit, ca_bundle, path_segment_index=path_segment_index
        )
        self._state.observe = observe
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

    def seal(self, timeout: float) -> tuple[dict[str, Any], bool]:
        return self._state.seal(timeout)

    def observed(self) -> list[str]:
        return self._state.observed()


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


def _validate_max_requests(arguments: dict[str, Any]) -> None:
    """Refuse a malformed `max_requests`. Omitted, the job's cap applies; given, it must be a
    strictly positive int, never a bool, float, string or None (the schema says so, but a
    direct handler call skips the schema)."""
    if "max_requests" not in arguments:
        return
    value = arguments["max_requests"]
    if type(value) is not int or value < 1:
        raise ValueError("max_requests must be a positive integer")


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
    _validate_detection_options(arguments)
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
    if segment_index is None and _header_parameter_name(arguments) is not None:
        _refuse_injection_marks(
            arguments, "a header scan request must not contain '*' of its own"
        )


def _text_option_schema(name: str, description: str) -> dict[str, Any]:
    return {
        "type": "string",
        "minLength": 1,
        "maxLength": _TEXT_OPTIONS[name][1],
        "pattern": _BOUNDARY_PATTERN if name in _BOUNDARY_OPTIONS else _MATCH_PATTERN,
        "description": description,
    }


def _validate_detection_options(arguments: dict[str, Any]) -> None:
    """Check the detection-accuracy options; `_detection_options` passes only these."""
    for name, maximum in (("level", _MAX_LEVEL), ("risk", _MAX_RISK)):
        value = arguments.get(name, 1)
        if type(value) is not int or not 1 <= value <= maximum:
            raise ValueError(f"{name} must be an integer from 1 to {maximum}")
    dbms = arguments.get("dbms")
    if dbms is not None and dbms not in _DBMS_HINTS:
        raise ValueError(f"dbms must be one of {', '.join(_DBMS_HINTS)}")
    for name, (_, limit) in _TEXT_OPTIONS.items():
        value = arguments.get(name)
        if value is None:
            continue
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} must be a string of 1 to {limit} characters")
        # Content first: an SQL fragment is named as such, whatever its length.
        if name in _BOUNDARY_OPTIONS and not _BOUNDARY.fullmatch(value):
            raise ValueError(
                f"{name} may hold only quotes, parentheses, brackets, '%', spaces and the "
                "comment markers --, #, /* and */"
            )
        if name in _MATCH_OPTIONS and _MATCH_REFUSED.search(value):
            raise ValueError(
                f"{name} must not contain a backslash, control characters or quote/comma "
                "characters sqlmap rewrites"
            )
        if len(value) > limit:
            raise ValueError(f"{name} must be a string of 1 to {limit} characters")
    code = arguments.get("match_code")
    if code is not None and (type(code) is not int or not 100 <= code <= 599):
        raise ValueError("match_code must be an HTTP status code from 100 to 599")
    for name in _SWITCH_OPTIONS:
        if type(arguments.get(name, False)) is not bool:
            raise ValueError(f"{name} must be a boolean")
    # sqlmap decides a response by the first comparison it has (lib/request/comparison.py):
    # --string or --not-string, else --code, else the page ratio that --titles (before
    # --text-only) shapes. An option a higher one shadows would be recorded but never used.
    strings = [name for name in _MATCH_OPTIONS if arguments.get(name) is not None]
    if len(strings) > 1:
        # sqlmap also refuses the pair outright.
        raise ValueError("give at most one of match_string or not_string")
    if strings and code is not None:
        raise ValueError(
            "match_code is not used by sqlmap when match_string or not_string is given"
        )
    ratio = [name for name in ("titles", "text_only") if arguments.get(name)]
    if ratio and (strings or code is not None):
        raise ValueError(
            "titles and text_only are not used by sqlmap when match_string, not_string or "
            "match_code is given"
        )
    if len(ratio) > 1:
        raise ValueError("give at most one of titles or text_only")


def _option_secrets(arguments: dict[str, Any]) -> list[str]:
    """Credential-shaped values inside the text options (a bearer token, a credential header
    line, a JWT, a value keyed by a sensitive name), masked like any request secret."""
    found: list[str] = []
    for name in _TEXT_OPTIONS:
        value = arguments.get(name)
        if not isinstance(value, str) or not value:
            continue
        found.extend(_artifact_secrets(None, value))
        found.extend(
            token for token in _BEARER_VALUE.findall(value) if len(token) >= _MIN_AUTH_CREDENTIAL
        )
        found.extend(_JWT.findall(value))
        for key, dq, sq, bare in _KEYED_VALUE.findall(value):
            item = dq or sq or bare
            if _SENSITIVE_NAME.search(key) and len(item) >= _MIN_AUTH_CREDENTIAL:
                found.append(item)
    return found


def _detection_options(arguments: dict[str, Any]) -> list[str]:
    """sqlmap argv tokens of the detection-accuracy options, after `_validate_detection_options`.

    Every value is bound to its option in one `--option=value` token, so a value that starts
    with '-' can never be read as another option, and no token comes from the caller's own
    option names."""
    options: list[str] = []
    if arguments.get("dbms") is not None:
        options.append(f"--dbms={arguments['dbms']}")
    for name, (option, _) in _TEXT_OPTIONS.items():
        if arguments.get(name) is not None:
            options.append(f"{option}={arguments[name]}")
    if arguments.get("match_code") is not None:
        options.append(f"--code={arguments['match_code']}")
    options.extend(option for name, option in _SWITCH_OPTIONS.items() if arguments.get(name))
    return options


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
    # ValueError: not JSON, or bytes that are not UTF-8 (UnicodeDecodeError).
    except (OSError, ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _read_raw_har(path: Path) -> tuple[dict[str, Any] | None, bool]:
    """sqlmap's raw HAR (None unless it is a JSON object), and whether the gateway's exchange
    log may attest the scan in its place.

    It may only when no HAR is left to read: none was written (a stop before sqlmap writes
    it), or the bytes are a JSON document cut short (a stop mid-write; `_parse_raw_har`), so
    nothing of it is imported. A HAR that parsed, as an object or as any other JSON value
    (`[]`, `"str"`, `123`), or that is no prefix of one (bytes that are not plain UTF-8
    text, trailing data, an integer too long to load), was read and is not the HAR the
    import expects: the log does not vouch for it, and the gap stays."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None, True
    except OSError:
        return None, False
    return _parse_raw_har(data)


def _parse_raw_har(data: bytes) -> tuple[dict[str, Any] | None, bool]:
    """`_read_raw_har` for the bytes of a HAR that was written.

    sqlmap writes its HAR with `json.dump` (ASCII, escaped), so a stop mid-write leaves a
    prefix of a JSON document (`_json_cut_short`), possibly empty. Anything else was read and
    is not that: a BOM or a NUL (UTF-16 text, which is valid UTF-8 without its BOM), bytes
    that are not UTF-8, JSON that ended and was followed by more (`{} trailing`), text that
    could never be JSON, or JSON that cannot be loaded (an integer past
    `sys.get_int_max_str_digits()`, nesting past the recursion limit)."""
    if data.startswith(codecs.BOM_UTF8) or b"\x00" in data:
        return None, False
    try:
        text = data.decode("utf-8")
        value = json.loads(text)
    except json.JSONDecodeError as error:
        return None, _json_cut_short(text, error)
    # UnicodeDecodeError; ValueError for an integer past int_max_str_digits.
    except (ValueError, RecursionError):
        return None, False
    return (value if isinstance(value, dict) else None), False


# What the decoder may stop on when a JSON text ends before its value does: a literal or a
# sign begun (`Expecting value`), and a number's fraction or exponent begun, which the decoder
# leaves out of the number and then expects a delimiter at.
_JSON_LITERAL_PREFIXES = ("true", "false", "null", "NaN", "Infinity", "-Infinity")
_JSON_NUMBER_TAIL = re.compile(r"\.|[eE][-+]?")
_JSON_NUMBER_PREFIX = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d*)?(?:[eE][-+]?)?")
# The decoder also reports a whole \uXXXX escape that ends the text as invalid.
_JSON_ESCAPE_BEGUN = re.compile(r"u[0-9A-Fa-f]{0,4}")


def _json_cut_short(text: str, error: json.JSONDecodeError) -> bool:
    """Whether `text` failed to load only because it ended: it is a proper prefix of some JSON
    document, so more of the same write would have completed it."""
    rest = text[error.pos:]
    if not rest:
        # The decoder wanted a value, a name, ':' or ',' and found the end.
        return error.msg != "Extra data"
    if error.msg.startswith("Unterminated string"):
        return True  # the string ran to the end (a lone backslash included)
    if error.msg == "Invalid \\uXXXX escape":
        return _JSON_ESCAPE_BEGUN.fullmatch(rest) is not None
    if error.msg == "Expecting value":
        return any(
            literal.startswith(rest) and literal != rest for literal in _JSON_LITERAL_PREFIXES
        )
    if error.msg == "Expecting ',' delimiter":
        if error.pos <= 0 or not text[error.pos - 1].isdigit():
            return False
        if _JSON_NUMBER_TAIL.fullmatch(rest) is None:
            return False
        start = error.pos
        while start > 0 and text[start - 1] in "0123456789.+-eE":
            start -= 1
        return _JSON_NUMBER_PREFIX.fullmatch(text[start:]) is not None
    return False


def _header_parameter_name(arguments: dict[str, Any]) -> str | None:
    """Header key targeted by `parameter`, when this scan targets an explicit request header."""
    if arguments.get("path_segment_index") is not None:
        return None
    parameter = arguments.get("parameter")
    if not isinstance(parameter, str) or not parameter:
        return None
    lowered = parameter.lower()
    if lowered in _UNTESTABLE_HEADERS:
        return None
    for name in arguments.get("headers", {}):
        if name.lower() == lowered:
            return name
    return None


def _raw_request(arguments: dict[str, Any], *, authority: str) -> bytes:
    path = _request_target(urlsplit(arguments["url"]), arguments.get("path_segment_index"))
    header_param = _header_parameter_name(arguments)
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
    for name, value in headers.items():
        if header_param is not None and name.lower() == header_param.lower():
            lines.append(f"{name}: {value}*")
        else:
            lines.append(f"{name}: {value}")
    lines.extend(["Connection: close", "", arguments.get("body", "")])
    return "\r\n".join(lines).encode("utf-8")


def _mask_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        name: _MASK if name.lower() in _SECRET_HEADERS else value for name, value in headers.items()
    }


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
    values.extend(_option_secrets(arguments))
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


def _option_summary(arguments: dict[str, Any]) -> str:
    """The detection options a call set, for the finding's scope line. Free-text values are
    named, not quoted: they stay in the redacted `request.json`."""
    named = [f"dbms={arguments['dbms']}"] if arguments.get("dbms") is not None else []
    named += [name for name in _TEXT_OPTIONS if arguments.get(name) is not None]
    if arguments.get("match_code") is not None:
        named.append(f"match_code={arguments['match_code']}")
    named += [name for name in _SWITCH_OPTIONS if arguments.get(name)]
    return f"options={','.join(named)}; " if named else ""


def _budget_next_check(
    arguments: dict[str, Any],
    result: _ScanResult,
    request_limit: int | None,
    request_cap: int | None,
) -> str:
    """The remedy for `SCAN_REQUEST_BUDGET_EXCEEDED`. Under the job's cap a larger budget, or
    none (which is the cap), may let the scan finish. At the cap no larger budget exists, so
    asking for one only repeats the stop: the scan itself has to shrink."""
    allowed = result.request_count if request_limit is None else request_limit
    if request_cap is not None and allowed >= request_cap:
        narrower = []
        if arguments.get("technique") == "auto":
            narrower.append("one technique (error, boolean or union) instead of auto")
        level = int(arguments.get("level", 1) or 1)
        if level > 1:
            narrower.append(f"a lower level than {level}")
        if int(arguments.get("risk", 1) or 1) > 1:
            narrower.append("risk 1")
        if not arguments.get("dbms"):
            narrower.append("dbms, when errors or the stack identify the back end")
        return (
            f"This scan already had the job's full request cap ({request_cap}); a larger "
            "max_requests is not available, so do not ask for one. "
            + (f"Narrow the scan instead: {'; '.join(narrower)}. " if narrower else "")
            + "If the scan is already this narrow, report the REVIEW instead of repeating it."
        )
    ceiling = (
        f", up to the job's cap of {request_cap}" if request_cap is not None else ""
    )
    return (
        f"Repeat with a larger max_requests{ceiling} (this scan allowed {allowed}), or omit "
        "max_requests to use the job's full cap; levels 2 to 5 send several times more "
        "requests than level 1, so give them 200 or more where the cap allows, or scan one "
        "technique at a time."
    )


def _subject(
    arguments: dict[str, Any], records: list[dict[str, Any]], secrets: list[str] | None = None,
) -> dict[str, Any] | VerifierSubjectRejection:
    """Iter42 supersession subject of a scan, for the host only (`ToolOutput.verifier_subject`):
    the scanned route and the one named parameter (a path segment scan names none, so it is no
    parameter-level subject); authenticated only when the host injected an auth context. The
    call's own sensitive values and the credentials recorded in its traffic reject it, and so
    does traffic that cannot be read for credentials (`REJECTED_SUBJECT`, never None, so the
    finding's target does not stand in)."""
    observed = record_secrets(records)
    if observed is None:
        return REJECTED_SUBJECT
    secrets = list(dict.fromkeys(
        _sensitive_values(arguments) + list(secrets or ()) + list(observed)
    ))
    return verifier_subject(
        _masked_url(arguments["url"], secrets),
        [arguments["parameter"]] if isinstance(arguments.get("parameter"), str) else None,
        authenticated="auth_context_id" in arguments,
        secrets=secrets,
    )


def _finding(
    arguments: dict[str, Any],
    result: _ScanResult,
    records: list[dict[str, Any]],
    *,
    secrets: list[str] | None = None,
    request_limit: int | None = None,
    request_cap: int | None = None,
) -> Finding:
    evidence = _evidence(result.techniques, records, arguments["technique"])
    secrets = list(dict.fromkeys(_sensitive_values(arguments) + list(secrets or ())))
    scope = (
        f"sqlmap {result.version}; technique={arguments['technique']}; "
        f"level={arguments.get('level', 1)}; risk={arguments.get('risk', 1)}; "
        f"{_option_summary(arguments)}requests={result.request_count}; "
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
            next_checks=(_budget_next_check(arguments, result, request_limit, request_cap),),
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
                "technique=boolean and max_requests of 200 or more where the cap allows, or "
                "max_requests omitted for the job's full cap (level 3 sends several times "
                "more requests), which adds ORDER BY/GROUP BY and "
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
