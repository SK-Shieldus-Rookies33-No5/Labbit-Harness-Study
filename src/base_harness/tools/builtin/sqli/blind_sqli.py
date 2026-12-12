"""Deterministic Boolean-only blind SQL injection evidence profile."""

from __future__ import annotations

import copy
import json
import math
from collections.abc import Mapping
from dataclasses import asdict
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from base_harness.tools.transactions import PointerError, TransactionStore, resolve_pointer
from base_harness.types import (
    CompactionPolicy,
    EvidenceRef,
    Finding,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
)

__all__ = ["PROFILE", "blind_sqli_tools", "evaluate", "requests_for"]

PROFILE = (
    "Boolean-only blind SQLi differential: three baseline, true-predicate, "
    "false-predicate, and restoration samples; no timing, UNION, error, stacked, "
    "destructive, or out-of-band probes"
)

_TRANSPORTS = ("get_query", "form_urlencoded", "json_body")
# The fixed sample order of requests_for: each group is three consecutive samples.
_SAMPLE_GROUPS = ("baseline", "predicate-true", "predicate-false", "restoration")
_REQUIRED_SAMPLES = 3 * len(_SAMPLE_GROUPS)
_ORDER_TEXT = (
    "baseline x3 (samples 1-3), predicate-true x3 (4-6), predicate-false x3 (7-9), "
    "restoration x3 (10-12)"
)
# Shown with a rejected plan so the next call can be corrected without guessing the schema.
_PLAN_SCHEMA_HINT = (
    "Expected arguments: url (absolute http(s) URL, no fragment), transport (get_query, "
    "form_urlencoded or json_body), parameter (the tested key of fields), fields (object of "
    "the baseline field values, including parameter; strings, numbers or booleans), oracle "
    "(content or status_redirect), parameter_kind (string or number); optional "
    "content_pointer (RFC 6901 JSON Pointer into a JSON response body, content oracle only)."
)
# At most this many host transaction IDs are listed in one verifier error.
_MAX_LISTED_IDS = 48
_ORACLES = ("content", "status_redirect")
_KINDS = ("string", "number")
_AUTH_OR_CONTEXT_STATUSES = {401, 403, 407, 408, 429}
_EXPECTED_CASE_KEYS = {
    "url",
    "transport",
    "parameter",
    "fields",
    "oracle",
    "parameter_kind",
    "content_pointer",
}


def _normalise_case(case: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(case, Mapping):
        raise ValueError("case must be an object")
    unknown = set(case) - _EXPECTED_CASE_KEYS
    if unknown:
        raise ValueError(f"unsupported case field(s): {', '.join(sorted(unknown))}")

    required = {"url", "transport", "parameter", "fields", "oracle", "parameter_kind"}
    missing = required - set(case)
    if missing:
        raise ValueError(f"missing case field(s): {', '.join(sorted(missing))}")

    url = case["url"]
    if not isinstance(url, str) or not url:
        raise ValueError("url must be a nonempty string")
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.netloc or parts.fragment:
        raise ValueError("url must be an absolute HTTP(S) URL without a fragment")

    transport = case["transport"]
    if transport not in _TRANSPORTS:
        raise ValueError(f"transport must be one of: {', '.join(_TRANSPORTS)}")
    oracle = case["oracle"]
    if oracle not in _ORACLES:
        raise ValueError(f"oracle must be one of: {', '.join(_ORACLES)}")
    parameter_kind = case["parameter_kind"]
    if parameter_kind not in _KINDS:
        raise ValueError(f"parameter_kind must be one of: {', '.join(_KINDS)}")

    parameter = case["parameter"]
    fields = case["fields"]
    if not isinstance(parameter, str) or not parameter:
        raise ValueError("parameter must be a nonempty string")
    if not isinstance(fields, dict) or not fields:
        raise ValueError("fields must be a nonempty object")
    if parameter not in fields:
        raise ValueError("fields must contain the named parameter")

    clean_fields: dict[str, str | int | float | bool] = {}
    for name, value in fields.items():
        if not isinstance(name, str) or not name:
            raise ValueError("field names must be nonempty strings")
        if not isinstance(value, (str, int, float, bool)):
            raise ValueError("field values must be strings, numbers, or booleans")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("numeric field values must be finite")
        clean_fields[name] = value

    value = clean_fields[parameter]
    if parameter_kind == "string":
        if not isinstance(value, str) or not value:
            raise ValueError("a string parameter requires a nonempty string baseline")
    elif isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("a number parameter requires a numeric baseline")

    normalised: dict[str, Any] = {
        "url": url,
        "transport": transport,
        "parameter": parameter,
        "fields": clean_fields,
        "oracle": oracle,
        "parameter_kind": parameter_kind,
    }
    if "content_pointer" in case:
        pointer = case["content_pointer"]
        if not isinstance(pointer, str) or (pointer and not pointer.startswith("/")):
            raise ValueError("content_pointer must be an RFC 6901 JSON Pointer")
        normalised["content_pointer"] = pointer
    return normalised


def _probe_values(case: Mapping[str, Any]) -> tuple[Any, str, str]:
    baseline = case["fields"][case["parameter"]]
    if case["parameter_kind"] == "string":
        return baseline, f"{baseline}' AND '1'='1", f"{baseline}' AND '1'='2"
    rendered = json.dumps(baseline, allow_nan=False)
    return baseline, f"{rendered} AND 1=1", f"{rendered} AND 1=0"


def _request(case: Mapping[str, Any], parameter_value: Any) -> dict[str, Any]:
    fields = dict(case["fields"])
    fields[case["parameter"]] = parameter_value
    headers = {"Cache-Control": "no-cache"}
    transport = case["transport"]

    if transport == "get_query":
        parts = urlsplit(case["url"])
        field_names = set(fields)
        query = [
            pair
            for pair in parse_qsl(parts.query, keep_blank_values=True)
            if pair[0] not in field_names
        ]
        query.extend((name, value) for name, value in fields.items())
        return {
            "url": urlunsplit(parts._replace(query=urlencode(query))),
            "method": "GET",
            "headers": headers,
        }
    if transport == "form_urlencoded":
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode(fields)
    else:
        headers["Content-Type"] = "application/json"
        body = json.dumps(fields, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return {"url": case["url"], "method": "POST", "headers": headers, "body": body}


def requests_for(case: dict) -> list[dict]:
    """Return the fixed 12-request Boolean-control plan for ``case``."""

    fixed = _normalise_case(case)
    baseline, predicate_true, predicate_false = _probe_values(fixed)
    grouped_values = [baseline] * 3 + [predicate_true] * 3 + [predicate_false] * 3 + [baseline] * 3
    return [copy.deepcopy(_request(fixed, value)) for value in grouped_values]


def _headers(value: Any, *, ignore_content_length: bool = False) -> tuple[tuple[str, str], ...]:
    if isinstance(value, dict):
        items = value.items()
    elif isinstance(value, list):
        pairs: list[tuple[str, str]] = []
        for item in value:
            if not isinstance(item, dict) or not {"name", "value"} <= set(item):
                raise ValueError("malformed header capture")
            pairs.append((item["name"], item["value"]))
        items = pairs
    else:
        raise ValueError("missing header capture")

    normalised = []
    for name, header_value in items:
        if not isinstance(name, str) or not isinstance(header_value, str):
            raise ValueError("malformed header capture")
        lowered = name.lower()
        if ignore_content_length and lowered == "content-length":
            continue
        normalised.append((lowered, header_value))
    return tuple(sorted(normalised))


def _evidence(records: list[dict], oracle: str) -> tuple[EvidenceRef, ...]:
    refs = []
    if not isinstance(records, list):
        return ()
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("transaction_id"), str):
            continue
        response = record.get("response")
        field = "/response/status" if oracle == "status_redirect" else "/response/body/text"
        quote = ""
        if oracle == "content" and isinstance(response, dict):
            body = response.get("body")
            if isinstance(body, dict) and isinstance(body.get("text"), str):
                quote = body["text"][:1000]
        refs.append(
            EvidenceRef(
                record["transaction_id"],
                "Original HTTP transaction used by the Boolean-only differential evaluator",
                field,
                quote,
            )
        )
    return tuple(refs)


def _finding(
    case: Mapping[str, Any],
    records: list[dict],
    verdict: Verdict,
    reason_code: str,
    rationale: str,
) -> Finding:
    target = case.get("url", "") if isinstance(case, Mapping) else ""
    oracle = case.get("oracle", "content") if isinstance(case, Mapping) else "content"
    return Finding(
        check="sqli",
        verdict=verdict,
        title="Boolean-only blind SQL injection differential",
        target=target if isinstance(target, str) else "",
        rationale=rationale,
        reason_code=reason_code,
        evidence=_evidence(records, oracle),
        remediation=(
            "Bind every SQL value with parameterized queries and keep authorization and input "
            "validation outside SQL string construction."
        ),
        limitations=(
            PROFILE,
            "This finding covers only Boolean true/false response differentials for the planned "
            "parameter and request context.",
            "Response timing is ignored. Time-based, UNION-based, error-based, stacked, "
            "destructive, and out-of-band SQLi are outside this module's scope.",
            "HTTP response differences alone do not establish which SQL expression the "
            "database evaluated; source or DB execution traces are needed for attribution.",
            "PASS does not establish the absence of SQL injection outside this Boolean-only scope.",
        ),
        missing_evidence=(rationale,) if verdict == Verdict.REVIEW else (),
    )


def _review(case: Mapping[str, Any], records: list[dict], rationale: str) -> Finding:
    return _finding(
        case,
        records,
        Verdict.REVIEW,
        "BOOLEAN_BLIND_SQLI_INSUFFICIENT_OR_CONFLICTING_EVIDENCE",
        rationale,
    )


def _content_signature(text: str, case: Mapping[str, Any]) -> tuple[str, str]:
    if "content_pointer" not in case:
        if not text:
            raise ValueError("empty response content cannot establish a content oracle")
        return "content", text
    try:
        document = json.loads(text)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("content_pointer requires a valid JSON response body") from exc
    try:
        value = resolve_pointer(document, case["content_pointer"])
    except PointerError as exc:
        raise ValueError("content_pointer is missing from a response") from exc
    return "json", json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sample_label(index: int) -> str:
    """Human label of a zero-based sample index, e.g. 'Sample 5 (predicate-true 2/3)'."""
    group = _SAMPLE_GROUPS[index // 3] if 0 <= index < _REQUIRED_SAMPLES else "beyond the plan"
    position = f" {index % 3 + 1}/3" if 0 <= index < _REQUIRED_SAMPLES else ""
    return f"Sample {index + 1} ({group}{position})"


def sample_count_rationale(records: Any) -> str:
    """Why a sample set of the wrong size cannot be evaluated: received vs required and order.

    Diagnostic text only; the caller still returns REVIEW for any size other than 12."""
    if not isinstance(records, list):
        return (
            f"Exactly {_REQUIRED_SAMPLES} ordered samples are required: {_ORDER_TEXT}; "
            f"received a {type(records).__name__} instead of an ordered list."
        )
    received = len(records)
    text = (
        f"Exactly {_REQUIRED_SAMPLES} ordered samples are required: {_ORDER_TEXT}; "
        f"received {received}."
    )
    if received < _REQUIRED_SAMPLES:
        short = [
            f"{group} {max(0, min(3, received - 3 * index))}/3"
            for index, group in enumerate(_SAMPLE_GROUPS)
            if received - 3 * index < 3
        ]
        text += (
            f" Missing {_REQUIRED_SAMPLES - received} sample(s); groups short: "
            f"{', '.join(short)}. Every planned request must be sent in order before "
            "verification."
        )
    elif received > _REQUIRED_SAMPLES:
        text += (
            f" {received - _REQUIRED_SAMPLES} sample(s) beyond the plan. blind_sqli_verify "
            "counts every HTTP attempt of this worker run, so any request other than the 12 "
            "planned ones (an extra normal capture, a retry, or a repeated sample) makes the "
            "set unverifiable."
        )
    return text


def evaluate(case: dict, records: list[dict]) -> Finding:
    """Evaluate ordered records without using response timing or a model-supplied verdict."""

    try:
        fixed = _normalise_case(case)
        expected_requests = requests_for(fixed)
    except (KeyError, TypeError, ValueError) as exc:
        return _review(case, records, f"The planned Boolean-only case is invalid: {exc}.")

    if not isinstance(records, list) or len(records) != _REQUIRED_SAMPLES:
        return _review(
            fixed,
            records if isinstance(records, list) else [],
            sample_count_rationale(records),
        )

    transaction_ids = [
        record.get("transaction_id") for record in records if isinstance(record, dict)
    ]
    if (
        len(transaction_ids) != 12
        or any(
            not isinstance(transaction_id, str) or not transaction_id
            for transaction_id in transaction_ids
        )
        or len(set(transaction_ids)) != 12
    ):
        return _review(fixed, records, "Every sample needs a unique original transaction ID.")

    signatures: list[tuple[Any, ...]] = []
    request_context: tuple[tuple[str, str], ...] | None = None
    content_contexts: list[tuple[int, tuple[str, ...]]] = []

    for index, (record, expected) in enumerate(zip(records, expected_requests, strict=True)):
        try:
            request = record["request"]
            response = record["response"]
            execution = record["execution"]
            if not isinstance(request, dict) or not isinstance(execution, dict):
                raise ValueError("missing request or execution capture")
            if "error" not in execution:
                raise ValueError("missing execution error field")
            if response is None or not isinstance(response, dict):
                raise ValueError("missing response capture")
            if execution["error"]:
                raise ValueError("HTTP execution error")

            expected_body = expected.get("body", "")
            request_body = request["body"]
            if not isinstance(request_body, dict) or not isinstance(request_body.get("text"), str):
                raise ValueError("missing request body capture")
            if (
                request["method"] != expected["method"]
                or request["url"] != expected["url"]
                or request_body["text"] != expected_body
            ):
                raise ValueError(
                    "request order, endpoint, parameter fields, or probe differs from plan"
                )

            actual_headers = _headers(request["headers"], ignore_content_length=True)
            expected_headers = _headers(expected["headers"])
            if any(pair not in actual_headers for pair in expected_headers):
                raise ValueError("planned request headers are missing or changed")
            if request_context is None:
                request_context = actual_headers
            elif actual_headers != request_context:
                raise ValueError(
                    "authentication, cookie, or request context changed between samples"
                )

            status = response["status"]
            if not isinstance(status, int):
                raise ValueError("missing response status")
            response_headers = _headers(response["headers"])
            header_map: dict[str, list[str]] = {}
            for name, value in response_headers:
                header_map.setdefault(name, []).append(value)
            if "set-cookie" in header_map:
                raise ValueError("response cookie/session context changed")
            if status in _AUTH_OR_CONTEXT_STATUSES:
                raise ValueError(
                    f"HTTP {status}: authentication, throttling, or request context changed"
                )
            if status < 200 or status >= 500:
                raise ValueError("unsupported informational or server-error response")

            body = response["body"]
            if not isinstance(body, dict) or not isinstance(body.get("text"), str):
                raise ValueError("missing response body content")
            if body.get("truncated", True):
                raise ValueError("response capture is truncated")

            locations = tuple(header_map.get("location", []))
            if 300 <= status < 400 and (len(locations) != 1 or not locations[0]):
                raise ValueError("redirect response is missing one unambiguous Location header")
            if fixed["oracle"] == "content":
                if 300 <= status < 400 or locations:
                    raise ValueError("content oracle cannot use redirect responses")
                content_contexts.append((status, locations))
                signatures.append(_content_signature(body["text"], fixed))
            else:
                signatures.append(("status_redirect", status, locations))
        except (KeyError, TypeError, ValueError) as exc:
            return _review(fixed, records, f"{_sample_label(index)} is not comparable: {exc}.")

    signature_groups = [signatures[index : index + 3] for index in range(0, 12, 3)]
    if any(len(set(group)) != 1 for group in signature_groups):
        return _review(
            fixed,
            records,
            "Repeated baseline, true, false, or restoration oracle results are inconsistent.",
        )
    baseline, predicate_true, predicate_false, restoration = (
        group[0] for group in signature_groups
    )

    if fixed["oracle"] == "content":
        context_groups = [content_contexts[index : index + 3] for index in range(0, 12, 3)]
        if any(len(set(group)) != 1 for group in context_groups):
            return _review(
                fixed,
                records,
                "Repeated baseline, true, false, or restoration status contexts are inconsistent.",
            )
        baseline_context, true_context, false_context, restoration_context = (
            group[0] for group in context_groups
        )
        if baseline_context != restoration_context:
            return _review(
                fixed,
                records,
                "Restoration status context does not agree with the stable baseline; response "
                "context drifted.",
            )
        if true_context != false_context:
            return _review(
                fixed,
                records,
                "True and false predicates have different status or redirect contexts; that "
                "difference is outside the declared content oracle.",
            )

    if baseline != restoration:
        return _review(
            fixed,
            records,
            "Restoration does not agree with the stable baseline; response context drifted.",
        )
    if predicate_true == predicate_false:
        return _finding(
            fixed,
            records,
            Verdict.PASS,
            "NO_BOOLEAN_BLIND_SQLI_DIFFERENTIAL_OBSERVED",
            "All four three-sample controls are stable, baseline agrees with restoration, and "
            "the true and false Boolean predicates produce no oracle differential.",
        )
    if predicate_true != baseline:
        return _review(
            fixed,
            records,
            "True and false predicates differ, but the true control does not reproduce the "
            "baseline; the differential is not a supported Boolean SQLi result.",
        )
    return _finding(
        fixed,
        records,
        Verdict.FAIL,
        "BOOLEAN_BLIND_SQLI_STABLE_TRUE_FALSE_DIFFERENTIAL",
        "Three stable true-predicate responses reproduce baseline, three stable false-predicate "
        "responses differ, and three restoration responses agree with baseline.",
    )


def _matches_planned(record: Any, expected: Mapping[str, Any]) -> bool:
    """Whether a stored attempt is the planned request (method, URL and body text)."""
    request = record.get("request") if isinstance(record, Mapping) else None
    body = request.get("body") if isinstance(request, Mapping) else None
    text = body.get("text") if isinstance(body, Mapping) else None
    return (
        isinstance(request, Mapping)
        and request.get("method") == expected["method"]
        and request.get("url") == expected["url"]
        and (text or "") == expected.get("body", "")
    )


def _plan_incomplete(case: Mapping[str, Any], attempted: list[tuple[str, Any]]) -> ToolOutput:
    """The run has sent fewer than the 12 planned requests and asked the host for the IDs.

    Diagnostic only: nothing is recorded, and the explicit form still records REVIEW."""
    attempted_ids = [transaction_id for transaction_id, _record in attempted]
    sent = len(attempted)
    expected = requests_for(dict(case))
    off_plan = next(
        (
            index for index, (_tid, record) in enumerate(attempted)
            if not _matches_planned(record, expected[index])
        ),
        None,
    )
    if off_plan is None:
        action = (
            f"Send the remaining planned requests (requests[{sent}] onward of the "
            "blind_sqli_plan result) in order, then call blind_sqli_verify with no arguments "
            "again. If they cannot be sent, pass transaction_ids equal to "
            "attempted_transaction_ids to record REVIEW."
        )
    else:
        action = (
            f"{_sample_label(off_plan)} is not the planned request (an extra, retried or "
            "changed request), so this run can no longer reach PASS or FAIL. Pass "
            "transaction_ids equal to attempted_transaction_ids to record REVIEW, or leave "
            "the parameter to a fresh worker that sends only the plan."
        )
    return ToolOutput(
        json.dumps(
            {
                "error": "plan_incomplete",
                "message": (
                    f"This run has {sent} HTTP attempt(s); the plan needs exactly "
                    f"{_REQUIRED_SAMPLES}: {_ORDER_TEXT}."
                ),
                "attempted_transaction_ids": attempted_ids[:_MAX_LISTED_IDS],
                "pending_samples": [
                    _sample_label(index) for index in range(sent, _REQUIRED_SAMPLES)
                ],
                "next_action": "Nothing was recorded. " + action,
            },
            ensure_ascii=False,
        ),
        is_error=True,
    )


def _id_mismatch(supplied: list[Any], attempted_ids: list[str]) -> ToolOutput:
    """Why explicit transaction_ids differ from this run's attempts, in host values only:
    supplied entries are described by position, never echoed."""
    known = set(attempted_ids)
    unknown_positions = [
        position
        for position, value in enumerate(supplied, start=1)
        if not isinstance(value, str) or value not in known
    ]
    supplied_known = [value for value in supplied if isinstance(value, str) and value in known]
    omitted = [value for value in attempted_ids if value not in set(supplied_known)]
    duplicates = len(supplied_known) - len(set(supplied_known))
    reordered = (
        not unknown_positions
        and not omitted
        and not duplicates
        and supplied_known != attempted_ids
    )
    count = len(attempted_ids)
    if count == _REQUIRED_SAMPLES:
        outcome = "This run holds exactly the planned number of attempts."
    elif count < _REQUIRED_SAMPLES:
        outcome = (
            f"This run holds {count} attempt(s), fewer than the {_REQUIRED_SAMPLES} planned: "
            "send the remaining planned requests in order before verifying, or the result "
            "can only be REVIEW."
        )
    else:
        outcome = (
            f"This run holds {count} attempts, more than the {_REQUIRED_SAMPLES} planned: "
            "the result can only be REVIEW; a fresh worker that sends only the plan is needed "
            "for a PASS or FAIL."
        )
    return ToolOutput(
        json.dumps(
            {
                "error": "transaction_ids_mismatch",
                "message": (
                    "Use every HTTP attempt ID from this run in exact collection order; "
                    "cross-run, duplicate, reordered, or cherry-picked evidence is rejected. "
                    f"Supplied {len(supplied)} ID(s); this run has {count} HTTP attempt(s); "
                    f"the plan needs exactly {_REQUIRED_SAMPLES}: {_ORDER_TEXT}."
                ),
                "unknown_id_positions": unknown_positions[:_MAX_LISTED_IDS],
                "omitted_transaction_ids": omitted[:_MAX_LISTED_IDS],
                "duplicate_count": duplicates,
                "reordered": reordered,
                "attempted_transaction_ids": attempted_ids[:_MAX_LISTED_IDS],
                "attempted_count": count,
                "attempt_count_note": outcome,
                "next_action": (
                    "Nothing was recorded. Call blind_sqli_verify with no arguments (the host "
                    "uses attempted_transaction_ids in collection order), or pass exactly "
                    "that list."
                ),
            },
            ensure_ascii=False,
        ),
        is_error=True,
    )


def blind_sqli_tools(store: TransactionStore) -> list[ToolSpec]:
    """Return the guarded planner and deterministic verifier for this profile."""

    planned: dict[str, dict[str, Any]] = {}
    recorded: set[str] = set()

    def plan(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        try:
            candidate = _normalise_case(arguments)
            requests = requests_for(candidate)
        except (KeyError, TypeError, ValueError) as exc:
            return ToolOutput(
                f"Invalid Boolean-only SQLi plan: {exc}. {_PLAN_SCHEMA_HINT} Nothing was planned.",
                is_error=True,
            )

        existing = planned.get(context.run_id)
        if existing is not None:
            if candidate != existing:
                # Argument names only: the values may hold the target's own data.
                changed = sorted(
                    key for key in set(candidate) | set(existing)
                    if candidate.get(key) != existing.get(key)
                )
                return ToolOutput(
                    "This run already has a different immutable Boolean-only SQLi plan. "
                    f"Differs in: {', '.join(changed)}. Call blind_sqli_plan again only with "
                    "exactly the first plan's arguments (it returns the same 12 requests); "
                    "another parameter or endpoint needs a fresh worker.",
                    is_error=True,
                )
            candidate = existing
            requests = requests_for(existing)
        else:
            planned[context.run_id] = copy.deepcopy(candidate)

        transport_tool = "http_request" if candidate["transport"] == "get_query" else "http_send"
        return ToolOutput(
            json.dumps(
                {
                    "profile": PROFILE,
                    "http_tool": transport_tool,
                    "groups": [
                        "baseline x3",
                        "predicate-true x3",
                        "predicate-false x3",
                        "restoration x3",
                    ],
                    "requests": requests,
                    "required_http_attempt_count": _REQUIRED_SAMPLES,
                    "instructions": (
                        "Send all 12 requests in order and retain every attempt. Then call "
                        "blind_sqli_verify with no arguments: the host verifies every HTTP "
                        "attempt of this run in collection order (passing transaction_ids is "
                        "optional and must list exactly those IDs). Send no other request in "
                        "this worker before verifying. Do not use response timing."
                    ),
                },
                ensure_ascii=False,
            )
        )

    def verify(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if context.run_id in recorded:
            return ToolOutput("A final finding was already recorded for this run.", is_error=True)
        case = planned.get(context.run_id)
        if case is None:
            return ToolOutput(
                "Call blind_sqli_plan in this run before verification. Nothing was recorded. "
                + _PLAN_SCHEMA_HINT,
                is_error=True,
            )
        if set(arguments) - {"transaction_ids"}:
            # Undeclared keys are counted, never echoed.
            return ToolOutput(
                "blind_sqli_verify accepts only transaction_ids "
                f"({len(set(arguments) - {'transaction_ids'})} other argument(s) given). "
                "Call it with no arguments to verify every HTTP attempt of this run in "
                "collection order. Nothing was recorded.",
                is_error=True,
            )

        attempted: list[tuple[str, Any]] = []
        for transaction_id in store.ids(context.run_id):
            record = store.get(context.run_id, transaction_id)
            if record is not None:
                attempted.append((transaction_id, record))
        attempted_ids = [transaction_id for transaction_id, _record in attempted]
        if "transaction_ids" not in arguments:
            # The host supplies exactly the set the explicit form must name, so nothing can be
            # cherry-picked. A run that has not sent the whole plan yet is told what is
            # missing instead of settling REVIEW for a sequence it may still complete.
            if len(attempted_ids) < _REQUIRED_SAMPLES:
                return _plan_incomplete(case, attempted)
            transaction_ids = list(attempted_ids)
        else:
            transaction_ids = arguments["transaction_ids"]
            if not isinstance(transaction_ids, list) or not transaction_ids:
                return ToolOutput(
                    "transaction_ids must be a nonempty ordered array of this run's HTTP "
                    "attempt IDs, or omit it so the host uses every attempt in collection "
                    "order. Nothing was recorded.",
                    is_error=True,
                )
        if transaction_ids != attempted_ids:
            return _id_mismatch(transaction_ids, attempted_ids)
        unavailable = [
            transaction_id
            for transaction_id in transaction_ids
            if transaction_id not in context.evidence_ids
            and store.get(context.run_id, transaction_id).get("response") is not None
        ]
        if unavailable:
            return ToolOutput(
                json.dumps(
                    {
                        "error": "evidence_unavailable",
                        "message": (
                            "Every completed HTTP transaction must be available as evidence."
                        ),
                        "unavailable_transaction_ids": unavailable[:_MAX_LISTED_IDS],
                        "unavailable_count": len(unavailable),
                        "next_action": (
                            "Nothing was recorded. These completed attempts are not citable "
                            "evidence of this worker (for example a truncated or replaced "
                            "result), so this run cannot be verified; a fresh worker must "
                            "send the plan again."
                        ),
                    },
                    ensure_ascii=False,
                ),
                is_error=True,
            )

        records = [store.get(context.run_id, transaction_id) for transaction_id in transaction_ids]
        finding = evaluate(case, records)
        recorded.add(context.run_id)
        return ToolOutput(
            json.dumps(asdict(finding), ensure_ascii=False),
            findings=(finding,),
        )

    plan_schema = {
        "type": "object",
        "properties": {
            "url": {"type": "string", "minLength": 1},
            "transport": {"type": "string", "enum": list(_TRANSPORTS)},
            "parameter": {"type": "string", "minLength": 1},
            "fields": {
                "type": "object",
                "minProperties": 1,
                "additionalProperties": {"type": ["string", "number", "boolean"]},
            },
            "oracle": {"type": "string", "enum": list(_ORACLES)},
            "parameter_kind": {"type": "string", "enum": list(_KINDS)},
            "content_pointer": {"type": "string"},
        },
        "required": [
            "url",
            "transport",
            "parameter",
            "fields",
            "oracle",
            "parameter_kind",
        ],
        "additionalProperties": False,
    }
    verify_schema = {
        "type": "object",
        "properties": {
            "transaction_ids": {
                "type": "array",
                "description": (
                    "Optional. Omit it to verify every HTTP attempt of this run in collection "
                    "order. If given, it must list exactly those IDs in that order. A "
                    f"verifiable set is exactly {_REQUIRED_SAMPLES} IDs in plan order: "
                    f"{_ORDER_TEXT}."
                ),
                "items": {"type": "string", "minLength": 1},
                "minItems": 1,
                "uniqueItems": True,
            }
        },
        "additionalProperties": False,
    }
    return [
        ToolSpec(
            "blind_sqli_plan",
            "Create one immutable 12-request Boolean-only blind SQLi plan for this run.",
            plan_schema,
            plan,
            url_params=("url",),
            compaction=CompactionPolicy(
                mode="structured",
                preserve_paths=(
                    "/profile",
                    "/http_tool",
                    "/requests",
                ),
                max_preserved_chars=8192,
            ),
        ),
        ToolSpec(
            "blind_sqli_verify",
            "Deterministically verify all same-run HTTP evidence and record one finding. "
            "Call it with no arguments after sending the plan: the host takes every HTTP "
            "attempt ID of this run in collection order, which must be exactly 12, as planned "
            "(baseline x3, predicate-true x3, predicate-false x3, restoration x3). Optional "
            "transaction_ids must list exactly those IDs in that order. Errors name the "
            "attempt IDs this run holds and record nothing.",
            verify_schema,
            verify,
        ),
    ]
