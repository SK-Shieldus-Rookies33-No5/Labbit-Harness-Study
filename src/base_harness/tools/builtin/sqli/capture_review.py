"""Summarize existing HTTP captures for a SQLi source review."""

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from base_harness.redaction import harvest_record_secrets, is_sensitive_name, mask_known_secrets
from base_harness.tools.transactions import Record, TransactionStore
from base_harness.tools.urls import resolve_http_url
from base_harness.types import ToolContext, ToolOutput, ToolSpec

_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.\[\]-]{0,79}\Z")
_MAX_FIELDS = 100


def _endpoint(record: Record) -> tuple[str, str] | None:
    request = record["request"]
    url = resolve_http_url(request["url"])
    if url is None:
        return None
    return request["method"], urlunsplit(urlsplit(url)._replace(query=""))


def _headers(message: dict[str, Any]) -> list[tuple[str, str]]:
    return [(header["name"].lower(), header["value"]) for header in message["headers"]]


def _captured_text(message: dict[str, Any]) -> str | None:
    body = message["body"]
    if body.get("state") == "captured" and body.get("truncated") is False:
        return body.get("text")
    return None


def _complete_request(request: dict[str, Any]) -> bool:
    return request["body"].get("state") == "not_applicable" or _captured_text(request) is not None


def _request_inputs(request: dict[str, Any]) -> dict[tuple[str, str], list[str]] | None:
    """Compare captured input values internally; return names only to the worker."""
    if not _complete_request(request):
        return None
    values: dict[tuple[str, str], list[str]] = {}

    def add(location: str, name: str, value: str) -> None:
        values.setdefault((location, name), []).append(value)

    for name, value in parse_qsl(urlsplit(request["url"]).query, keep_blank_values=True):
        add("query", name, value)
    headers = _headers(request)
    for name, value in headers:
        if name == "content-length":
            continue
        if name == "cookie":
            for part in value.split(";"):
                if "=" in part:
                    cookie_name, _, cookie_value = part.partition("=")
                    add("cookie", cookie_name.strip(), cookie_value.strip())
        else:
            add("header", name, value)
    body = _captured_text(request)
    media_type = next((value.split(";", 1)[0].strip().lower()
                       for name, value in headers if name == "content-type"), "")
    if body and media_type == "application/x-www-form-urlencoded":
        for name, value in parse_qsl(body, keep_blank_values=True):
            add("form_body", name, value)
    elif body and (media_type == "application/json" or media_type.endswith("+json")):
        try:
            document = json.loads(body)
        except (RecursionError, ValueError):
            return None
        if not isinstance(document, dict):
            return None
        for name, value in document.items():
            add("json_body", name, json.dumps(value, ensure_ascii=False, sort_keys=True))
    elif body:
        return None
    return values


def _input_inventory(record: Record) -> tuple[list[dict[str, str]], list[str]]:
    request = record["request"]
    fields = [
        ("query", name)
        for name, _ in parse_qsl(urlsplit(request["url"]).query, keep_blank_values=True)
    ]
    headers = _headers(request)
    fields.extend(("header", name) for name, _ in headers if name != "cookie")
    for name, value in headers:
        if name == "cookie":
            fields.extend(
                ("cookie", part.partition("=")[0].strip())
                for part in value.split(";")
                if "=" in part
            )

    issues = []
    media_type = next(
        (
            value.split(";", 1)[0].strip().lower()
            for name, value in headers
            if name == "content-type"
        ),
        "",
    )
    body = _captured_text(request)
    if not _complete_request(request):
        issues.append("Request body incomplete.")
    elif body and media_type == "application/x-www-form-urlencoded":
        fields.extend(("form_body", name) for name, _ in parse_qsl(body, keep_blank_values=True))
    elif body and (media_type == "application/json" or media_type.endswith("+json")):
        try:
            document = json.loads(body)
        except (RecursionError, ValueError):
            issues.append("JSON request body could not be parsed.")
        else:
            if isinstance(document, dict):
                fields.extend(("json_body", name) for name in document)
            else:
                issues.append("Only top-level JSON object keys are inventoried.")
    elif body:
        issues.append("Request body media type is unsupported.")

    try:
        secrets = harvest_record_secrets([record], min_length=4)
    except (RecursionError, ValueError):
        return [], [*issues, "Field names could not be checked for redaction."]
    visible = []
    omitted = 0
    for location, name in dict.fromkeys(fields):
        if (
            _FIELD_NAME.fullmatch(name)
            and not is_sensitive_name(name)
            and mask_known_secrets(name, secrets) == name
        ):
            visible.append({"location": location, "name": name})
        else:
            omitted += 1
    if omitted:
        issues.append(f"Omitted {omitted} sensitive or unsupported input names.")
    if len(visible) > _MAX_FIELDS:
        issues.append(f"Input inventory capped at {_MAX_FIELDS} names.")
    return visible[:_MAX_FIELDS], issues


def _response_state(record: Record, evidence_ids: frozenset[str]) -> str:
    response = record["response"]
    execution = record["execution"]
    if execution.get("error") or execution.get("timeout") or response is None:
        return "failed"
    if record["transaction_id"] not in evidence_ids:
        return "unavailable_as_evidence"
    if execution.get("redirects") or 300 <= response["status"] < 400:
        return "redirect_or_cache_response"
    if response["status"] == 206 or _captured_text(response) is None:
        return "incomplete"
    return "captured"


def _comparison(record: Record, baseline: Record, state: str) -> dict[str, Any]:
    result: dict[str, Any] = {"transaction_id": record["transaction_id"], "state": state}
    if state != "captured":
        return result
    request, original = record["request"], baseline["request"]
    # Content-Length may legitimately change when the body changes.
    header_context = [
        sorted(
            ((name, value) for name, value in _headers(req) if name != "content-length"),
            key=lambda header: header[0],
        )
        for req in (request, original)
    ]
    response, control = record["response"], baseline["response"]
    inputs, baseline_inputs = _request_inputs(request), _request_inputs(original)
    changes = (
        [key for key in inputs.keys() | baseline_inputs.keys()
         if inputs.get(key) != baseline_inputs.get(key)]
        if inputs is not None and baseline_inputs is not None else None
    )
    secrets = harvest_record_secrets([record, baseline], min_length=4)
    visible_changes = (
        [{"location": location, "name": name} for location, name in sorted(changes)
         if _FIELD_NAME.fullmatch(name) and not is_sensitive_name(name)
         and mask_known_secrets(name, secrets) == name]
        if changes is not None else None
    )
    result.update(
        request_matches_baseline=(
            request == original
            if _complete_request(request) and _complete_request(original)
            else None
        ),
        header_context_matches_baseline=(
            header_context[0] == header_context[1]
            and request.get("auth_context_id") == original.get("auth_context_id")
        ),
        response_status=response["status"],
        response_matches_baseline=(
            response["status"] == control["status"]
            and _captured_text(response) == _captured_text(control)
        ),
        changed_input_names=visible_changes[:_MAX_FIELDS] if visible_changes is not None else None,
        changed_input_count=len(changes) if changes is not None else None,
        one_input_changed=len(changes) == 1 if changes is not None else None,
    )
    return result


# Why a transaction of this worker cannot be the baseline, keyed by _response_state.
_BASELINE_STATE_REMEDY = {
    "failed": "the request failed or timed out and has no response; send it again.",
    "unavailable_as_evidence": "the call did not end successfully, so it is not evidence; "
    "send the baseline again.",
    "redirect_or_cache_response": "the response is a redirect; request the final URL "
    "directly.",
    "incomplete": "the response is partial (206) or its body was not captured as text; "
    "request the whole resource.",
}


def sqli_review_captures_tool(store: TransactionStore) -> ToolSpec:
    """Use the worker-local transaction store without opening any connection."""

    def review(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        baseline = store.get(context.run_id, arguments["baseline_transaction_id"])
        if baseline is None:
            return ToolOutput(
                "Use a complete baseline HTTP capture from this worker [not_this_worker]: "
                "baseline_transaction_id is not a request this worker sent. An earlier "
                "worker's capture is a read-only reference and cannot be a baseline; send the "
                "baseline request in this worker and pass its transaction ID.",
                is_error=True,
            )
        state = _response_state(baseline, context.evidence_ids)
        if state != "captured":
            return ToolOutput(
                f"Use a complete baseline HTTP capture from this worker [{state}]: "
                f"{_BASELINE_STATE_REMEDY[state]}",
                is_error=True,
            )
        endpoint = _endpoint(baseline)
        if endpoint is None or not 200 <= baseline["response"]["status"] < 300:
            return ToolOutput(
                "Use a baseline with a valid HTTP URL and 2xx response.", is_error=True
            )

        samples = []
        for transaction_id in store.ids(context.run_id):
            record = store.get(context.run_id, transaction_id)
            if record is not None and _endpoint(record) == endpoint:
                state = _response_state(record, context.evidence_ids)
                samples.append(_comparison(record, baseline, state))
        fields, issues = _input_inventory(baseline)
        return ToolOutput(
            json.dumps(
                {
                    "baseline_transaction_id": baseline["transaction_id"],
                    "baseline_input_names": fields,
                    "samples": samples,
                    "inventory_issues": issues,
                    "limitations": [
                        "Samples share the worker, method, origin, and path.",
                        "The inventory shows field names only. Confirm input control in source.",
                        "Changed input counts include sensitive names omitted from the "
                        "displayed list.",
                        "Response comparison uses captured status and body text.",
                        "Matching headers do not establish server-side session stability.",
                        "Use source or trusted DB-call evidence to resolve ambiguous behavior.",
                        "Request side effects require independent verification.",
                    ],
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="sqli_review_captures",
        description=(
            "Review existing HTTP captures for a SQLi source assessment. The only argument is "
            "baseline_transaction_id, a required string of 1 to 256 characters identifying a "
            "normal capture from the current worker. Summarizes same-endpoint attempts in "
            "collection order, input names, and status/body comparisons. Opens no connections "
            "and records no verdict."
        ),
        parameters={
            "type": "object",
            "properties": {
                "baseline_transaction_id": {"type": "string", "minLength": 1, "maxLength": 256},
            },
            "required": ["baseline_transaction_id"],
            "additionalProperties": False,
        },
        handler=review,
    )
