"""Deterministic, read-only review of captured API security checks."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from base_harness.prompts import load_prompt
from base_harness.tools.transactions import PointerError, TransactionStore, resolve_pointer
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict


def _records(store: TransactionStore, context: ToolContext, ids: list[str]) -> list[dict] | None:
    if len(set(ids)) != len(ids) or any(item not in context.evidence_ids for item in ids):
        return None
    records = [store.get(context.run_id, item) for item in ids]
    if any(
        record is None
        or record.get("run_id") != context.run_id
        or record.get("transaction_id") != item
        or "reference" in record
        for item, record in zip(ids, records, strict=True)
    ):
        return None
    return records


def _json(record: dict, section: str) -> Any:
    body = record[section]["body"]
    if body.get("state") != "captured" or body.get("truncated") is not False:
        raise ValueError("incomplete body")
    return json.loads(body["text"])


def _status(record: dict) -> int:
    response = record.get("response") or {}
    execution = record.get("execution") or {}
    status = response.get("status")
    if (
        type(status) is not int
        or execution.get("error")
        or execution.get("timeout")
        or execution.get("redirects")
    ):
        raise ValueError("incomplete response")
    return status


def _result(
    check: str,
    title: str,
    target: str,
    verdict: Verdict,
    reason_code: str,
    rationale: str,
    ids: list[str],
    *,
    missing: tuple[str, ...] = (),
    limitations: tuple[str, ...] = (),
) -> ToolOutput:
    parsed = urlsplit(target)
    safe_target = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    finding = Finding(
        check=check,
        verdict=verdict,
        title=title,
        target=safe_target,
        rationale=rationale,
        reason_code=reason_code,
        evidence=tuple(EvidenceRef(call_id=item, note="stored HTTP capture") for item in ids),
        missing_evidence=missing,
        limitations=(
            "Conclusion is limited to the supplied policy and captured requests.",
            *limitations,
        ),
    )
    return ToolOutput(json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,))


def _bad_evidence() -> ToolOutput:
    return ToolOutput("Use complete local HTTP captures from this worker only", is_error=True)


def api_verify_public_access_tool(store: TransactionStore) -> ToolSpec:
    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        ids = [args["anonymous_transaction_id"], args["authenticated_transaction_id"]]
        records = _records(store, context, ids)
        if records is None:
            return _bad_evidence()
        anonymous, authenticated = records
        try:
            ar, br = anonymous["request"], authenticated["request"]
            if (
                ar["method"] != "GET" or br["method"] != "GET"
                or ar["url"] != br["url"]
                or ar.get("auth_context_id") or ar.get("session_id")
                or not (br.get("auth_context_id") or br.get("session_id"))
                or any(h["name"].lower() in {"authorization", "cookie", "x-api-key"}
                       for h in ar.get("headers", []))
            ):
                raise ValueError("invalid baselines")
            anonymous_status, auth_status = _status(anonymous), _status(authenticated)
            if auth_status != 200:
                raise ValueError("authenticated baseline not successful")
        except (KeyError, TypeError, ValueError):
            return _bad_evidence()
        verdict = Verdict.REVIEW
        code = "ACCESS_INCONCLUSIVE"
        reason = (
            "Anonymous and authenticated responses do not establish the declared access policy."
        )
        if args["expected_access"] == "public" and 200 <= anonymous_status < 300:
            verdict, code, reason = Verdict.PASS, "PUBLIC_ACCESS_CONFIRMED", (
                "Anonymous GET succeeded for an endpoint declared public."
            )
        elif args["expected_access"] == "private":
            if anonymous_status in {401, 403, 404}:
                verdict, code, reason = Verdict.PASS, "PRIVATE_ACCESS_DENIED", (
                    f"Anonymous GET was denied with HTTP {anonymous_status}."
                )
            elif 200 <= anonymous_status < 300:
                try:
                    pointer = args.get("response_pointer", "")
                    observed = resolve_pointer(_json(anonymous, "response"), pointer)
                    expected = resolve_pointer(_json(authenticated, "response"), pointer)
                    if observed == expected and observed not in (None, {}, [], ""):
                        verdict, code, reason = Verdict.FAIL, "PRIVATE_DATA_EXPOSED", (
                            "Anonymous GET returned the same nonempty data "
                            "as the authenticated baseline."
                        )
                except (KeyError, TypeError, ValueError, PointerError):
                    pass
        return _result(
            "api-public-access", "API public access policy", ar["url"], verdict,
            code, reason, ids,
            limitations=(f"Expected access is supplied by policy: {args['policy_reference']}",),
        )

    return ToolSpec(
        "api_verify_public_access",
        load_prompt("tools/api_verify_public_access/description.md"),
        {
            "type": "object",
            "properties": {
                "anonymous_transaction_id": {"type": "string", "minLength": 1},
                "authenticated_transaction_id": {"type": "string", "minLength": 1},
                "expected_access": {"enum": ["public", "private"]},
                "response_pointer": {"type": "string"},
                "policy_reference": {"type": "string", "minLength": 1, "maxLength": 200},
            },
            "required": ["anonymous_transaction_id", "authenticated_transaction_id",
                         "expected_access", "policy_reference"],
            "additionalProperties": False,
        },
        handler,
    )


def _replace_pointer(document: Any, pointer: str, replacement: Any) -> Any:
    if not pointer.startswith("/"):
        raise ValueError("pointer must select a child")
    import copy

    updated = copy.deepcopy(document)
    tokens = [t.replace("~1", "/").replace("~0", "~") for t in pointer[1:].split("/")]
    parent = updated
    for token in tokens[:-1]:
        parent = parent[int(token)] if isinstance(parent, list) else parent[token]
    last = tokens[-1]
    if isinstance(parent, list):
        parent[int(last)] = replacement
    else:
        parent[last] = replacement
    return updated


def api_verify_field_rule_tool(store: TransactionStore) -> ToolSpec:
    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        ids = [args["baseline_transaction_id"], args["altered_transaction_id"],
               args["followup_transaction_id"]]
        records = _records(store, context, ids)
        if records is None:
            return _bad_evidence()
        baseline, altered, followup = records
        try:
            before_req, altered_req, after_req = [r["request"] for r in records]
            if (
                before_req["method"] not in {"POST", "PUT", "PATCH"}
                or altered_req["method"] != before_req["method"]
                or altered_req["url"] != before_req["url"]
                or after_req["method"] != "GET"
                or after_req["url"] != before_req["url"]
                or not (before_req.get("auth_context_id") or before_req.get("session_id"))
                or any((r.get("auth_context_id"), r.get("session_id")) != (
                    before_req.get("auth_context_id"), before_req.get("session_id")
                )
                       for r in (altered_req, after_req))
                or _status(baseline) != 200 or _status(followup) != 200
            ):
                raise ValueError("inconsistent comparison")
            sent = [
                datetime.fromisoformat(r["execution"]["sent_at"].replace("Z", "+00:00"))
                for r in records
            ]
            if sent != sorted(sent) or len(set(sent)) != 3:
                raise ValueError("comparison not in collection order")
            original, changed = _json(baseline, "request"), _json(altered, "request")
            pointer = args["request_pointer"]
            old = resolve_pointer(original, pointer)
            new = resolve_pointer(changed, pointer)
            if old == new or _replace_pointer(original, pointer, new) != changed:
                raise ValueError("more than one field changed")
            state_pointer = args["state_pointer"]
            before_state = resolve_pointer(_json(baseline, "response"), state_pointer)
            after_state = resolve_pointer(_json(followup, "response"), state_pointer)
            changed_state = before_state != after_state
            altered_status = _status(altered)
        except (KeyError, TypeError, ValueError, IndexError, PointerError):
            return _bad_evidence()
        if changed_state and 200 <= altered_status < 300:
            verdict, code, reason = Verdict.FAIL, "FORBIDDEN_CHANGE_OBSERVED", (
                "The altered request succeeded and the follow-up state changed."
            )
        elif not changed_state and altered_status in {400, 401, 403, 404, 409, 422}:
            verdict, code, reason = Verdict.PASS, "ALTERATION_REJECTED", (
                f"The altered request returned HTTP {altered_status} and state did not change."
            )
        elif (
            not changed_state
            and args["expected_behavior"] == "ignore"
            and 200 <= altered_status < 300
        ):
            verdict, code, reason = Verdict.PASS, "ALTERATION_IGNORED", (
                "The altered request succeeded but the protected state did not change."
            )
        else:
            verdict, code, reason = Verdict.REVIEW, "FIELD_RULE_INCONCLUSIVE", (
                "The stored responses do not establish whether the declared rule was enforced."
            )
        return _result(
            "api-field-rule", "API field and business rule", before_req["url"],
            verdict, code, reason, ids,
            limitations=(f"Expected behavior is supplied by policy: {args['policy_reference']}",),
        )

    return ToolSpec(
        "api_verify_field_rule", load_prompt("tools/api_verify_field_rule/description.md"),
        {
            "type": "object",
            "properties": {
                "baseline_transaction_id": {"type": "string", "minLength": 1},
                "altered_transaction_id": {"type": "string", "minLength": 1},
                "followup_transaction_id": {"type": "string", "minLength": 1},
                "request_pointer": {"type": "string", "pattern": "^/"},
                "state_pointer": {"type": "string", "pattern": "^/"},
                "expected_behavior": {"enum": ["reject", "ignore"]},
                "policy_reference": {"type": "string", "minLength": 1, "maxLength": 200},
            },
            "required": ["baseline_transaction_id", "altered_transaction_id",
                         "followup_transaction_id", "request_pointer", "state_pointer",
                         "expected_behavior", "policy_reference"],
            "additionalProperties": False,
        },
        handler,
    )


def _request_object_id(url: str, args: dict[str, Any]) -> str:
    parts = urlsplit(url)
    if args["id_location"] == "path":
        segments = [p for p in parts.path.split("/") if p]
        return segments[args["path_index"]]
    name = args["query_name"]
    values = [value for key, value in parse_qsl(parts.query, keep_blank_values=True) if key == name]
    if len(values) != 1:
        raise ValueError("ambiguous query object ID")
    return values[0]


def api_verify_rate_limit_tool(store: TransactionStore) -> ToolSpec:
    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        ids = args["transaction_ids"]
        records = _records(store, context, ids)
        if records is None or len(records) < 2:
            return _bad_evidence()
        try:
            first = records[0]["request"]
            if first["method"] != "GET":
                raise ValueError("read-only requests required")
            context_id = first.get("auth_context_id", "")
            sent = []
            statuses = []
            object_ids: set[str] = set()
            successful_objects: set[str] = set()
            for record in records:
                request = record["request"]
                if request["method"] != "GET" or request.get("auth_context_id", "") != context_id:
                    raise ValueError("mixed request principals")
                if args["mode"] == "rate_limit" and request["url"] != first["url"]:
                    raise ValueError("rate-limit requests must target the same URL")
                if args["mode"] == "enumeration":
                    parts = urlsplit(request["url"])
                    base = urlsplit(first["url"])
                    if (parts.scheme, parts.netloc) != (base.scheme, base.netloc):
                        raise ValueError("different origins")
                    if args["id_location"] == "path":
                        current = [p for p in parts.path.split("/") if p]
                        reference = [p for p in base.path.split("/") if p]
                        index = args["path_index"]
                        if len(current) != len(reference) or any(
                            left != right for i, (left, right) in enumerate(zip(
                                current, reference, strict=True,
                            )) if i != index
                        ) or parts.query != base.query:
                            raise ValueError("different endpoint families")
                    else:
                        current = sorted((k, v) for k, v in parse_qsl(parts.query)
                                         if k != args["query_name"])
                        reference = sorted((k, v) for k, v in parse_qsl(base.query)
                                           if k != args["query_name"])
                        if parts.path != base.path or current != reference:
                            raise ValueError("different endpoint families")
                timestamp = datetime.fromisoformat(
                    record["execution"]["sent_at"].replace("Z", "+00:00")
                )
                sent.append(timestamp)
                status = _status(record)
                statuses.append(status)
                if args["mode"] == "enumeration":
                    object_id = _request_object_id(request["url"], args)
                    if not object_id:
                        raise ValueError("empty object ID")
                    object_ids.add(object_id)
                    if 200 <= status < 300:
                        value = resolve_pointer(_json(record, "response"), args["response_pointer"])
                        if value not in (None, {}, [], ""):
                            successful_objects.add(object_id)
            if (
                sent != sorted(sent)
                or (sent[-1] - sent[0]).total_seconds() > args["window_seconds"]
            ):
                raise ValueError("requests outside declared window")
        except (KeyError, TypeError, ValueError, IndexError, PointerError, OverflowError):
            return _bad_evidence()
        threshold = args["allowed_successes"]
        if args["mode"] == "rate_limit":
            success_count = sum(200 <= status < 300 for status in statuses)
            if len(statuses) <= threshold:
                verdict, code, reason = Verdict.REVIEW, "LIMIT_NOT_EXERCISED", (
                    "The captured sequence did not exceed the declared request limit."
                )
            elif success_count > threshold:
                verdict, code, reason = Verdict.FAIL, "RATE_LIMIT_EXCEEDED", (
                    f"{success_count} requests succeeded within the declared window; "
                    f"limit is {threshold}."
                )
            elif any(status == 429 for status in statuses[threshold:]):
                verdict, code, reason = Verdict.PASS, "RATE_LIMIT_OBSERVED", (
                    "Requests beyond the declared limit received HTTP 429."
                )
            else:
                verdict, code, reason = Verdict.REVIEW, "LIMIT_RESPONSE_AMBIGUOUS", (
                    "Excess requests did not succeed, but a rate-limit response was not observed."
                )
        elif len(object_ids) <= threshold:
            verdict, code, reason = Verdict.REVIEW, "ENUMERATION_LIMIT_NOT_EXERCISED", (
                "Distinct object IDs did not exceed the declared limit."
            )
        elif len(successful_objects) > threshold:
            verdict, code, reason = Verdict.FAIL, "BULK_ENUMERATION_OBSERVED", (
                f"{len(successful_objects)} distinct object responses were returned; "
                f"limit is {threshold}."
            )
        else:
            verdict, code, reason = Verdict.REVIEW, "ENUMERATION_BLOCKED_UNCONFIRMED", (
                "The captured sequence did not prove that bulk enumeration is possible."
            )
        return _result(
            "api-rate-limit", "API rate and enumeration policy", first["url"],
            verdict, code, reason, ids,
            limitations=(f"Threshold is supplied by policy: {args['policy_reference']}",),
        )

    return ToolSpec(
        "api_verify_rate_limit", load_prompt("tools/api_verify_rate_limit/description.md"),
        {
            "type": "object",
            "properties": {
                "transaction_ids": {
                    "type": "array", "minItems": 2, "maxItems": 50, "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1},
                },
                "mode": {"enum": ["rate_limit", "enumeration"]},
                "window_seconds": {"type": "number", "exclusiveMinimum": 0, "maximum": 3600},
                "allowed_successes": {"type": "integer", "minimum": 1, "maximum": 49},
                "id_location": {"enum": ["path", "query"]},
                "path_index": {"type": "integer", "minimum": 0},
                "query_name": {"type": "string", "minLength": 1},
                "response_pointer": {"type": "string", "pattern": "^/"},
                "policy_reference": {"type": "string", "minLength": 1, "maxLength": 200},
            },
            "required": ["transaction_ids", "mode", "window_seconds",
                         "allowed_successes", "policy_reference"],
            "additionalProperties": False,
        },
        handler,
    )


def _leaf_pointers(value: Any, pointer: str = "") -> set[str]:
    if isinstance(value, dict):
        if not value:
            return {pointer}
        result: set[str] = set()
        for key, child in value.items():
            escaped = str(key).replace("~", "~0").replace("/", "~1")
            result.update(_leaf_pointers(child, pointer + "/" + escaped))
        return result
    if isinstance(value, list):
        if not value:
            return {pointer}
        result = set()
        for child in value:
            result.update(_leaf_pointers(child, pointer + "/*"))
        return result
    return {pointer}


def api_verify_response_fields_tool(store: TransactionStore) -> ToolSpec:
    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        ids = [args["transaction_id"]]
        records = _records(store, context, ids)
        if records is None:
            return _bad_evidence()
        record = records[0]
        try:
            if not 200 <= _status(record) < 300:
                raise ValueError("non-success response")
            content_type = [
                h["value"].split(";", 1)[0].lower()
                for h in record["response"]["headers"]
                if h["name"].lower() == "content-type"
            ]
            if content_type != ["application/json"]:
                raise ValueError("not JSON")
            document = _json(record, "response")
            if not isinstance(document, (dict, list)):
                raise ValueError("not object or list")
            actual = _leaf_pointers(document)
            allowed = set(args["allowed_leaf_pointers"])
            unexpected = sorted(actual - allowed)
        except (KeyError, TypeError, ValueError, RecursionError):
            return _bad_evidence()
        verdict = Verdict.FAIL if unexpected else Verdict.PASS
        code = "RESPONSE_FIELDS_OUTSIDE_POLICY" if unexpected else "RESPONSE_FIELDS_WITHIN_POLICY"
        reason = (
            "Unexpected response fields: " + ", ".join(unexpected[:20])
            if unexpected else "Every observed response leaf is in the supplied allowlist."
        )
        return _result(
            "api-response-fields", "API response field policy", record["request"]["url"],
            verdict, code, reason, ids,
            limitations=(f"Field allowlist is supplied by policy: {args['policy_reference']}",),
        )

    return ToolSpec(
        "api_verify_response_fields",
        load_prompt("tools/api_verify_response_fields/description.md"),
        {
            "type": "object",
            "properties": {
                "transaction_id": {"type": "string", "minLength": 1},
                "allowed_leaf_pointers": {
                    "type": "array", "minItems": 1, "maxItems": 500, "uniqueItems": True,
                    "items": {"type": "string", "pattern": "^/"},
                },
                "policy_reference": {"type": "string", "minLength": 1, "maxLength": 200},
            },
            "required": ["transaction_id", "allowed_leaf_pointers", "policy_reference"],
            "additionalProperties": False,
        },
        handler,
    )
