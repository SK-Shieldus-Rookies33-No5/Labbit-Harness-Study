"""Plan an ordered, two-principal object access check without sending requests."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import is_sensitive_name, mask_text, mask_url
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.urls import resolve_http_url
from base_harness.types import CompactionPolicy, ToolContext, ToolOutput, ToolSpec


def _family(url: str) -> tuple[str, str, str]:
    parts = urlsplit(url)
    segments = parts.path.split("/")[1:]
    for segment in segments:
        decoded = unquote(segment, errors="strict")
        if (
            not decoded
            or decoded in {".", ".."}
            or "/" in decoded
            or "%" in decoded
            or any(ord(char) < 32 or ord(char) == 127 for char in decoded)
        ):
            raise ValueError("ambiguous object path")
    return parts.scheme, parts.netloc, "/".join(segments[:-1])


def _query_fields(query: str) -> list[tuple[str, str]]:
    # Different parsers disagree on bare fields, semicolon separators and broken escapes.
    if ";" in query or re.search(r"%(?![0-9A-Fa-f]{2})", query):
        raise ValueError("ambiguous query syntax")
    fields = parse_qsl(query, keep_blank_values=True, strict_parsing=True, errors="strict")
    names = set()
    for name, value in fields:
        if not name.strip() or name in names or is_sensitive_name(name):
            raise ValueError("invalid query field")
        if any(ord(char) < 32 or ord(char) == 127 for char in name + value):
            raise ValueError("control character in query")
        names.add(name)
    return fields


def _distinct_object_urls(owner_url: str, requester_url: str) -> bool:
    owner, requester = urlsplit(owner_url), urlsplit(requester_url)
    if _family(owner_url) != _family(requester_url):
        return False
    left = _query_fields(owner.query)
    right = _query_fields(requester.query)
    if owner.path != requester.path:
        return unquote(owner.path) != unquote(requester.path) and owner.query == requester.query
    if [name for name, _ in left] != [name for name, _ in right]:
        return False
    differences = [i for i, (a, b) in enumerate(zip(left, right, strict=True)) if a[1] != b[1]]
    return len(differences) == 1 and all(left[i][1] and right[i][1] for i in differences)


def _check_body(text: str) -> None:
    def check_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        document = dict(pairs)
        if len(document) != len(pairs) or any(is_sensitive_name(key) for key in document):
            raise ValueError("ambiguous or sensitive JSON field")
        return document

    def reject_constant(value: str) -> None:
        raise ValueError("invalid JSON number")

    document = json.loads(text, object_pairs_hook=check_keys, parse_constant=reject_constant)
    # Check decoded strings as well as literal text, including escaped credential prefixes.
    decoded = json.dumps(document, ensure_ascii=False)
    if mask_text(decoded) != decoded or mask_text(text) != text:
        raise ValueError("sensitive JSON body")


def bola_plan_tool(auth_store: AuthContextStore) -> ToolSpec:
    """Return concrete common HTTP calls for one owner/requester comparison."""

    def plan(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        del context
        try:
            owner = args["owner_context_id"]
            requester = args["requester_context_id"]
            credential_relation = auth_store.credential_relation(owner, requester)
            if credential_relation == "same":
                raise ValueError("owner and requester credentials must be distinct")
            owner_origin = auth_store.metadata(owner)["origin"]
            requester_origin = auth_store.metadata(requester)["origin"]
            owner_url = resolve_http_url(args["owner_url"])
            own_url = resolve_http_url(args["requester_own_url"])
            if not owner_url or not own_url:
                raise ValueError("invalid object URL")
            if not _distinct_object_urls(owner_url, own_url):
                raise ValueError("objects must be distinct and in the same endpoint family")
            if owner_origin != requester_origin or (
                f"{urlsplit(owner_url).scheme}://{urlsplit(owner_url).netloc}" != owner_origin
            ):
                raise ValueError("object URLs must match both auth context origins")
            if args["operation"] not in {"read", "write"}:
                raise ValueError("unsupported operation")
            for url in (owner_url, own_url):
                parts = urlsplit(url)
                decoded = unquote(parts.path) + "?" + unquote_plus(parts.query)
                if mask_url(url) != url or mask_text(decoded) != decoded:
                    raise ValueError("object URLs contain sensitive values")
        except (AuthContextError, KeyError, TypeError, ValueError):
            return ToolOutput("Invalid context, object URL pair, or operation", is_error=True)

        def read(label: str, url: str, auth_id: str) -> dict[str, Any]:
            return {
                "label": label,
                "tool": "http_request",
                "arguments": {
                    "url": url,
                    "auth_context_id": auth_id,
                    "headers": {"Cache-Control": "no-cache"},
                },
            }

        steps = [
            read("owner_baseline", owner_url, owner),
            read("requester_own_baseline", own_url, requester),
        ]
        if args["operation"] == "read":
            steps.append(read("cross_user_read", owner_url, requester))
        else:
            method = args.get("write_method")
            body = args.get("test_body")
            restore = args.get("restore_body")
            if (
                method not in {"POST", "PUT", "PATCH"}
                or not isinstance(body, str)
                or not body
                or not isinstance(restore, str)
                or not restore
            ):
                return ToolOutput(
                    "write requires POST/PUT/PATCH and nonempty test/restore bodies",
                    is_error=True,
                )
            try:
                _check_body(body)
                _check_body(restore)
            except (ValueError, RecursionError):
                return ToolOutput("Invalid or sensitive JSON body", is_error=True)

            def write(label: str, auth_id: str, payload: str) -> dict[str, Any]:
                return {
                    "label": label,
                    "tool": "http_send",
                    "arguments": {
                        "url": owner_url,
                        "method": method,
                        "auth_context_id": auth_id,
                        "headers": {"Content-Type": "application/json"},
                        "body": payload,
                    },
                }

            steps.extend(
                [
                    write("cross_user_write", requester, body),
                    read("owner_followup", owner_url, owner),
                    write("restore_if_changed", owner, restore),
                    read("owner_restore_verification", owner_url, owner),
                ]
            )
        result = {
            "profile": "two-principal-object-access",
            "operation": args["operation"],
            "principal_attestation": "unverified",
            "credential_relation": credential_relation,
            "steps": steps,
            "instructions": (
                "Execute in order using the common HTTP tools. Record all transaction IDs. "
                "Each write requires its own Policy Guard approval. Only restore if state may "
                "have changed, then verify restoration. A plan is not proof of authorization "
                "or a vulnerability verdict."
            ),
        }
        return ToolOutput(json.dumps(result, ensure_ascii=False), synthetic=True)

    return ToolSpec(
        name="bola_plan",
        description=load_prompt("tools/bola_plan/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "operation": {"type": "string", "enum": ["read", "write"]},
                "owner_context_id": {"type": "string", "minLength": 1},
                "requester_context_id": {"type": "string", "minLength": 1},
                "owner_url": {"type": "string", "minLength": 1},
                "requester_own_url": {"type": "string", "minLength": 1},
                "write_method": {"type": "string", "enum": ["POST", "PUT", "PATCH"]},
                "test_body": {"type": "string"},
                "restore_body": {"type": "string"},
            },
            "required": [
                "operation",
                "owner_context_id",
                "requester_context_id",
                "owner_url",
                "requester_own_url",
            ],
            "additionalProperties": False,
        },
        handler=plan,
        url_params=("owner_url", "requester_own_url"),
        compaction=CompactionPolicy(
            mode="structured",
            preserve_paths=(
                "/profile",
                "/operation",
                "/credential_relation",
                "/steps/*/label",
                "/steps/*/tool",
                "/steps/*/arguments",
            ),
        ),
    )
