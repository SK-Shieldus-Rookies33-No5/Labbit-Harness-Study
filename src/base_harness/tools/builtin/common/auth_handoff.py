"""Verified, run-local account context handoff between workers."""

from __future__ import annotations

import json
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from base_harness.tools.auth import (
    AuthContextError,
    AuthContextStore,
    canonical_http_origin,
    public_auth_reason,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import CompactionPolicy, ToolContext, ToolOutput, ToolSpec

LEASE_EXPIRED_MESSAGE = (
    "Account context lease expired; call auth_context_handoff with action='revalidate' "
    "(not browser_login)"
)
AWAITING_PUBLICATION_MESSAGE = (
    "Account context is logged in but awaiting publication by its login worker; retry "
    "auth_context_handoff with action='acquire' shortly (not browser_login)"
)
NO_CONTEXT_MESSAGE = "No verified account context is available"
LEASE_FRESH_MESSAGE = (
    "Account context lease is still fresh and needs no revalidation; call "
    "auth_context_handoff with action='acquire'"
)
# Why acquire or revalidate found no usable context, by `AuthContextStore` account state.
# Each keeps the NO_CONTEXT_MESSAGE lead-in (the tool description's "no verified account
# context", after which browser_login may log in again) and names the account's actual
# state. Fixed text only: no account name, context ID, principal or credential.
_NO_CONTEXT_DETAIL = {
    "missing": (
        "no login or published context exists for this account_id on this origin; use the "
        "account label the planner listed or this tool returned, or log in with browser_login"
    ),
    "invalidated": (
        "the account context was invalidated; browser_login may log the account in again"
    ),
    "unpublished_expired": (
        "the account's login was never published in time; browser_login may log it in again"
    ),
    "revalidation_exhausted": (
        "the identity check retry limit was reached; browser_login may log the account in again"
    ),
}
# Host-authored publish refusals raised in this module; each is fixed text.
_PUBLIC_PUBLISH_REASONS = frozenset({
    "account binding no longer available",
    "invalid account or origin",
    "identity transaction is not in this worker",
    "identity response does not match context",
    "identity response was incomplete",
    "identity response has no timestamp zone",
    "identity response is stale",
    "ambiguous identity response",
    "identity principal mismatch",
    "unknown handoff action",
})


def _no_context(state: str) -> str:
    detail = _NO_CONTEXT_DETAIL.get(state)
    return f"{NO_CONTEXT_MESSAGE}: {detail}" if detail else NO_CONTEXT_MESSAGE


def _refusal(exc: Exception) -> str:
    """The worker-visible reason a handoff failed: a fixed host reason or none (BUG-15).

    A JSON or UUID parse error, a missing record field or any message not authored here
    is reduced to the plain NO_CONTEXT_MESSAGE, so response text, tokens or cookies quoted
    by an exception never reach the worker."""
    if isinstance(exc, json.JSONDecodeError):
        reason = "identity response is not JSON"
    elif (
        type(exc) in (ValueError, AuthContextError)
        and len(exc.args) == 1 and exc.args[0] in _PUBLIC_PUBLISH_REASONS
    ):
        reason = exc.args[0]
    elif isinstance(exc, AuthContextError):
        reason = public_auth_reason(exc)
    else:
        reason = ""
    return f"{NO_CONTEXT_MESSAGE}: {reason}" if reason else NO_CONTEXT_MESSAGE


def auth_context_handoff_tool(auth: AuthContextStore, traffic: TransactionStore) -> ToolSpec:
    """Publish an identity GET or acquire its short-lived, account-bound context."""

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        if args.get("action") == "publish":
            for field in (
                "auth_context_id", "origin", "account_id", "transaction_id", "identity_field"
            ):
                value = args.get(field)
                if not isinstance(value, str) or not value.strip():
                    message = (
                        "publish requires auth_context_id from browser_login or revalidate"
                        if field == "auth_context_id"
                        else f"publish requires nonblank {field}"
                    )
                    return ToolOutput(message, is_error=True)
        try:
            origin = canonical_http_origin(args.get("origin", ""))
        except AuthContextError:
            return ToolOutput("Invalid HTTP origin", is_error=True)
        proof_context_id = ""
        proof_id = ""
        try:
            run_id = traffic.cookie_run_id(context.run_id)
            account_id = args["account_id"]
            if args["origin"] != origin:
                return ToolOutput(
                    f"origin must be canonical with no trailing slash or path (use {origin!r})",
                    is_error=True,
                )
            if not account_id:
                raise ValueError("invalid account or origin")
            if args["action"] == "acquire":
                acquired, state = auth.acquire_account_or_state(run_id, origin, account_id)
                if acquired is not None:
                    context_id = acquired
                else:
                    actual_account = auth.describe_handoff_context_id(run_id, origin, account_id)
                    if actual_account:
                        return ToolOutput(
                            "account_id received an auth_context_id instead of a login account_id; "
                            f"bound account_id={actual_account!r}",
                            is_error=True,
                        )
                    # Name the next step from the state read with the acquire itself:
                    # browser_login refuses an account whose context still exists, so "no
                    # context" here must not read as "not logged in". An exhausted identity
                    # retry budget cannot revalidate, so it gets the plain refusal.
                    if state in {"needs_revalidate", "revalidation_pending"}:
                        return ToolOutput(LEASE_EXPIRED_MESSAGE, is_error=True)
                    if state in {"unpublished", "login_in_progress"}:
                        return ToolOutput(AWAITING_PUBLICATION_MESSAGE, is_error=True)
                    return ToolOutput(_no_context(state), is_error=True)
            elif args["action"] == "revalidate":
                candidate, state = auth.revalidation_candidate_or_state(
                    run_id, origin, account_id
                )
                if candidate is None:
                    actual_account = auth.describe_handoff_context_id(run_id, origin, account_id)
                    if actual_account:
                        return ToolOutput(
                            "account_id received an auth_context_id instead of a login account_id; "
                            f"bound account_id={actual_account!r}",
                            is_error=True,
                        )
                    # Same state vocabulary as acquire: a fresh lease is acquired, a login
                    # still awaiting publication is waited for, the rest have no context.
                    if state == "lease_fresh":
                        return ToolOutput(LEASE_FRESH_MESSAGE, is_error=True)
                    if state in {"unpublished", "login_in_progress"}:
                        return ToolOutput(AWAITING_PUBLICATION_MESSAGE, is_error=True)
                    return ToolOutput(_no_context(state), is_error=True)
                context_id = candidate
            elif args["action"] == "publish":
                context_id = args["auth_context_id"]
                actual_account = auth.describe_handoff_context_id(
                    run_id, origin, context_id, unless_bound_to=account_id,
                )
                if actual_account:
                    return ToolOutput(
                        "account_id does not match this auth_context_id; "
                        f"bound account_id={actual_account!r}",
                        is_error=True,
                    )
                proof_context_id = context_id
                proof_id = f"{context.run_id}:{args['transaction_id']}"
                record = traffic.get(context.run_id, args["transaction_id"])
                if record is None:
                    raise ValueError("identity transaction is not in this worker")
                request = record["request"]
                response = record["response"]
                if (
                    request.get("method") != "GET"
                    or request.get("auth_context_id") != context_id
                    or canonical_http_origin(request["url"]) != origin
                    or auth.identity_field(context_id, request["url"]) != args["identity_field"]
                    or not isinstance(response, dict)
                    or response.get("status") != 200
                ):
                    raise ValueError("identity response does not match context")
                body = response.get("body", {})
                if body.get("state") != "captured" or body.get("truncated"):
                    raise ValueError("identity response was incomplete")
                captured_at = datetime.fromisoformat(record["execution"]["sent_at"])
                if captured_at.tzinfo is None:
                    raise ValueError("identity response has no timestamp zone")
                age = datetime.now(UTC) - captured_at
                if not timedelta(0) <= age <= timedelta(minutes=1):
                    raise ValueError("identity response is stale")

                def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                    result = dict(pairs)
                    if len(result) != len(pairs):
                        raise ValueError("ambiguous identity response")
                    return result

                identity = json.loads(body["text"], object_pairs_hook=unique_pairs)
                principal_id = identity.get("id") if isinstance(identity, dict) else None
                try:
                    canonical_principal = str(UUID(principal_id))
                except (TypeError, ValueError, AttributeError):
                    canonical_principal = ""
                if not isinstance(principal_id, str) or canonical_principal != principal_id:
                    raise ValueError("identity principal mismatch")
                auth.verify_account(
                    run_id,
                    origin,
                    account_id,
                    context_id,
                    principal_id=principal_id,
                    proof_id=proof_id,
                )
            else:
                raise ValueError("unknown handoff action")
            display = auth.describe_handoff_context_id(run_id, origin, context_id)
            if display is None:
                raise AuthContextError("account binding no longer available")
            return ToolOutput(json.dumps({"auth_context_id": context_id, "account_id": display}))
        except (AuthContextError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            if proof_context_id and proof_id:
                with suppress(AuthContextError):
                    auth.finish_identity_attempt(proof_context_id, proof_id, complete=False)
            return ToolOutput(_refusal(exc), is_error=True)

    return ToolSpec(
        name="auth_context_handoff",
        description=(
            "Share an account's run-local auth context across workers without repeating a login. "
            "After browser_login, GET the observed exact /api/users/me endpoint using "
            "the returned auth_context_id, then publish its complete response transaction_id with "
            "that same auth_context_id, identity_field=id, origin, "
            "and the submitted account_id. The top-level UUID id may differ from the login "
            "alias. Publication records the token's observed principal for reuse; it does "
            "not prove the alias-to-UUID mapping or trusted BOLA ownership. The UUID must "
            "remain stable and distinct accounts cannot share one UUID. "
            "Later workers acquire by origin and that account_id, or the account label this "
            "tool returned or the planner listed for the account. "
            "When acquire reports the lease expired (after five minutes), "
            "use revalidate to obtain the old context for another identity GET and publish its "
            "new transaction; do not log in again while revalidate can still succeed. When "
            "acquire reports the context is awaiting publication, another worker just logged "
            "in: retry acquire shortly instead of logging in. A 401 on "
            "the identity GET invalidates the context. Only when the context is invalidated, "
            "or acquire reports no verified account context, "
            "browser_login may log the account in again within the run's bounded refresh "
            "budget. No token, cookie, or password is returned."
        ),
        parameters={
            "type": "object",
            "properties": {
                "action": {"enum": ["publish", "acquire", "revalidate"]},
                "origin": {"type": "string", "pattern": "\\S"},
                "account_id": {"type": "string", "pattern": "\\S"},
                "auth_context_id": {"type": "string", "pattern": "\\S"},
                "transaction_id": {"type": "string", "pattern": "\\S"},
                "identity_field": {"type": "string", "pattern": "\\S"},
            },
            "required": ["action", "origin", "account_id"],
            "if": {"properties": {"action": {"const": "publish"}}},
            "then": {
                "required": ["auth_context_id", "transaction_id", "identity_field"],
            },
            "additionalProperties": False,
        },
        handler=handler,
        compaction=CompactionPolicy(mode="pinned"),
    )
