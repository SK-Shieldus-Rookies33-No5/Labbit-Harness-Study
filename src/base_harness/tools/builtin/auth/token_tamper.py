"""`auth_token_tamper_verify`: host-controlled JWT / session cookie tamper verifier (ENH-09).

docs/engineering/coverage-unlock-rfc.md section 3. One call replays one recorded GET of this
worker, under its own account context, in at most four host-built credential variants (owner
carrier alone, no credential, the tampered carrier, and for a peer claim swap on the identity
endpoint the peer's own carrier) plus one post-call identity GET of the owner context, and
grades the outcome deterministically (section 3.4).

Trust boundary (section 3.5): the credential never leaves `AuthContextStore`. This module only
names a `CredentialVariant`; the store builds the headers inside its own boundary, registers
every forged value in the run's secret index before the send (sign-off note 1) and never changes
the stored context. Every request goes through `HostGetSender.get`, so it passes exactly the
gates of the worker's own `http_request` GET (scope, grant, budget, proxy). Output, finding and
manifest carry statuses, booleans, body SHA-256 values, the JWT `alg` and the claim name only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from email.message import Message
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from base_harness.redaction import mask_known_secrets
from base_harness.supersession import REJECTED_SUBJECT, record_secrets, verifier_subject
from base_harness.tools.auth import (
    VARIANT_NOT_ISOLATED,
    AuthContextError,
    AuthContextStore,
    CredentialVariant,
    canonical_http_origin,
)
from base_harness.tools.builtin.common.auth_handoff import HostGetSender
from base_harness.tools.builtin.oracle.adapter import artifact_directory
from base_harness.tools.transactions import TransactionStore
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict
from base_harness.worker_profiles import AUTH_TOKEN_TAMPER_TOOL

# Section 3.1 preset default and ceiling of tampered requests per declared account.
MAX_TAMPERED_REQUESTS_PER_ACCOUNT = 12
MANIFEST_SCHEMA = "auth-token-tamper-manifest-1"

MUTATIONS = (
    "jwt_alg_none", "jwt_sig_strip", "jwt_sig_corrupt", "jwt_claim_swap", "cookie_value_corrupt",
)
# The report check each mutation decides (HOST_VERIFIER_TOOLS binding; report contracts).
CHECK_OF_MUTATION = {
    "jwt_alg_none": "jwt_signature_validation",
    "jwt_sig_strip": "jwt_signature_validation",
    "jwt_sig_corrupt": "jwt_signature_validation",
    "jwt_claim_swap": "jwt_claim_integrity",
    "cookie_value_corrupt": "session_cookie_integrity",
}

# Refusals: nothing was sent (R7, T1). Fixed tokens, a compatibility contract.
ARGUMENTS_INVALID = "ARGUMENTS_INVALID"
CLAIM_ARGUMENT_INVALID = "CLAIM_ARGUMENT_INVALID"
BASELINE_NOT_ELIGIBLE = "BASELINE_NOT_ELIGIBLE"
CONTEXT_NOT_ELIGIBLE = "CONTEXT_NOT_ELIGIBLE"
PEER_NOT_ELIGIBLE = "PEER_NOT_ELIGIBLE"
ACCOUNT_CLOSED = "ACCOUNT_CLOSED"
TAMPER_BUDGET_EXHAUSTED = "TAMPER_BUDGET_EXHAUSTED"
TAMPER_NOT_ISOLATED = VARIANT_NOT_ISOLATED
REFUSAL_TEXT = {
    ARGUMENTS_INVALID: "baseline_call_id and a known mutation are required",
    CLAIM_ARGUMENT_INVALID: "claim is required for, and only for, jwt_claim_swap",
    BASELINE_NOT_ELIGIBLE: (
        "baseline_call_id must name a GET this worker recorded directly with an "
        "auth_context_id and a response"
    ),
    CONTEXT_NOT_ELIGIBLE: (
        "the baseline's auth context is not a bound context of a declared tamper account "
        "(operator contexts are never tampered)"
    ),
    PEER_NOT_ELIGIBLE: (
        "claim value_from account: must name another declared tamper account with a bound "
        "context on the same origin"
    ),
    ACCOUNT_CLOSED: "this account is closed to tamper calls after a disturbed session",
    TAMPER_BUDGET_EXHAUSTED: "the tampered request budget of this account is spent",
    TAMPER_NOT_ISOLATED: "the credential carrier cannot be isolated for this context",
}

# Verdict reason codes (section 3.4 and the 3.3 preconditions). A compatibility contract.
TAMPERED_CREDENTIAL_ACCEPTED = "TAMPERED_CREDENTIAL_ACCEPTED"
CLAIM_TAMPER_IDENTITY_CHANGED = "CLAIM_TAMPER_IDENTITY_CHANGED"
TAMPERED_CREDENTIAL_REJECTED = "TAMPERED_CREDENTIAL_REJECTED"
OWNER_CONTROL_FAILED = "OWNER_CONTROL_FAILED"
NOT_AUTH_GATED = "NOT_AUTH_GATED"
CONTROLS_NOT_DISCRIMINATING = "CONTROLS_NOT_DISCRIMINATING"
IDENTITY_NOT_HOST_VERIFIED = "IDENTITY_NOT_HOST_VERIFIED"
TAMPER_OUTCOME_UNCLASSIFIED = "TAMPER_OUTCOME_UNCLASSIFIED"
SESSION_DISTURBED = "SESSION_DISTURBED"
ARTIFACT_UNAVAILABLE = "ARTIFACT_UNAVAILABLE"

_RATIONALE = {
    TAMPERED_CREDENTIAL_ACCEPTED: (
        "The tampered credential, sent alone, got the owner's status and the owner's response "
        "(same body digest, or the owner's host-verified identity)."
    ),
    CLAIM_TAMPER_IDENTITY_CHANGED: (
        "The token with a swapped claim and its original signature was answered as the peer "
        "account's host-verified identity."
    ),
    TAMPERED_CREDENTIAL_REJECTED: (
        "The tampered credential got the same rejection as a request with no credential."
    ),
    OWNER_CONTROL_FAILED: (
        "The owner control (the real carrier alone) did not return a complete 2xx response, "
        "so a tampered result cannot be compared."
    ),
    NOT_AUTH_GATED: "The request without any credential was answered like the owner's.",
    CONTROLS_NOT_DISCRIMINATING: (
        "The request without any credential was not answered with 401, 403 or a same-origin "
        "redirect, so a rejection cannot be recognized."
    ),
    IDENTITY_NOT_HOST_VERIFIED: (
        "A verdict needs the host-verified identity witness, which this context or its peer "
        "does not have on this URL."
    ),
    TAMPER_OUTCOME_UNCLASSIFIED: (
        "The tampered response matched neither the owner nor the unauthenticated control."
    ),
    SESSION_DISTURBED: (
        "The owner's identity GET after the tampered request failed; the account takes no "
        "further tamper calls in this run."
    ),
    ARTIFACT_UNAVAILABLE: "The verifier artifact manifest could not be written.",
    "TOKEN_NOT_JWT": "The context's bearer credential is not a strictly decodable signed JWT.",
    "CLAIM_NOT_PRESENT": "The named claim is not present in the token (or the peer's token).",
    "MUTATION_NOT_EFFECTIVE": "The mutation would not change the decoded credential bytes.",
    "CARRIER_NOT_PRESENT": "The context holds no session-like cookie for this URL.",
}
_TITLE = {
    "jwt_signature_validation": "JWT signature not validated",
    "jwt_claim_integrity": "JWT claim tampering accepted",
    "session_cookie_integrity": "Tampered session cookie accepted",
}
_REMEDIATION = {
    "jwt_signature_validation": (
        "Verify every JWT signature with a fixed algorithm allow-list; reject alg=none and "
        "unsigned or mis-signed tokens."
    ),
    "jwt_claim_integrity": (
        "Verify the signature over header and payload before reading any claim."
    ),
    "session_cookie_integrity": (
        "Use opaque, server-side or integrity-protected session cookies and reject altered "
        "values."
    ),
}


@dataclass(frozen=True, slots=True)
class AuthTokenTamperSettings:
    """`$.private_tools.auth_token_tamper_verify` as validated by run_plan.

    `accounts`: the declared test accounts (login credential ids) whose contexts may be
    tampered; an `operator_static` context is never one of them (R7)."""

    accounts: tuple[str, ...]
    max_tampered_requests_per_account: int = MAX_TAMPERED_REQUESTS_PER_ACCOUNT

    def __post_init__(self) -> None:
        if (
            not self.accounts
            or len(set(self.accounts)) != len(self.accounts)
            or not all(isinstance(item, str) and item.strip() for item in self.accounts)
        ):
            raise ValueError("accounts must be unique, nonblank account ids")
        cap = self.max_tampered_requests_per_account
        if (
            isinstance(cap, bool) or not isinstance(cap, int)
            or not 1 <= cap <= MAX_TAMPERED_REQUESTS_PER_ACCOUNT
        ):
            raise ValueError(
                "max_tampered_requests_per_account must be an integer in "
                f"1..{MAX_TAMPERED_REQUESTS_PER_ACCOUNT}"
            )

    def to_json(self) -> dict[str, Any]:
        return {
            "accounts": list(self.accounts),
            "max_tampered_requests_per_account": self.max_tampered_requests_per_account,
        }


# --------------------------------------------------------------------------- grading


@dataclass(frozen=True, slots=True)
class Observation:
    """What the host reads from one replay: no header, body or credential value."""

    status: int | None = None
    complete: bool = False
    body_sha256: str = ""
    identity: str = field(default="", repr=False)
    location_same_origin: bool = False

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status <= 299 and self.complete

    @property
    def rejected(self) -> bool:
        """401/403, or a redirect to the same origin (a login page)."""
        status = self.status
        return status in {401, 403} or (
            status is not None and 300 <= status <= 399 and self.location_same_origin
        )


@dataclass(frozen=True, slots=True)
class Grading:
    """The deterministic inputs of section 3.4. `owner_ref` / `peer_ref` are the host-verified
    principals (T3), empty when unknown; `identity_url` is `is_identity_url` of the baseline;
    `peer_swap` is a claim swap with `account:`."""

    owner: Observation
    unauth: Observation
    tampered: Observation | None = None
    peer: Observation | None = None
    identity_url: bool = False
    owner_ref: str = field(default="", repr=False)
    peer_ref: str = field(default="", repr=False)
    peer_swap: bool = False


def controls_reason(grading: Grading) -> str:
    """The failed control (section 3.4), or "" when owner and unauth discriminate."""
    owner, unauth = grading.owner, grading.unauth
    if not owner.ok:
        return OWNER_CONTROL_FAILED
    if unauth.status is None:
        return TAMPER_OUTCOME_UNCLASSIFIED
    if unauth.status == owner.status:
        return NOT_AUTH_GATED
    if not unauth.rejected:
        return CONTROLS_NOT_DISCRIMINATING
    return ""


def _owner_witness(grading: Grading) -> bool:
    """T3 for the owner: identity URL, a host-verified principal, and the owner control
    resolved to it."""
    return (
        grading.identity_url and bool(grading.owner_ref)
        and grading.owner.identity == grading.owner_ref
    )


def _peer_witness(grading: Grading) -> bool:
    """T3 for a peer swap: both principals known and distinct, and each control resolved to its
    own reference."""
    peer = grading.peer
    return (
        _owner_witness(grading) and bool(grading.peer_ref)
        and grading.peer_ref != grading.owner_ref
        and peer is not None and peer.ok and peer.identity == grading.peer_ref
    )


def grade(grading: Grading) -> tuple[Verdict, str]:
    """Section 3.4: (verdict, reason code). FAIL only on a positive, complete witness the run
    could not have produced; anything not classified is REVIEW."""
    failed = controls_reason(grading)
    if failed:
        return Verdict.REVIEW, failed
    owner, unauth, tampered = grading.owner, grading.unauth, grading.tampered
    if tampered is None or tampered.status is None or not tampered.complete:
        return Verdict.REVIEW, TAMPER_OUTCOME_UNCLASSIFIED
    if grading.peer_swap and grading.identity_url and tampered.ok:
        if not _peer_witness(grading):
            return Verdict.REVIEW, IDENTITY_NOT_HOST_VERIFIED
        if tampered.identity == grading.peer_ref:
            return Verdict.FAIL, CLAIM_TAMPER_IDENTITY_CHANGED
    if tampered.status == owner.status:
        if tampered.body_sha256 and tampered.body_sha256 == owner.body_sha256:
            return Verdict.FAIL, TAMPERED_CREDENTIAL_ACCEPTED
        if grading.identity_url:
            if not _owner_witness(grading):
                return Verdict.REVIEW, IDENTITY_NOT_HOST_VERIFIED
            if tampered.identity == grading.owner_ref:
                return Verdict.FAIL, TAMPERED_CREDENTIAL_ACCEPTED
    if tampered.status == unauth.status and tampered.rejected:
        return Verdict.PASS, TAMPERED_CREDENTIAL_REJECTED
    return Verdict.REVIEW, TAMPER_OUTCOME_UNCLASSIFIED


# --------------------------------------------------------------------------- records


def _header(record_part: Mapping[str, Any], name: str) -> str:
    for item in record_part.get("headers") or ():
        if isinstance(item, Mapping) and str(item.get("name", "")).lower() == name:
            return str(item.get("value", ""))
    return ""


def _identity(text: str, field_name: str) -> str:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate key")
        return result

    try:
        document = json.loads(text, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        return ""
    value = document.get(field_name) if isinstance(document, dict) else None
    return value if isinstance(value, str) else ""


def _body_digest(response: Mapping[str, Any], body: Mapping[str, Any]) -> str:
    raw = body.get("raw_bytes")
    if isinstance(raw, bytes):
        return hashlib.sha256(raw).hexdigest()
    digest = body.get("sha256")
    if isinstance(digest, str) and re.fullmatch(r"[0-9a-fA-F]{64}", digest):
        return digest.lower()
    # Older captures carry only decoded text. Re-encoding is byte-exact only
    # for a lossless UTF-8 capture.
    text = body.get("text")
    if not isinstance(text, str) or "\ufffd" in text:
        return ""
    content_types = [
        str(item.get("value", "")) for item in response.get("headers") or ()
        if isinstance(item, Mapping) and str(item.get("name", "")).lower() == "content-type"
    ]
    if len(content_types) > 1:
        return ""
    content_type = Message()
    content_type["Content-Type"] = next(iter(content_types), "")
    if content_type.get_content_charset() not in (None, "utf-8", "utf8"):
        return ""
    encoded = text.encode("utf-8")
    if body.get("bytes", len(encoded)) != len(encoded):
        return ""
    return hashlib.sha256(encoded).hexdigest()


def observe(record: Mapping[str, Any] | None, url: str, identity_field: str = "") -> Observation:
    """The host's reading of one stored replay (raw record, never shown)."""
    if not isinstance(record, Mapping):
        return Observation()
    response, execution = record.get("response"), record.get("execution")
    status = response.get("status") if isinstance(response, Mapping) else None
    if (
        not isinstance(response, Mapping) or type(status) is not int
        or not isinstance(execution, Mapping) or execution.get("error") is not None
        or execution.get("timeout")
    ):
        return Observation()
    body = response.get("body")
    text = body.get("text") if isinstance(body, Mapping) else None
    complete = (
        isinstance(body, Mapping) and body.get("state") == "captured"
        and not body.get("truncated")
    )
    digest = _body_digest(response, body) if complete else ""
    complete = complete and bool(digest)
    location = _header(response, "location")
    try:
        same_origin = bool(location) and (
            canonical_http_origin(urljoin(url, location)) == canonical_http_origin(url)
        )
    except (AuthContextError, ValueError):
        same_origin = False
    identity = (
        _identity(text, identity_field)
        if complete and identity_field and isinstance(text, str) and "\ufffd" not in text else ""
    )
    return Observation(status, complete, digest, identity, same_origin)


def _eligible_baseline(record: Any, call_id: str, worker_run_id: str) -> bool:
    """R7: a GET this worker recorded directly under its own call ID, with a context of its own
    (not a variant replay, not a host sub-request of another call) and a real response."""
    if not isinstance(record, Mapping) or record.get("synthetic"):
        return False
    request, response = record.get("request"), record.get("response")
    execution = record.get("execution")
    return (
        record.get("transaction_id") == call_id
        and record.get("run_id") == worker_run_id
        and "producer_call_id" not in record
        and isinstance(request, Mapping) and request.get("method") == "GET"
        and isinstance(request.get("auth_context_id"), str)
        and "credential_variant" not in request
        and isinstance(request.get("url"), str)
        and isinstance(response, Mapping) and type(response.get("status")) is int
        and isinstance(execution, Mapping) and execution.get("error") is None
    )


def _route(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def _refused(code: str, **extra: Any) -> ToolOutput:
    payload = {"refused": code, "detail": REFUSAL_TEXT[code], "sent": 0}
    return ToolOutput(json.dumps(payload, sort_keys=True), is_error=True, **extra)


# --------------------------------------------------------------------------- the tool


@dataclass
class _Ledger:
    """Per (engine run, account): tampered requests spent and whether the account is closed."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    spent: dict[tuple[str, str], int] = field(default_factory=dict)
    closed: set[tuple[str, str]] = field(default_factory=set)


@dataclass
class _Call:
    context: ToolContext
    url: str
    mutation: str
    carrier: str
    claim_name: str
    baseline_id: str
    sent: list[tuple[str, str]] = field(default_factory=list)  # (role, transaction id)
    approval_ref: str = ""
    approval_remaining: int | None = None


def auth_token_tamper_verify_tool(
    store: TransactionStore,
    auth_store: AuthContextStore,
    sender: HostGetSender,
    *,
    settings: AuthTokenTamperSettings,
    artifact_root: Path,
) -> ToolSpec:
    """The ENH-09 host verifier over this run's stores and its `http_request` sending seam.

    Every replay goes through `sender.get(..., credential_variant=...)` (R1), so forged
    values are registered by `AuthContextStore.inject_variant` before the send (R2) and the
    stored context is never touched (R3). `artifact_root` holds each call's manifest. Building
    the tool declares `settings.accounts` as the store's only tamper accounts."""
    auth_store.allow_credential_variants(settings.accounts)
    declared = frozenset(settings.accounts)
    cap = settings.max_tampered_requests_per_account
    ledger = _Ledger()

    def run_key(context: ToolContext, account: str) -> tuple[str, str]:
        binding = store.get_worker_binding(context.run_id)
        return (binding[0] if binding is not None else context.run_id, account)

    def send(
        call: _Call, role: str, context_id: str, variant: CredentialVariant, url: str = "",
    ) -> dict[str, Any] | ToolOutput:
        transaction_id = f"{call.context.call_id}.{role}"
        outcome = sender.get(
            url or call.url, call.context, transaction_id=transaction_id,
            auth_context_id=context_id, credential_variant=variant,
        )
        if outcome.approval_ref:
            call.approval_ref = outcome.approval_ref
            call.approval_remaining = outcome.approval_remaining
        if outcome.record is None:
            return ToolOutput(
                json.dumps({"refused": "HOST_GET_REFUSED", "detail": outcome.refusal,
                            "sent": len(call.sent)}, sort_keys=True),
                is_error=True, policy_blocked=outcome.policy_blocked,
                approval_ref=call.approval_ref, approval_remaining=call.approval_remaining,
            )
        call.sent.append((role, transaction_id))
        return outcome.record

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        baseline_id = arguments.get("baseline_call_id")
        mutation = arguments.get("mutation")
        claim = arguments.get("claim")
        if (
            not isinstance(baseline_id, str) or not baseline_id.strip()
            or mutation not in MUTATIONS
        ):
            return _refused(ARGUMENTS_INVALID)
        if (mutation == "jwt_claim_swap") != isinstance(claim, Mapping) or (
            isinstance(claim, Mapping) and not (
                isinstance(claim.get("name"), str) and claim["name"].strip()
                and isinstance(claim.get("value_from"), str)
                and claim["value_from"].partition(":")[0] in {"account", "literal"}
                and claim["value_from"].partition(":")[2].strip()
            )
        ):
            return _refused(CLAIM_ARGUMENT_INVALID)
        baseline = store.get(context.run_id, baseline_id)
        if not _eligible_baseline(baseline, baseline_id, context.run_id):
            return _refused(BASELINE_NOT_ELIGIBLE)
        assert isinstance(baseline, Mapping)
        url = baseline["request"]["url"]
        context_id = baseline["request"]["auth_context_id"]
        account = auth_store.credential_variant_account(context_id)
        if not account or account not in declared:
            return _refused(CONTEXT_NOT_ELIGIBLE)
        peer_id = ""
        claim_name = claim_from = ""
        if isinstance(claim, Mapping):
            claim_name, claim_from = claim["name"], claim["value_from"]
            source, _, peer_account = claim_from.partition(":")
            if source == "account":
                peer_id = (
                    auth_store.credential_variant_peer(context_id, peer_account)
                    if peer_account in declared else ""
                )
                if not peer_id:
                    return _refused(PEER_NOT_ELIGIBLE)
        key = run_key(context, account)
        with ledger.lock:
            if key in ledger.closed:
                return _refused(ACCOUNT_CLOSED)
            if ledger.spent.get(key, 0) >= cap:
                return _refused(TAMPER_BUDGET_EXHAUSTED)
        carrier = "cookie" if mutation == "cookie_value_corrupt" else "bearer"
        call = _Call(context, url, mutation, carrier, claim_name, baseline_id)
        tampered_variant = CredentialVariant(
            carrier, "tampered", mutation, claim=claim_name, claim_value_from=claim_from,
        )
        owner_variant = CredentialVariant(carrier, "owner")
        try:
            facts = auth_store.credential_variant_facts(context_id, url, tampered_variant)
            owner_facts = auth_store.credential_variant_facts(context_id, url, owner_variant)
        except AuthContextError:
            return _refused(CONTEXT_NOT_ELIGIBLE)
        if TAMPER_NOT_ISOLATED in (facts.reason, owner_facts.reason):
            return _refused(TAMPER_NOT_ISOLATED)
        alg = (facts.alg_before, facts.alg_after) if carrier == "bearer" else ("", "")
        if facts.reason or owner_facts.reason:
            return conclude(call, Verdict.REVIEW, facts.reason or owner_facts.reason,
                            Grading(Observation(), Observation()), alg, session="not_sent")

        identity_url = auth_store.is_identity_url(context_id, url)
        field_name = auth_store.identity_field(context_id, url) if identity_url else ""
        owner_record = send(call, "owner", context_id, owner_variant)
        if isinstance(owner_record, ToolOutput):
            return owner_record
        unauth_record = send(call, "unauth", context_id, CredentialVariant(carrier, "absent"))
        if isinstance(unauth_record, ToolOutput):
            return unauth_record
        grading = Grading(
            observe(owner_record, url, field_name), observe(unauth_record, url, field_name),
            identity_url=identity_url,
            owner_ref=auth_store.host_verified_principal(context_id) if identity_url else "",
            peer_swap=bool(peer_id),
        )
        failed = controls_reason(grading)
        if failed:
            return conclude(call, Verdict.REVIEW, failed, grading, alg, session="not_sent")
        if peer_id and identity_url:
            peer_record = send(call, "peer", peer_id, CredentialVariant("bearer", "owner"))
            if isinstance(peer_record, ToolOutput):
                return peer_record
            grading = Grading(
                grading.owner, grading.unauth, None, observe(peer_record, url, field_name),
                identity_url, grading.owner_ref, auth_store.host_verified_principal(peer_id),
                True,
            )
        with ledger.lock:
            if key in ledger.closed or ledger.spent.get(key, 0) >= cap:
                return _refused(TAMPER_BUDGET_EXHAUSTED)
            ledger.spent[key] = ledger.spent.get(key, 0) + 1
        tampered_record = send(call, "tampered", context_id, tampered_variant)
        if isinstance(tampered_record, ToolOutput):
            return tampered_record
        grading = Grading(
            grading.owner, grading.unauth, observe(tampered_record, url, field_name),
            grading.peer, grading.identity_url, grading.owner_ref, grading.peer_ref,
            grading.peer_swap,
        )
        verdict, reason = grade(grading)
        session = session_check(call, context_id)
        if session == "disturbed":
            with ledger.lock:
                ledger.closed.add(key)
            verdict, reason = Verdict.REVIEW, SESSION_DISTURBED
        return conclude(call, verdict, reason, grading, alg, session=session)

    def session_check(call: _Call, context_id: str) -> str:
        """The post-call identity GET of the owner context (carrier only): "ok", "disturbed",
        or "not_checked" when a gate refused it (nothing was sent)."""
        identity_url = auth_store.identity_url(context_id)
        record = send(
            call, "session", context_id, CredentialVariant(call.carrier, "owner"), identity_url,
        )
        if isinstance(record, ToolOutput):
            return "not_checked"
        observed = observe(record, identity_url, auth_store.identity_field(
            context_id, identity_url))
        reference = auth_store.host_verified_principal(context_id)
        if not observed.ok or (reference and observed.identity != reference):
            return "disturbed"
        return "ok"

    def conclude(
        call: _Call, verdict: Verdict, reason: str, grading: Grading, alg: tuple[str, str],
        *, session: str,
    ) -> ToolOutput:
        context = call.context
        check = CHECK_OF_MUTATION[call.mutation]
        records = {
            transaction_id: store.get(context.run_id, transaction_id)
            for _, transaction_id in call.sent
        }
        secrets = record_secrets([r for r in records.values() if isinstance(r, Mapping)])
        masked_secrets = tuple(secrets or ())
        public = store.record(context.run_id, call.baseline_id)
        public_url = (
            public["request"]["url"] if isinstance(public, Mapping) else call.url
        )
        target = mask_known_secrets(_route(public_url), masked_secrets)
        tampered = grading.tampered
        summary: dict[str, Any] = {
            "check": check,
            "verdict": verdict.value,
            "reason_code": reason,
            "mutation": call.mutation,
            "carrier": call.carrier,
            "statuses": {
                "owner": grading.owner.status,
                "unauth": grading.unauth.status,
                "tampered": tampered.status if tampered else None,
                "peer": grading.peer.status if grading.peer else None,
            },
            "body_equal_owner": (
                tampered.body_sha256 == grading.owner.body_sha256
                if tampered and tampered.complete and grading.owner.complete else None
            ),
            "identity_equal_owner": (
                tampered.identity == grading.owner_ref
                if tampered and _owner_witness(grading) else None
            ),
            "identity_equal_peer": (
                tampered.identity == grading.peer_ref
                if tampered and grading.peer_swap and _peer_witness(grading) else None
            ),
            "session_check": session,
            "evidence_call_ids": [transaction_id for _, transaction_id in call.sent],
        }
        if call.carrier == "bearer":
            summary["jwt_alg"] = {"before": alg[0], "after": alg[1]}
        if call.sent and call.mutation == "jwt_claim_swap" and call.claim_name in {"sub", "role"}:
            summary["claim_name"] = mask_known_secrets(call.claim_name, masked_secrets)
        roles = dict((transaction_id, role) for role, transaction_id in call.sent)
        manifest = {
            "schema_version": MANIFEST_SCHEMA,
            "run_id": (store.get_worker_binding(context.run_id) or ("",))[0],
            "worker_run_id": context.run_id,
            "call_id": context.call_id,
            **summary,
            "transactions": [
                {
                    "transaction_id": transaction_id,
                    "role": roles[transaction_id],
                    "status": observe(record, call.url).status,
                    "response_body_sha256": observe(record, call.url).body_sha256,
                }
                for transaction_id, record in records.items()
            ],
        }
        digest = ""
        try:
            directory = artifact_directory(artifact_root, context.run_id, context.call_id)
            directory.mkdir(parents=True, exist_ok=True)
            data = json.dumps(
                manifest, ensure_ascii=False, indent=2, sort_keys=True,
            ).encode("utf-8")
            temporary = directory / f".manifest.json.{os.getpid()}.tmp"
            temporary.write_bytes(data)
            os.replace(temporary, directory / "manifest.json")
            digest = hashlib.sha256(data).hexdigest()
        except (OSError, ValueError):
            if verdict is not Verdict.REVIEW:
                verdict, reason = Verdict.REVIEW, ARTIFACT_UNAVAILABLE
                summary.update(verdict=verdict.value, reason_code=reason)
        evidence_roles = (
            ("owner", "tampered") if verdict is not Verdict.REVIEW
            else tuple(role for role, _ in call.sent)
        )
        notes = {
            "owner": "owner control: the real carrier alone",
            "unauth": "control without any credential",
            "peer": "peer account control: its own carrier alone",
            "tampered": "tampered carrier alone",
            "session": "post-call identity GET of the owner context",
        }
        evidence = tuple(
            EvidenceRef(call_id=transaction_id, note=notes[role])
            for role, transaction_id in call.sent
            if role in evidence_roles
            and isinstance(records.get(transaction_id), Mapping)
            and observe(records[transaction_id], call.url).status is not None
        )
        failed = verdict is Verdict.FAIL
        finding = Finding(
            check=check,
            verdict=verdict,
            title=f"{_TITLE[check]}: GET {urlsplit(target).path or '/'} ({call.mutation})",
            target=target,
            rationale=f"{_RATIONALE[reason]} Statuses: " + ", ".join(
                f"{role}={status}" for role, status in summary["statuses"].items()
                if status is not None
            ) + ".",
            evidence=evidence,
            remediation=_REMEDIATION[check] if failed else "",
            reason_code=reason,
            missing_evidence=(
                ("A classified tampered response with discriminating controls.",)
                if verdict is Verdict.REVIEW else ()
            ),
            limitations=(
                "Scoped to this one GET, this account context and this mutation.",
            ),
            confirmed_impact=(
                "A credential the server should reject authenticated this request."
                if failed else ""
            ),
        )
        subject = (
            verifier_subject(target, (), authenticated=True, secrets=masked_secrets)
            if secrets is not None else REJECTED_SUBJECT
        )
        return ToolOutput(
            json.dumps(summary, sort_keys=True),
            findings=(finding,),
            verifier_artifact_sha256=digest,
            approval_ref=call.approval_ref,
            approval_remaining=call.approval_remaining,
            verifier_subject=subject,
        )

    return ToolSpec(
        name=AUTH_TOKEN_TAMPER_TOOL,
        description=(
            "Host-side credential tampering check of one GET you recorded with an "
            "auth_context_id (http_request or verifier_baseline with account_id). Pass its "
            "baseline_call_id and one mutation: jwt_alg_none, jwt_sig_strip, jwt_sig_corrupt, "
            "jwt_claim_swap (with claim {name, value_from: 'account:<declared account>' or "
            "'literal:<value>'}) or cookie_value_corrupt. The host replays the same GET with "
            "the owner's credential alone, with none, and with the tampered credential, and "
            "returns a deterministic FAIL/PASS/REVIEW finding with statuses and booleans; no "
            "token or cookie value is ever shown. Use the identity endpoint (/api/users/me) "
            "as the baseline: on other URLs only an identical response body counts, so a "
            "dynamic body yields REVIEW. Only declared test accounts can be tampered, a "
            "bounded number of times each."
        ),
        parameters={
            "type": "object",
            "properties": {
                "baseline_call_id": {"type": "string", "pattern": "\\S"},
                "mutation": {"enum": list(MUTATIONS)},
                "claim": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string", "pattern": "\\S"},
                        "value_from": {"type": "string", "pattern": "^(account|literal):\\S"},
                    },
                    "required": ["name", "value_from"],
                    "additionalProperties": False,
                },
            },
            "required": ["baseline_call_id", "mutation"],
            "additionalProperties": False,
        },
        handler=handler,
        self_authorizing=True,
        declared_accounts=tuple(settings.accounts),
    )


__all__: Sequence[str] = (
    "CHECK_OF_MUTATION",
    "MAX_TAMPERED_REQUESTS_PER_ACCOUNT",
    "MUTATIONS",
    "AuthTokenTamperSettings",
    "Grading",
    "Observation",
    "auth_token_tamper_verify_tool",
    "controls_reason",
    "grade",
    "observe",
)
