"""Path·Query·JSON·Header·GraphQL 객체 식별자를 지원하는 범용 BOLA verifier."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator
from dataclasses import asdict, replace
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from jsonschema import Draft202012Validator

from base_harness.bola_post_gate import BolaPostGate
from base_harness.bola_read_gate import BolaReadGate
from base_harness.prompts import load_prompt
from base_harness.redaction import mask_url
from base_harness.supersession import REJECTED_SUBJECT, record_secrets, verifier_subject
from base_harness.tools.auth import (
    AuthContextError,
    AuthContextStore,
    is_session_like_set_cookie,
)
from base_harness.tools.transactions import (
    REFERENCE_KEY,
    PointerError,
    TransactionStore,
    resolve_pointer,
)
from base_harness.tools.urls import resolve_http_url
from base_harness.types import (
    EvidenceRef,
    Finding,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
    VerifierSubjectRejection,
)

from .family_receipts import BolaFamilyClaim
from .list_receipts import BolaListClaim
from .observed_post import ObservedPostRegistry
from .operator_proof import ScopedOperatorProof

DENIED = {401, 403, 404}
CHALLENGE_STATUS = {429, 503}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"}
VOLATILE_JSON_KEYS = {
    "timestamp",
    "time",
    "updated_at",
    "created_at",
    "request_id",
    "trace_id",
    "nonce",
    "csrf",
    "token",
    # camelCase spellings and per-request pagination cursors (d0731766: a collection envelope
    # whose `nextCursor` differed on every request of an otherwise identical body).
    "requestid",
    "traceid",
    "updatedat",
    "createdat",
    "cursor",
    "nextcursor",
    "next_cursor",
    "prevcursor",
    "prev_cursor",
    "pagetoken",
    "page_token",
    "nextpagetoken",
    "next_page_token",
}
# body_digest compares whole response bodies, so only per-response envelope keys on the root
# object are dropped: cursors, request/trace IDs, nonces and response timestamps. Nested object
# fields (`createdAt`, `updatedAt`, a domain `token`) are object data and always compared.
DIGEST_VOLATILE_ROOT_KEYS = frozenset({
    "nextcursor", "next_cursor", "prevcursor", "prev_cursor", "cursor",
    "pagetoken", "page_token", "nextpagetoken", "next_page_token",
    "request_id", "requestid", "trace_id", "traceid", "nonce", "csrf", "timestamp", "time",
})
CHALLENGE_MARKERS = (
    "captcha",
    "rate limit",
    "too many requests",
    "cloudflare",
    "security challenge",
    "verify you are human",
)


def bola_case_tools(
    store: TransactionStore, auth_store: AuthContextStore,
    *, observed_post_registry: ObservedPostRegistry | None = None,
    observed_post_gate: BolaPostGate | None = None,
    read_gate: BolaReadGate | None = None,
    operator_read_proof_reviewer: (
        Callable[
            [BolaListClaim | BolaFamilyClaim, tuple[str, ...]],
            tuple[ScopedOperatorProof, str] | None,
        ]
        | None
    ) = None,
    operator_post_audit_reviewer: (
        Callable[[str, str, tuple[str, ...], str], dict[str, Any] | None] | None
    ) = None,
    read_attestation: bool = True,
) -> list[ToolSpec]:
    """`read_attestation` (experiment `bola_read_attestation`, built in and on by default) lets
    a GET read case decide PASS/FAIL from host-verified principals; see `_attested_read`.
    `False` (an explicit `"bola_read_attestation": false`) keeps every read case REVIEW."""

    def verify(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        if not validator.is_valid(args):
            return ToolOutput("Invalid case arguments", is_error=True)
        ids = args["transaction_ids"]
        if args["operation"] == "observed_post":
            if observed_post_registry is None or observed_post_gate is None:
                return ToolOutput("Observed POST proof is not configured", is_error=True)
            finding = observed_post_registry.verify(
                args["case_id"], ids, context, store, auth_store, observed_post_gate,
                source_transaction_id=args["source_transaction_id"],
            )
            if operator_post_audit_reviewer is not None:
                audit = operator_post_audit_reviewer(
                    context.run_id, args["case_id"], tuple(ids),
                    args["source_transaction_id"],
                )
                if audit is not None:
                    finding = replace(
                        finding,
                        collection={
                            **(finding.collection or {}),
                            "operator_post_audit": audit,
                        },
                    )
            return ToolOutput(json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,))
        if args["operation"] == "read" and len(ids) not in {3, 4}:
            return ToolOutput(
                "read verification requires 3 transactions, or 4 with a bystander control "
                f"[transaction_count]: {READ_CASE_SHAPE}"
                + _capture_listing(store, context.run_id, ids, args, auth_store),
                is_error=True,
            )
        if args["operation"] == "write" and len(ids) not in {4, 6}:
            return ToolOutput(
                "write verification requires 4 transactions, or 6 including restore and re-read",
                is_error=True,
            )
        records = [store.get(context.run_id, item) for item in ids]
        attested_claim: BolaListClaim | BolaFamilyClaim | None = None
        if args["operation"] == "read" and read_gate is not None:
            claim = read_gate.claim_for(context.run_id)
            if claim is not None and (
                    not read_gate.valid_claim(context.run_id)
                    or args.get("case_id") != claim.candidate_id
                    or args.get("owner_receipt_id") != claim.owner_receipt_id
                    or args.get("requester_receipt_id") != claim.requester_receipt_id
                    or len(ids) != 3
                    or tuple(ids) != read_gate.dispatched_ids(context.run_id)
                    or args["owner_context_id"] != claim.owner_context_id
                    or args["requester_context_id"] != claim.requester_context_id
                    or any(record is None for record in records)
                    or tuple(record["request"]["url"] for record in records) != (
                        claim.owner_url, claim.requester_url, claim.owner_url,
                    )
                    or tuple(record["request"].get("auth_context_id") for record in records) != (
                        claim.owner_context_id, claim.requester_context_id,
                        claim.requester_context_id,
                    )
                    or tuple(record["execution"].get("auth_snapshot_id") for record in records) != (
                        claim.owner_snapshot_id, claim.requester_snapshot_id,
                        claim.requester_snapshot_id,
                    )
            ):
                finding = _read_claim_review()
                return ToolOutput(
                    json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,)
                )
            attested_claim = claim
            if isinstance(claim, BolaFamilyClaim):
                family_pair = read_gate.family_receipts_for(context.run_id)
                path_segments = [
                    value for value in urlsplit(claim.route_template).path.split("/") if value
                ]
                if (
                    family_pair is None
                    or path_segments.count("{object}") != 1
                    or args.get("location") != "path"
                    or args.get("path_index") != path_segments.index("{object}")
                    or args.get("object_pointer") != family_pair[0].detail_id_pointer
                    or family_pair[0].detail_id_pointer
                    != family_pair[1].detail_id_pointer
                    or args.get("evidence_mode", "json_object") != "json_object"
                ):
                    finding = _read_claim_review()
                    return ToolOutput(
                        json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,)
                    )
        unusable = _unusable_citations(ids, records, context)
        if unusable:
            return ToolOutput(
                "Use successful HTTP transactions from this run only [unusable_transaction]: "
                + " ".join(unusable)
                + (f" {READ_CASE_SHAPE}" if args["operation"] == "read" else "")
                + _capture_listing(store, context.run_id, ids, args, auth_store),
                is_error=True,
            )
        order = store.ids(context.run_id)
        if not _in_collection_order(
            order, ids, store, auth_store, context.run_id,
            tolerate_identity_checks=args["operation"] == "read",
        ) and not (
            args["operation"] == "read"
            and _baselines_collected_requester_first(
                order, ids, records, args, store, auth_store, context.run_id,
            )
        ):
            return ToolOutput(
                "Transactions must be supplied in consecutive collection order "
                "[not_consecutive]: "
                + _order_diagnosis(order, ids, store, auth_store, context.run_id, args),
                is_error=True,
            )
        try:
            relation = auth_store.credential_relation(
                args["owner_context_id"], args["requester_context_id"]
            )
            if relation == "same":
                return ToolOutput(
                    "owner and requester credentials must be distinct [same_credentials]: "
                    "owner_context_id and requester_context_id resolve to one login "
                    "credential. Use the auth_context_id values auth_context_handoff returned "
                    "for two different accounts.",
                    is_error=True,
                )
        except AuthContextError:
            return ToolOutput(
                "Unknown authentication context [unknown_context]: "
                + _unknown_contexts(args, auth_store)
                + " must be an auth_context_id value that auth_context_handoff or "
                "browser_login returned in this run, not an account label or login name.",
                is_error=True,
            )
        try:
            finding = evaluate_case(records, args, auth_store)
        except (AttributeError, KeyError, IndexError, TypeError, ValueError, RecursionError):
            return ToolOutput("Invalid stored case evidence", is_error=True)
        # BUG-30: in attested read mode two login contexts whose identity the host published as
        # two different principals are known to be two users (the basis `_attested_read`
        # uses). Only the operator roster stays missing, so the REVIEW must not tell the planner
        # to establish distinct users again (run 8edbb858 retried one route for nine rounds).
        host_distinct = (
            relation == "unverified" and read_attestation and args["operation"] == "read"
            and _host_principals_distinct(
                auth_store, args["owner_context_id"], args["requester_context_id"]
            )
        )
        if relation == "unverified" and finding.reason_code == "AUTHORIZATION_UNKNOWN":
            finding = replace(
                finding,
                reason_code="AUTHENTICATION_UNVERIFIED",
                rationale=(
                    HOST_DISTINCT_RATIONALE if host_distinct
                    else "서로 다른 등록 자격 증명이 실제로 서로 다른 사용자인지 확인할 수 없음"
                ),
                missing_evidence=(
                    (
                        "운영자 계정 명부와 대조한 두 인증 문맥의 사용자 식별 근거"
                        if host_distinct else "두 등록 인증 문맥의 신뢰된 사용자 식별 근거"
                    ),
                    *finding.missing_evidence,
                ),
            )
        controls: list[dict] = []
        if read_attestation and args["operation"] == "read":
            cited = set(ids)
            # The worker's other direct captures: where the host looks for the anonymous
            # control of the cross URL. The model does not choose it.
            controls = [
                control for item in order
                if item not in cited
                and (control := store.get(context.run_id, item)) is not None
            ]
            finding = _with_read_attestation(
                finding, records, args, auth_store, controls, context.run_id,
            )
        if isinstance(attested_claim, BolaFamilyClaim):
            assert family_pair is not None
            finding = replace(
                finding,
                collection={
                    **(finding.collection or {}),
                    "family_read_claim": {
                        "candidate_id": attested_claim.candidate_id,
                        "family": attested_claim.family,
                        "route_template": attested_claim.route_template,
                        "owner_receipt_id": attested_claim.owner_receipt_id,
                        "requester_receipt_id": attested_claim.requester_receipt_id,
                        "source_transaction_ids": [
                            family_pair[0].detail_transaction_id,
                            family_pair[1].detail_transaction_id,
                        ],
                        "source_capture_sha256": [
                            family_pair[0].source_capture_sha256,
                            family_pair[1].source_capture_sha256,
                        ],
                        "evidence_transaction_ids": list(ids),
                    },
                },
            )
        if isinstance(attested_claim, (BolaListClaim, BolaFamilyClaim)) and (
            operator_read_proof_reviewer is not None
        ):
            reviewed = operator_read_proof_reviewer(attested_claim, tuple(ids))
            proof, policy_audit_id = reviewed if reviewed is not None else (None, "")
            expected_family = (
                attested_claim.family
                if isinstance(attested_claim, BolaFamilyClaim) else "accounts"
            )
            if isinstance(proof, ScopedOperatorProof) and (
                isinstance(policy_audit_id, str)
                and len(policy_audit_id) == 64
                and all(char in "0123456789abcdef" for char in policy_audit_id)
                and proof.manifest_sha256 != policy_audit_id
                and proof.run_id == attested_claim.run_id
                and proof.candidate_id == attested_claim.candidate_id
                and proof.intent_id == attested_claim.intent_id
                and proof.owner_context_id == attested_claim.owner_context_id
                and proof.requester_context_id == attested_claim.requester_context_id
                and proof.owner_object_id == attested_claim.owner_object_id
                and proof.requester_object_id == attested_claim.requester_object_id
                and proof.family == expected_family
                and proof.method == "GET"
                and (
                    not isinstance(attested_claim, BolaFamilyClaim)
                    or proof.route_template == attested_claim.route_template
                )
                and proof.route_template.count("{object}") == 1
                and proof.route_template.replace("{object}", proof.owner_object_id)
                == attested_claim.owner_url
                and proof.route_template.replace("{object}", proof.requester_object_id)
                == attested_claim.requester_url
                and proof.access(
                    family=expected_family, method="GET",
                    route_template=proof.route_template,
                    context_id=attested_claim.owner_context_id,
                    object_id=attested_claim.owner_object_id,
                ) == "owner"
                and proof.access(
                    family=expected_family, method="GET",
                    route_template=proof.route_template,
                    context_id=attested_claim.requester_context_id,
                    object_id=attested_claim.owner_object_id,
                ) == "none"
            ):
                # Policy evidence does not independently attest the prepared wire
                # principal, so the generic verifier still returns REVIEW.
                finding = replace(
                    finding,
                    collection={
                        **(finding.collection or {}),
                        "operator_policy_review": {
                            "audit_sha256": policy_audit_id,
                            "manifest_sha256": proof.manifest_sha256,
                            "family": expected_family,
                            "route_template": proof.route_template,
                            "evidence_transaction_ids": list(ids),
                        },
                    },
                    evidence=(
                        *finding.evidence,
                        EvidenceRef(
                            call_id=ids[0],
                            note=f"operator_policy_review_sha256:{policy_audit_id}",
                        ),
                    ),
                    limitations=(
                        *finding.limitations,
                        "운영자 정책 근거가 이 사례에 결합됨; 요청 주체 독립 검증은 대기",
                    ),
                )
        if args["operation"] == "read" and finding.verdict is Verdict.REVIEW:
            hints = tuple(
                hint for hint in (
                    *_read_case_hints(records, args),
                    *_retry_hints(
                        finding, records, host_distinct=host_distinct,
                        controls=controls, run_id=context.run_id,
                    ),
                )
                if hint not in finding.next_checks
            )
            if hints:
                finding = replace(finding, next_checks=(*finding.next_checks, *hints))
        subject = (
            _read_subject(records, store, context.run_id) if args["operation"] == "read" else None
        )
        return ToolOutput(
            json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,),
            verifier_subject=subject,
        )

    spec = ToolSpec(
        "bola_verify_case",
        load_prompt("tools/bola_verify_case/description.md"),
        {
            "type": "object",
            "properties": {
                "operation": {"type": "string", "enum": ["read", "write", "observed_post"]},
                "case_id": {"type": "string", "minLength": 1},
                "owner_receipt_id": {"type": "string", "minLength": 1},
                "requester_receipt_id": {"type": "string", "minLength": 1},
                "source_transaction_id": {"type": "string", "minLength": 1},
                "transaction_ids": {
                    "type": "array",
                    "minItems": 3,
                    "maxItems": 8,
                    "uniqueItems": True,
                    "items": {"type": "string"},
                },
                "owner_context_id": {"type": "string", "minLength": 1},
                "requester_context_id": {"type": "string", "minLength": 1},
                "bystander_context_id": {"type": "string", "minLength": 1},
                "object_pointer": {"type": "string", "minLength": 1},
                "evidence_mode": {
                    "type": "string",
                    "enum": ["json_object", "body_digest"],
                    "default": "json_object",
                },
                "state_pointer": {"type": "string"},
                "location": {
                    "type": "string",
                    "enum": ["path", "query", "form", "json", "header", "graphql"],
                },
                "name": {"type": "string"},
                "pointer": {"type": "string"},
                "path_index": {"type": "integer", "minimum": 0},
                "occurrence": {"type": "integer", "minimum": 0, "default": 0},
            },
            "required": ["operation", "transaction_ids"],
            "allOf": [{
                "if": {"properties": {"operation": {"const": "observed_post"}}},
                "then": {"required": ["case_id", "source_transaction_id"]},
                "else": {"required": ["owner_context_id", "requester_context_id", "location"]},
            }],
            "additionalProperties": False,
        },
        verify,
    )
    validator = Draft202012Validator(spec.parameters)
    return [spec]


# --- Recovery text of the citation gates (BUG-22) -----------------------------------------
# Live workers met the gates below without learning which ID broke them or what the case
# shape is, and retried blindly until their approvals ran out. The texts name a stable code,
# the failing position and the remedy. They never echo a model-supplied string: an ID is
# shown only when this worker's transaction store holds it (a host-issued call ID), and a
# URL only as the masked public copy of that capture. No gate below is weaker for it.
READ_CASE_SHAPE = (
    "A read case cites 3 transaction IDs in role order: (1) owner_baseline, a GET of "
    "the owner's object sent with owner_context_id; (2) requester_own_baseline, a GET of the "
    "requester's own object on the same route sent with requester_context_id; (3) "
    "cross_read, a GET of the owner_baseline URL sent with requester_context_id; optionally "
    "(4) a bystander read sent with bystander_context_id. Send them back-to-back with "
    "cross_read after both baselines (the two baselines may be collected in either order; "
    "the requester is the context that sent cross_read); "
    "only an auth_context_handoff identity check (GET /api/users/me) of a context "
    "that no earlier cited request used may come between them. Do not cite identity, list, "
    "anonymous or failed requests: the host finds the anonymous control (the same URL sent "
    "without auth_context_id) among this worker's other captures."
)
_LISTED_CAPTURES = 12


def _unusable_citations(
    ids: list[str], records: list[dict | None], context: ToolContext,
) -> list[str]:
    """Why each cited position is not a successful direct HTTP capture of this worker."""
    problems = []
    for index, (item, record) in enumerate(zip(ids, records, strict=True)):
        if record is None:
            reason = (
                "is no HTTP capture of this worker: a blocked or refused call, a non-HTTP "
                "tool call (for example an auth_context_handoff that sent nothing), another "
                "worker's ID or a changed ID"
            )
        elif (
            REFERENCE_KEY in record
            or record.get("run_id") != context.run_id
            or record.get("transaction_id") != item
        ):
            reason = "is a reference copy of another worker's capture; cite captures you sent"
        elif item not in context.evidence_ids:
            reason = "did not finish as a successful tool call (the request failed); send it again"
        else:
            continue
        problems.append(f"transaction_ids[{index}] {reason}.")
    return problems


def _pre_use_identity_check(
    record: dict | None, used_contexts: set[str], auth_store: AuthContextStore, run_id: str,
) -> bool:
    """A direct identity GET of an auth context that no earlier cited request used.

    `auth_context_handoff` action=ensure sends one when it revalidates an expired lease, and
    stores it in the calling worker. It addresses no object and comes before every cited
    request of its context, so it cannot change what a cited response shows; each cited
    request still carries its own credential snapshot, which the attested read compares.
    """
    if not isinstance(record, dict) or REFERENCE_KEY in record or record.get("run_id") != run_id:
        return False
    request = record.get("request")
    if not isinstance(request, dict) or request.get("method") != "GET":
        return False
    body = request.get("body")
    context_id = request.get("auth_context_id")
    url = request.get("url")
    if (
        (isinstance(body, dict) and body.get("text"))
        or not isinstance(context_id, str) or not context_id
        or context_id in used_contexts
        or not isinstance(url, str)
    ):
        return False
    try:
        return auth_store.is_identity_url(context_id, url)
    except (AuthContextError, ValueError):
        return False


def _in_collection_order(
    order: list[str], ids: list[str], store: TransactionStore, auth_store: AuthContextStore,
    run_id: str, *, tolerate_identity_checks: bool,
) -> bool:
    """The cited IDs in collection order with nothing between them, except, for a read
    case, pre-use identity checks (`_pre_use_identity_check`)."""
    if any(item not in order for item in ids):
        return False
    positions = [order.index(item) for item in ids]
    if positions != sorted(positions):
        return False
    cited = set(ids)
    used: set[str] = set()
    for item in order[positions[0]: positions[-1] + 1]:
        record = store.get(run_id, item)
        if item in cited:
            request = (record or {}).get("request") or {}
            context_id = request.get("auth_context_id")
            if isinstance(context_id, str):
                used.add(context_id)
            continue
        if not tolerate_identity_checks or not _pre_use_identity_check(
            record, used, auth_store, run_id
        ):
            return False
    return True


def _baselines_collected_requester_first(
    order: list[str], ids: list[str], records: list[dict | None], args: dict[str, Any],
    store: TransactionStore, auth_store: AuthContextStore, run_id: str,
) -> bool:
    """A 3-transaction read case cited in role order whose two baselines were collected
    requester-first: own(B), owner(A), cross(B reads A).

    Both orders of the two own-object baselines put the cross read last, so the captures are
    as consecutive as the role order would be (`_in_collection_order` on the collection
    order, identity-check tolerance included). The roles are read from the auth context the
    host recorded on each capture, never from a position or label alone: the cited owner
    baseline carries owner_context_id and both the requester baseline and the cross read carry
    requester_context_id. Every later check of the case is unchanged. A bystander case keeps
    the strict collection order.
    """
    if len(ids) != 3 or len(records) != 3:
        return False
    owner_context = args.get("owner_context_id")
    requester_context = args.get("requester_context_id")
    if not owner_context or not requester_context or owner_context == requester_context:
        return False
    contexts = tuple(
        ((record or {}).get("request") or {}).get("auth_context_id") for record in records
    )
    if contexts != (owner_context, requester_context, requester_context):
        return False
    return _in_collection_order(
        order, [ids[1], ids[0], ids[2]], store, auth_store, run_id,
        tolerate_identity_checks=True,
    )


def _read_case_hints(records: list[dict], args: dict[str, Any]) -> tuple[str, ...]:
    """What the worker can do about a read REVIEW whose cause it can act on (fddd2eb6).

    Hints only: they never change a verdict, reason code or attestation. Positions are named,
    never a model-supplied string or a raw context ID.
    """
    hints: list[str] = []
    try:
        contexts = tuple(record["request"].get("auth_context_id") for record in records[:3])
        owner_context = args["owner_context_id"]
        requester_context = args["requester_context_id"]
        if (
            len(contexts) == 3 and owner_context != requester_context
            and contexts == (owner_context, requester_context, owner_context)
        ):
            # bola_limits_cross_r20: A own, B own, A reads B's object, cited with A as owner.
            hints.append(
                "세 번째(교차) 요청이 owner_context_id 문맥으로 보내졌다. 교차 요청을 보낸 "
                "계정이 요청자이므로, 이 세 요청이 맞다면 새 요청 없이 owner_context_id와 "
                "requester_context_id를 맞바꾸고 transaction_ids의 첫째와 둘째를 맞바꿔 "
                "[소유자 기준, 요청자 기준, 교차] 순서로 다시 검증한다"
            )
        owner, requester_own = records[0], records[1]
        if (
            args.get("evidence_mode", "json_object") == "body_digest"
            and all(r["response"]["status"] == 200 for r in (owner, requester_own))
            and not _empty_baseline(owner, requester_own)
            and str(_request_value(owner, args)) != str(_request_value(requester_own, args))
            and _same_baseline_body(owner, requester_own)
        ):
            # bola_limits_order_r21: both accounts' limits read the same constant body.
            hints.append(
                "두 기준 응답 본문이 같아 body_digest로는 서로 다른 두 객체를 입증할 수 "
                "없다(계정과 무관한 공통 값을 돌려주는 경로일 수 있음). 같은 요청을 다시 "
                "보내거나 순서를 바꿔도 결과는 같으므로 재수집하지 말고, 응답이 객체 ID를 "
                "담으면 evidence_mode json_object와 object_pointer로 다시 검증하고, 아니면 "
                "이 경로를 이 사유의 REVIEW로 보고한다"
            )
    except (
        AttributeError, KeyError, IndexError, TypeError, ValueError, PointerError,
        RecursionError,
    ):
        pass  # unreadable evidence: keep only the hints already established
    return tuple(hints)


def _capture_line(
    store: TransactionStore, run_id: str, item: str, args: dict[str, Any],
    auth_store: AuthContextStore | None = None,
) -> str:
    """One stored capture as the worker can recognize it: masked route, status, role."""
    raw = store.get(run_id, item) or {}
    public = store.record(run_id, item) or {}
    request = public.get("request") if isinstance(public.get("request"), dict) else {}
    response = public.get("response") if isinstance(public.get("response"), dict) else {}
    url = request.get("url") if isinstance(request.get("url"), str) else ""
    parts = urlsplit(mask_url(url)) if url else None
    route = (parts.path + ("?" + parts.query if parts.query else "")) if parts else "?"
    if len(route) > 100:
        route = route[:97] + "..."
    status = response.get("status") if isinstance(response, dict) else None
    context_id = ((raw.get("request") or {}) if isinstance(raw, dict) else {}).get(
        "auth_context_id"
    )
    roles = {
        args.get("owner_context_id"): "owner_context",
        args.get("requester_context_id"): "requester_context",
        args.get("bystander_context_id"): "bystander_context",
    }
    role = roles.get(context_id, "other context") if context_id else "no auth context"
    if context_id and auth_store is not None and url:
        try:
            if auth_store.is_identity_url(context_id, url):
                role += ", identity check"
        except (AuthContextError, ValueError):
            pass
    shown = status if type(status) is int else "no response"
    return f"{item}: {request.get('method', '?')} {route} -> {shown} ({role})"


def _capture_listing(
    store: TransactionStore, run_id: str, ids: list[str], args: dict[str, Any],
    auth_store: AuthContextStore | None = None,
) -> str:
    """This worker's latest captures in collection order, cited ones marked by position."""
    order = store.ids(run_id)
    if not order:
        return " This worker holds no HTTP capture yet."
    position = {item: index for index, item in enumerate(ids)}
    shown = order[-_LISTED_CAPTURES:]
    lines = [
        (f"[cited #{position[item]}] " if item in position else "")
        + _capture_line(store, run_id, item, args, auth_store)
        for item in shown
    ]
    skipped = len(order) - len(shown)
    return (
        " This worker's captures in collection order"
        + (f" (latest {len(shown)} of {len(order)})" if skipped else "")
        + ": " + "; ".join(lines) + "."
    )


def _order_diagnosis(
    order: list[str], ids: list[str], store: TransactionStore, auth_store: AuthContextStore,
    run_id: str, args: dict[str, Any],
) -> str:
    """What broke the collection-order gate and the one remedy that fits."""
    in_order = sorted(ids, key=order.index)
    between = [
        item for item in order[order.index(in_order[0]): order.index(in_order[-1]) + 1]
        if item not in set(ids)
    ]
    if in_order != ids and _in_collection_order(
        order, in_order, store, auth_store, run_id,
        tolerate_identity_checks=args["operation"] == "read",
    ):
        advice = (
            "these captures are back-to-back but listed out of collection order, which is "
            + json.dumps(in_order) + ". Cite owner_baseline, "
            "requester_own_baseline, cross_read: the cross read must be the last capture and "
            "its sender is the requester; only the two baselines may be listed in the other "
            "order. If the captures do not fit these roles, send the missing GETs again."
        )
    else:
        advice = (
            f"{len(between)} other capture(s) of this worker lie between the cited ones. "
            "Send the case's GETs again back-to-back in role order (acquire every context with "
            "auth_context_handoff first) and cite those."
        )
    shape = f" {READ_CASE_SHAPE}" if args["operation"] == "read" else ""
    return advice + shape + _capture_listing(store, run_id, ids, args, auth_store)


def _unknown_contexts(args: dict[str, Any], auth_store: AuthContextStore) -> str:
    names = []
    for key in ("owner_context_id", "requester_context_id"):
        try:
            auth_store.metadata(args[key])
        except (AuthContextError, KeyError, TypeError, ValueError):
            names.append(key)
    return " and ".join(names) or "owner_context_id or requester_context_id"


def _read_subject(
    records: list[dict], store: TransactionStore, worker_run_id: str,
) -> dict[str, Any] | VerifierSubjectRejection:
    """Iter42 supersession subject of a read case, for the host only
    (`ToolOutput.verifier_subject`): the masked route of the cross-account request (the third
    record), authenticated when the host injected the requester's auth context.

    A read case decides one object. With no query the object is in the route itself, so the
    subject covers that route (no parameters). With a query the object may be a query value,
    which a subject does not hold, so the parameters are unknown and the subject can never
    close another object's REVIEW on the same route.

    Fail closed on credentials, in every part of the URL and not only the path: the raw URL as
    recorded, its host (origin), route and query. A value the case's records carry as a
    credential (any length, case-insensitive), a recognized credential pattern or redaction
    marker (`supersession.carries_credential`), or a fingerprinted run secret (also when the
    run's secret index cannot rule one out) rejects the subject. So do records that cannot be
    read for credentials and a record without a usable URL. Every refusal is explicit
    (`REJECTED_SUBJECT`), so `subject_key` never rebuilds the route from the finding's target."""
    cross = records[2] if len(records) >= 3 else None
    request = cross.get("request") if isinstance(cross, dict) else None
    url = request.get("url") if isinstance(request, dict) else None
    if not isinstance(url, str):
        return REJECTED_SUBJECT
    masked = mask_url(url)
    try:
        raw, parts = urlsplit(url), urlsplit(masked)
    except ValueError:
        return REJECTED_SUBJECT
    secrets = record_secrets(records)
    if secrets is None or any(
        store.candidate_contains_run_secret(worker_run_id, probe) is not False
        for probe in _run_secret_probes(raw)
    ):
        return REJECTED_SUBJECT
    return verifier_subject(
        masked, None if parts.query else (),
        authenticated=bool(request.get("auth_context_id")), secrets=secrets,
    )


def _run_secret_probes(raw: Any) -> tuple[str, ...]:
    """The texts of a raw cross-account URL to look up in the run-secret index: host, path,
    query and fragment, each as recorded, percent-decoded and case-folded. The index holds each
    secret as written and case-folded (`secret_index._RunSecretIndex.add_values`), so the
    folded probe catches a secret written in any case, as a host may be, including the
    lower-cased form of a mixed-case secret. Each part stays within the index's 512-character
    bound on its own."""
    probes: dict[str, None] = {}
    for part in (raw.netloc, raw.path, raw.query, raw.fragment):
        for form in (part, unquote(part)):
            if form:
                probes.update(dict.fromkeys((form, form.casefold())))
    return tuple(probes)


def _read_claim_review() -> Finding:
    return Finding(
        check="bola", verdict=Verdict.REVIEW,
        title="BOLA/IDOR 객체 수준 인가 점검", target="selected read case",
        rationale="선택 후보, 원본 목록 영수증 또는 세 거래의 결합이 일치하지 않음",
        evidence=(), remediation="인증 주체와 객체 소유권을 서버 측에서 검사한다.",
        reason_code="BOLA_READ_BINDING_MISMATCH",
        missing_evidence=("선택 후보와 두 원본 목록 영수증에 결합된 세 거래",),
    )


# Built-in host-attested GET read mode (experiment `bola_read_attestation`, default on).
READ_ATTESTATION_KEY = "read_attestation"
# Reason codes of an attested outcome, and the legacy REVIEW codes it may replace: the two that
# say only "the principal or the ownership roster is not trusted". Every other REVIEW stands.
ATTESTED_READ_CODES = frozenset({
    "BOLA_CASE_READ_CONFIRMED",
    "BOLA_CASE_FILE_READ_CONFIRMED",
    "BOLA_CASE_DENIED_IN_SCOPE",
})
_ATTESTABLE_REVIEW_CODES = frozenset({"AUTHENTICATION_UNVERIFIED", "AUTHORIZATION_UNKNOWN"})
# A 401 says the requester was not authenticated at all, so it is no authorization denial.
ATTESTED_DENIED = frozenset({403, 404})
ANONYMOUS_DENIED = frozenset({401, 403})
# What the worker can do about a missing invariant; every other reason needs no new request.
_ATTESTATION_NEXT_CHECKS = {
    "ANONYMOUS_CONTROL_MISSING": (
        "같은 워커에서 auth_context_id 없이 교차 요청과 같은 URL을 GET한 뒤, "
        "같은 세 거래로 다시 검증한다"
    ),
    "PRINCIPAL_UNVERIFIED": (
        "두 계정 모두 browser_login 뒤 신원 GET을 auth_context_handoff publish로 게시한 "
        "문맥으로 세 요청을 새로 보낸다"
    ),
}
# BUG-30: `not_attested` reasons the target's own answers decided. Sending the same three
# requests again under the same two accounts, logging in again or re-verifying the same
# transactions cannot change them, so the REVIEW says so instead of inviting a retry loop.
# Every other reason names something the worker can still supply (a control, a publication,
# fresh requests under the current credential, other arguments). Even these are terminal only
# over final answers (`FINAL_ANSWER_STATUSES`), and SUSPECTED_UNCONFIRMED only for a 200 cross
# read without the owner's object: a 202, 401, 429 or 5xx can change on fresh requests.
TERMINAL_ATTESTATION_REASONS = frozenset({
    "AUTHORIZED_ACCESS",
    "CHAIN_DISAGREES",
    "CONFLICTING",
    "OWNER_VIEW_NOT_CORROBORATED",
    "PUBLIC_OR_SHARED_RESOURCE",
    "SUSPECTED_UNCONFIRMED",
})
HOST_DISTINCT_RATIONALE = (
    "두 인증 문맥은 호스트가 게시한 신원으로 서로 다른 사용자임이 확인됐지만 운영자 계정 "
    "명부와 대조되지 않아 공개 판정은 검토로 둠"
)
HOST_DISTINCT_HINT = (
    "두 인증 문맥이 서로 다른 사용자라는 것은 호스트가 게시한 신원으로 이미 확인됐다. 다시 "
    "로그인하거나 신원을 다시 게시해도 이 검토 사유는 바뀌지 않으므로 그렇게 하지 말고, "
    "read_attestation 사유가 요구하는 것만 보완한다"
)
TERMINAL_RETRY_HINT = (
    "read_attestation 사유 {reason}는 대상의 응답 자체가 정한 결론이다. 같은 두 계정으로 "
    "같은 요청을 다시 보내거나, 다시 로그인·게시하거나, 같은 거래로 다시 검증해도 결과는 "
    "같으므로 이 경로를 재시도하지 말고 이 사유의 REVIEW로 보고한 뒤 다른 후보로 넘어간다"
)


def _host_principals_distinct(auth_store: AuthContextStore, left: str, right: str) -> bool:
    """Whether both contexts carry a host-published principal and the two differ."""
    try:
        principals = (
            auth_store.host_verified_principal(left), auth_store.host_verified_principal(right),
        )
    except AuthContextError:
        return False
    return all(principals) and principals[0] != principals[1]


# Answers that are the target's final word on a request: a read (200) or an authorization
# denial (403/404). 202 (pending), 401 (unauthenticated, perhaps an expired token), 429 and 5xx
# (transient) are not, so a case citing one is never called terminal.
FINAL_ANSWER_STATUSES = frozenset({200, 403, 404})


def _cited_statuses(records: list[dict]) -> tuple[int | None, ...]:
    """The response status of each of the three cited requests (None when unreadable)."""
    statuses: list[int | None] = []
    for record in records[:3]:
        try:
            status = record["response"]["status"]
        except (KeyError, TypeError):
            status = None
        statuses.append(status if type(status) is int else None)
    return tuple(statuses)


def _retry_hints(
    finding: Finding, records: list[dict], *, host_distinct: bool,
    controls: list[dict] | None = None, run_id: str = "",
) -> tuple[str, ...]:
    """BUG-30 next checks of a read REVIEW: whether a retry can change it at all.

    Hints only: never a verdict, reason code or attestation change. The reason is a host
    enum value, never model text.

    - HOST_DISTINCT_HINT (do not log in or publish again) only when both baselines were read
      (200) and no cited request was refused as unauthenticated (401): a 401 can be an expired
      token, which a new login does fix.
    - TERMINAL_RETRY_HINT only for a TERMINAL_ATTESTATION_REASONS reason over three final
      answers (FINAL_ANSWER_STATUSES); SUSPECTED_UNCONFIRMED only for a 200 cross read, and
      PUBLIC_OR_SHARED_RESOURCE only when an anonymous control of the cross URL was read with
      a 200 (a 202 pending, 429 or 5xx anonymous answer can change)."""
    hints: list[str] = []
    attestation = (finding.collection or {}).get(READ_ATTESTATION_KEY)
    reason = attestation.get("reason") if isinstance(attestation, dict) else None
    statuses = _cited_statuses(records)
    if (
        host_distinct and reason != "PRINCIPAL_UNVERIFIED"
        and len(statuses) == 3 and statuses[:2] == (200, 200) and 401 not in statuses
    ):
        hints.append(HOST_DISTINCT_HINT)
    if (
        isinstance(attestation, dict) and attestation.get("status") == "not_attested"
        and reason in TERMINAL_ATTESTATION_REASONS
        and len(statuses) == 3 and all(status in FINAL_ANSWER_STATUSES for status in statuses)
        and (reason != "SUSPECTED_UNCONFIRMED" or statuses[2] == 200)
        and (
            reason != "PUBLIC_OR_SHARED_RESOURCE"
            or _anonymous_read_200(records, controls or [], run_id)
        )
    ):
        hints.append(TERMINAL_RETRY_HINT.format(reason=reason))
    return tuple(hints)


OWNERSHIP_INVENTORY = "operator_inventory"
OWNERSHIP_BASELINES = "disjoint_authenticated_baselines"


def _with_read_attestation(
    finding: Finding, records: list[dict], args: dict[str, Any], auth_store: AuthContextStore,
    controls: list[dict], run_id: str,
) -> Finding:
    """The attested PASS/FAIL of this read case, or the given REVIEW with the reason it stands.

    Fail closed: anything `_attested_read` cannot establish, and any error while reading the
    stored evidence, leaves the verdict REVIEW.
    """
    if finding.verdict is not Verdict.REVIEW or finding.reason_code not in _ATTESTABLE_REVIEW_CODES:
        outcome: Finding | str = finding.reason_code or "REVIEW"
    else:
        try:
            outcome = _attested_read(records, args, auth_store, controls, run_id)
        except (
            AuthContextError, PointerError, AttributeError, KeyError, IndexError, TypeError,
            ValueError, RecursionError,
        ):
            outcome = "EVIDENCE_INVALID"
    collection = dict(finding.collection or {})
    if isinstance(outcome, str):
        collection[READ_ATTESTATION_KEY] = {"status": "not_attested", "reason": outcome}
        hint = _ATTESTATION_NEXT_CHECKS.get(outcome)
        return replace(
            finding,
            collection=collection,
            limitations=(
                *finding.limitations,
                f"호스트 검증 읽기 판정 조건을 충족하지 못해 REVIEW로 둠: {outcome}",
            ),
            next_checks=(*finding.next_checks, *((hint,) if hint else ())),
        )
    if collection.get("chain_evaluation") != outcome.reason_code:
        # The independent chain marker must reach the same conclusion.
        collection[READ_ATTESTATION_KEY] = {"status": "not_attested", "reason": "CHAIN_DISAGREES"}
        return replace(finding, collection=collection)
    return replace(outcome, collection={**collection, **(outcome.collection or {})})


def _anonymous_answers(url: str, controls: list[dict], run_id: str) -> Iterator[dict]:
    """The worker's own observable, unchallenged GETs of `url` that carried no credential."""
    for record in controls:
        request = record.get("request")
        if (
            not isinstance(request, dict)
            or REFERENCE_KEY in record
            or record.get("run_id") != run_id
            or request.get("method") != "GET"
            or request.get("url") != url
            or "auth_context_id" in request
        ):
            continue
        headers = request.get("headers")
        if not isinstance(headers, list) or any(
            not isinstance(item, dict) or str(item.get("name", "")).lower() in SECRET_HEADERS
            for item in headers
        ):
            continue  # a request that carried a credential is no anonymous control
        if _unobservable([record], require_no_store=False) or _challenge_reason(record):
            continue
        yield record


def _anonymous_read_200(records: list[dict], controls: list[dict], run_id: str) -> bool:
    """Whether an anonymous control of the cited cross URL was answered with a plain 200."""
    try:
        url = records[2]["request"]["url"]
    except (IndexError, KeyError, TypeError):
        return False
    return any(
        record["response"]["status"] == 200
        for record in _anonymous_answers(url, controls, run_id)
    )


def _anonymous_control(url: str, controls: list[dict], run_id: str) -> dict | str:
    """The worker's own unauthenticated GET of `url` that the target refused, or why not.

    It shows the route is not public. One readable anonymous answer makes the object public
    whatever another attempt returned.
    """
    refused: dict | None = None
    for record in _anonymous_answers(url, controls, run_id):
        status = record["response"]["status"]
        if 200 <= status < 300:
            return "PUBLIC_OR_SHARED_RESOURCE"
        if status in ANONYMOUS_DENIED and refused is None:
            refused = record
    return refused if refused is not None else "ANONYMOUS_CONTROL_MISSING"


def _attested_read(
    records: list[dict], args: dict[str, Any], auth_store: AuthContextStore,
    controls: list[dict], run_id: str,
) -> Finding | str:
    """PASS/FAIL of a GET read case under host-verified principals, or the missing invariant.

    Every condition is read from host records, never from a label the model supplied:

    1. Principals. Owner and requester are two login contexts whose identity the host
       published (`AuthContextStore.host_verified_principal`), with different credentials and
       different published principals.
    2. Requests. Exactly owner baseline, requester baseline and cross request, all GET, each
       recorded by the host under the expected context, on that context's origin, with the
       credential snapshot the context still holds. Responses are complete, uncached,
       unchallenged, and both baselines are 200.
    3. Objects. Each baseline returns the object its own request addressed, the two objects
       differ, and the cross request is the owner's URL sent by the requester.
    4. Ownership. Either the operator inventory states it (owner, owner, none), or it is
       derived: two principals each read a different object of their own on a route the
       target refuses to an unauthenticated caller (`_anonymous_control`). The derived basis
       is recorded as a limitation; it is weaker than a roster and cannot rule out a
       resource the business shares between users.

    The outcome is FAIL when the requester received the owner's object with the owner's own
    view, and PASS, scoped to this object and requester, when the target answered 403/404
    without the object.
    """
    if len(records) != 3:
        return "TRANSACTION_COUNT"
    evidence_mode = args.get("evidence_mode", "json_object")
    pointer = args.get("object_pointer")
    if evidence_mode not in {"json_object", "body_digest"}:
        return "EVIDENCE_MODE"
    if evidence_mode == "json_object" and not pointer:
        return "EVIDENCE_MODE"
    owner, requester_own, cross = records
    owner_context, requester_context = args["owner_context_id"], args["requester_context_id"]
    if (
        owner_context == requester_context
        or auth_store.credential_relation(owner_context, requester_context) == "same"
    ):
        return "SAME_PRINCIPAL"
    principals = (
        auth_store.host_verified_principal(owner_context),
        auth_store.host_verified_principal(requester_context),
    )
    if not all(principals):
        return "PRINCIPAL_UNVERIFIED"
    if principals[0] == principals[1]:
        return "SAME_PRINCIPAL"
    for record, expected in (
        (owner, owner_context), (requester_own, requester_context), (cross, requester_context),
    ):
        request, execution = record["request"], record["execution"]
        url = resolve_http_url(request.get("url"))
        if request.get("method") != "GET" or not url:
            return "REQUEST_NOT_GET"
        parts = urlsplit(url)
        if (
            record.get("run_id") != run_id
            or request.get("auth_context_id") != expected
            or f"{parts.scheme}://{parts.netloc}" != auth_store.metadata(expected)["origin"]
        ):
            return "CONFLICTING_CONTEXT"
        snapshot = execution.get("auth_snapshot_id")
        if (
            not isinstance(snapshot, str) or not snapshot
            or snapshot != auth_store.snapshot_id(expected, url)
        ):
            return "CREDENTIAL_SNAPSHOT_MISMATCH"
    if _unobservable(records, auth_store=auth_store) or any(
        r["response"]["status"] != 200 for r in (owner, requester_own)
    ):
        return "NOT_OBSERVABLE"
    if evidence_mode == "body_digest" and _empty_baseline(owner, requester_own):
        # An empty baseline proves no readable object; a digest match or a denial
        # against it can decide neither FAIL nor PASS.
        return "NOT_OBSERVABLE"
    if any(_challenge_reason(record) for record in records):
        return "CHALLENGE_RESPONSE_NOT_DATA"
    if evidence_mode == "json_object":
        owner_object = resolve_pointer(_json_body(owner), pointer)
        requester_object = resolve_pointer(_json_body(requester_own), pointer)
        if not all(
            type(v) in (str, int) and str(v).strip() for v in (owner_object, requester_object)
        ):
            return "OBJECT_ID_UNOBSERVED"
        if str(owner_object) == str(requester_object):
            return "CONFLICTING_CONTEXT"
        if (
            str(_request_value(owner, args)) != str(owner_object)
            or str(_request_value(requester_own, args)) != str(requester_object)
        ):
            return "BASELINE_OBJECT_MISMATCH"
    else:
        owner_object = _request_value(owner, args)
        requester_object = _request_value(requester_own, args)
        if not all(
            type(v) in (str, int) and str(v).strip() for v in (owner_object, requester_object)
        ):
            return "OBJECT_ID_UNOBSERVED"
        if str(owner_object) == str(requester_object):
            return "CONFLICTING_CONTEXT"
        try:
            payload_observed = all(
                _digest_payload_observed(r, args) for r in (owner, requester_own)
            )
        except RecursionError:
            # A baseline nested deeper than the parser accepts cannot show a distinct object,
            # as `_same_baseline_body` also concludes for it.
            return "CONFLICTING_CONTEXT"
        if not payload_observed:
            return "OBJECT_PAYLOAD_UNOBSERVED"
        # Checked after the payload: an envelope with no object data is named as such even
        # when both baselines also collapse to one body once volatile keys are dropped.
        if _same_baseline_body(owner, requester_own):
            return "CONFLICTING_CONTEXT"
    if (
        str(_request_value(cross, args)) != str(owner_object)
        or cross["request"]["url"] != owner["request"]["url"]
    ):
        return "CONFLICTING_CONTEXT"
    access = (
        auth_store.object_access(owner_context, owner_object),
        auth_store.object_access(requester_context, requester_object),
        auth_store.object_access(requester_context, owner_object),
    )
    control: dict | None = None
    if "unknown" in access:
        # A partial inventory is still the operator's word: whatever it does state about
        # these principals and objects is honored before ownership is derived. Derivation only
        # fills the gaps it leaves; it never overrides a stated grant or a stated owner.
        if access[2] in {"owner", "delegated"}:
            # The requester is known to own or be delegated the target: never unauthorized.
            return "AUTHORIZED_ACCESS"
        if any(value not in {"owner", "unknown"} for value in access[:2]) or (
            auth_store.object_access(owner_context, requester_object) in {"owner", "delegated"}
        ):
            # A baseline object the inventory assigns elsewhere, or an owner known to hold the
            # requester's object, contradicts the disjoint ownership the derivation asserts.
            return "CONFLICTING_CONTEXT"
        basis = OWNERSHIP_BASELINES
        found = _anonymous_control(cross["request"]["url"], controls, run_id)
        if isinstance(found, str):
            return found
        control = found
    elif access[:2] != ("owner", "owner"):
        return "CONFLICTING_CONTEXT"
    elif access[2] != "none":
        return "AUTHORIZED_ACCESS"
    else:
        basis = OWNERSHIP_INVENTORY

    status = cross["response"]["status"]
    # A denial is judged on its own body below; only a success is compared as an exposure.
    exposed = None if status in ATTESTED_DENIED else (
        _body_object(cross, pointer)
        if evidence_mode == "json_object"
        else _same_exposed_body(owner, cross)
    )
    if status in ATTESTED_DENIED:
        if (
            evidence_mode == "json_object" and _body_object(cross, pointer) == owner_object
        ) or (evidence_mode == "body_digest" and _denied_body_conflicts(owner, cross)):
            return "CONFLICTING"
        verdict, code = Verdict.PASS, "BOLA_CASE_DENIED_IN_SCOPE"
        reason = (
            f"호스트가 신원을 확인한 비소유자 주체의 요청이 HTTP {status}로 차단되고 "
            "대상 객체가 노출되지 않음."
        )
        scope = ("이 객체와 이 요청자, GET 한 건에 한정된 판정이며 경로 전체의 통과가 아님",)
    elif 200 <= status < 300 and (
        (evidence_mode == "json_object" and exposed == owner_object)
        or (evidence_mode == "body_digest" and exposed is True)
    ):
        if evidence_mode == "json_object" and not _owner_view_corroborated(owner, cross):
            return "OWNER_VIEW_NOT_CORROBORATED"
        verdict = Verdict.FAIL
        code = (
            "BOLA_CASE_FILE_READ_CONFIRMED"
            if evidence_mode == "body_digest"
            else "BOLA_CASE_READ_CONFIRMED"
        )
        reason = "호스트가 신원을 확인한 비소유자 주체의 인증으로 소유자 객체가 반환됨."
        scope = ()
    else:
        return "SUSPECTED_UNCONFIRMED"
    ownership = (
        ("객체 소유권은 등록된 운영자 객체 인벤토리 기준",)
        if basis == OWNERSHIP_INVENTORY else (
            "객체 소유권은 운영자 명부가 아니라 호스트가 신원을 확인한 두 주체의 서로 다른 "
            "인증 기준 응답과 비인증 요청 거부에서 도출함",
            "업무상 사용자 간 공유·위임되는 자원일 가능성은 운영자 인벤토리 없이 배제하지 못함",
        )
    )
    return Finding(
        check="bola",
        verdict=verdict,
        title="BOLA/IDOR 범용 객체 수준 인가 점검",
        target="BOLA case",
        rationale=reason,
        evidence=tuple(ref for record in records if (ref := _evidence(record)) is not None),
        remediation=(
            "모든 객체 읽기·변경 경로에서 인증 주체와 객체 소유권 또는 명시적 위임 "
            "권한을 서버 측 조회 조건으로 함께 검사한다."
        ),
        reason_code=code,
        limitations=(
            "요청 주체는 사이트의 신원 응답을 호스트가 게시한 값이며 운영자 계정 명부와 "
            "대조한 것은 아님",
            *ownership,
            *scope,
        ),
        collection={
            READ_ATTESTATION_KEY: {
                "status": "attested",
                "principal_basis": "host_published_identity",
                "ownership_basis": basis,
                **(
                    {
                        "anonymous_control_transaction_id": control["transaction_id"],
                        "anonymous_control_status": control["response"]["status"],
                    }
                    if control is not None else {}
                ),
            },
        },
    )


# Codes `chain_evaluation` can carry. The coverage ledger decides which of them close a unit.
CHAIN_EVALUATION_CODES = frozenset({
    "BOLA_CASE_DENIED_IN_SCOPE", "BOLA_CASE_READ_CONFIRMED", "BOLA_CASE_FILE_READ_CONFIRMED",
    "CONFLICTING", "OWNER_VIEW_NOT_CORROBORATED", "SUSPECTED_UNCONFIRMED",
    "CHALLENGE_RESPONSE_NOT_DATA", "PUBLIC_OR_SHARED_RESOURCE",
})


def evaluate_case(
    records: list[dict], args: dict[str, Any], auth_store: AuthContextStore
) -> Finding:
    """Public verdict plus, for a read case, how far the request chain was evaluated.

    The verdict, reason code and return order are those of `_public_verdict`. The marker in
    `collection["chain_evaluation"]` is computed independently of the branch the public result
    came from: the ownership inventory lookup returns early for every run without a registered
    inventory, yet the three requests were sent and the cross response can be evaluated.
    """
    finding = _public_verdict(records, args, auth_store)
    if args.get("operation") != "read":
        return finding
    try:
        marker = _chain_evaluation(records, args, auth_store)
    except (AttributeError, KeyError, IndexError, TypeError, ValueError, RecursionError):
        marker = ""
    if not marker:
        return finding
    return replace(
        finding, collection={**(finding.collection or {}), "chain_evaluation": marker}
    )


def _read_contexts_bound(
    records: list[dict], args: dict[str, Any], auth_store: AuthContextStore
) -> bool:
    """The authentication-context checks of `_public_verdict`, as one predicate."""
    owner, requester_own, cross = records[:3]
    owner_context = args["owner_context_id"]
    requester_context = args["requester_context_id"]
    for record in records:
        request = record.get("request")
        if not isinstance(request, dict):
            return False
        principal = request.get("auth_context_id")
        if not isinstance(principal, str) or not auth_store.exists(principal):
            return False
        url = resolve_http_url(request.get("url"))
        parts = urlsplit(url) if url else None
        if (
            not parts
            or f"{parts.scheme}://{parts.netloc}" != auth_store.metadata(principal)["origin"]
        ):
            return False
    if len({auth_store.metadata(r["request"]["auth_context_id"])["origin"] for r in records}) != 1:
        return False
    if (
        owner["request"].get("auth_context_id") != owner_context
        or requester_own["request"].get("auth_context_id") != requester_context
        or cross["request"].get("auth_context_id") != requester_context
    ):
        return False
    if len(records) == 4:
        bystander_context = args.get("bystander_context_id", "")
        if not bystander_context:
            return False
        try:
            relations = {
                auth_store.credential_relation(owner_context, bystander_context),
                auth_store.credential_relation(requester_context, bystander_context),
            }
        except AuthContextError:
            return False
        if relations & {"same", "unverified"}:
            return False
        if records[3]["request"].get("auth_context_id") != bystander_context:
            return False
    return True


def _chain_evaluation(
    records: list[dict], args: dict[str, Any], auth_store: AuthContextStore
) -> str:
    """Evaluation code of the cross response, or "" when a precondition does not hold."""
    if len(records) not in {3, 4} or not _read_contexts_bound(records, args, auth_store):
        return ""
    owner, requester_own, cross = records[:3]
    bystander = records[3] if len(records) == 4 else None
    evidence_mode = args.get("evidence_mode", "json_object")
    if evidence_mode == "json_object" and not args.get("object_pointer"):
        return ""
    # 1. Every response is observable. A success without `no-store` still is: the requests
    # were sent, and why no verdict follows lies in the target's response.
    if _unobservable(records, require_no_store=False, auth_store=auth_store):
        return ""
    # 2. Both baselines are normal reads, and in digest mode non-empty: an empty baseline
    # proves no readable object, so neither a match nor a denial against it is decided.
    if any(r["response"]["status"] != 200 for r in (owner, requester_own)):
        return ""
    if evidence_mode == "body_digest" and _empty_baseline(owner, requester_own):
        return ""
    # 3. Two distinct objects.
    try:
        if evidence_mode == "json_object":
            owner_object = resolve_pointer(_json_body(owner), args["object_pointer"])
            requester_object = resolve_pointer(_json_body(requester_own), args["object_pointer"])
        else:
            owner_object = _request_value(owner, args)
            requester_object = _request_value(requester_own, args)
    except (PointerError, ValueError, KeyError, IndexError, TypeError):
        return ""
    if not all(type(v) in (str, int) and str(v).strip() for v in (owner_object, requester_object)):
        return ""
    if str(owner_object) == str(requester_object):
        return ""
    # 4. Digest mode reads the object IDs from the request URLs. Two guessed IDs answered by
    # one shared body (an SPA shell, a common error page) are not two observed objects.
    if evidence_mode == "body_digest" and _same_baseline_body(owner, requester_own):
        return ""
    # 5. The cross request targets the owner's object.
    try:
        requested_object = _request_value(cross, args)
    except (ValueError, PointerError, KeyError, IndexError, TypeError):
        return ""
    if str(requested_object) != str(owner_object):
        return ""
    # 6. Evaluate the cross response.
    if any(_challenge_reason(record) for record in records):
        return "CHALLENGE_RESPONSE_NOT_DATA"
    cross_status = cross["response"]["status"]
    if cross_status in DENIED:
        if (
            evidence_mode == "json_object"
            and _body_object(cross, args["object_pointer"]) == owner_object
        ) or (evidence_mode == "body_digest" and _denied_body_conflicts(owner, cross)):
            return "CONFLICTING"
        return "BOLA_CASE_DENIED_IN_SCOPE"
    if 200 <= cross_status < 300:
        exposed = (
            _body_object(cross, args["object_pointer"])
            if evidence_mode == "json_object"
            else _same_exposed_body(owner, cross)
        )
        if exposed == owner_object or exposed is True:
            if evidence_mode == "json_object" and not _owner_view_corroborated(owner, cross):
                return "OWNER_VIEW_NOT_CORROBORATED"
            if bystander is not None and _bystander_can_read(
                owner, bystander, args, evidence_mode, owner_object
            ):
                return "PUBLIC_OR_SHARED_RESOURCE"
            return (
                "BOLA_CASE_FILE_READ_CONFIRMED"
                if evidence_mode == "body_digest"
                else "BOLA_CASE_READ_CONFIRMED"
            )
    return "SUSPECTED_UNCONFIRMED"


def _public_verdict(
    records: list[dict], args: dict[str, Any], auth_store: AuthContextStore
) -> Finding:
    owner, requester_own, cross = records[:3]
    owner_context = args["owner_context_id"]
    requester_context = args["requester_context_id"]
    target = "BOLA case"
    evidence = tuple(ref for record in records if (ref := _evidence(record)) is not None)

    def result(
        verdict: Verdict,
        code: str,
        reason: str,
        *,
        missing: tuple[str, ...] = (),
        limitations: tuple[str, ...] = (),
        next_checks: tuple[str, ...] = (),
    ) -> Finding:
        # HTTP captures do not attest which registered principal sent a request.
        if verdict in {Verdict.PASS, Verdict.FAIL}:
            verdict = Verdict.REVIEW
            code = "AUTHENTICATION_UNVERIFIED"
            reason = "저장된 요청의 인증 주체를 독립적으로 확인할 수 없음"
            missing = ("각 요청과 실제 인증 주체를 연결하는 수집 근거",)
            limitations = ()
            next_checks = ()
        return Finding(
            check="bola",
            verdict=verdict,
            title="BOLA/IDOR 범용 객체 수준 인가 점검",
            target=target,
            rationale=reason,
            evidence=evidence,
            remediation=(
                "모든 객체 읽기·변경 경로에서 인증 주체와 객체 소유권 또는 명시적 위임 "
                "권한을 서버 측 조회 조건으로 함께 검사한다."
            ),
            reason_code=code,
            missing_evidence=missing,
            limitations=(
                "등록된 인증 문맥과 실제 요청의 연결은 확인되지 않음",
                *limitations,
            ),
            next_checks=next_checks,
        )

    def review(code: str, reason: str, *missing: str) -> Finding:
        return result(Verdict.REVIEW, code, reason, missing=tuple(missing or (reason,)))

    for record in records:
        request = record.get("request")
        if not isinstance(request, dict):
            return review("NOT_OBSERVABLE", "요청 기록 누락")
        principal = request.get("auth_context_id")
        if not isinstance(principal, str) or not auth_store.exists(principal):
            return review("AUTHENTICATION_UNVERIFIED", "요청의 등록 인증 주체를 확인할 수 없음")
        url = resolve_http_url(request.get("url"))
        parts = urlsplit(url) if url else None
        if (
            not parts
            or f"{parts.scheme}://{parts.netloc}" != auth_store.metadata(principal)["origin"]
        ):
            return review("CONFLICTING_CONTEXT", "요청 URL과 인증 문맥의 origin 불일치")
    if len({auth_store.metadata(r["request"]["auth_context_id"])["origin"] for r in records}) != 1:
        return review("CONFLICTING_CONTEXT", "증거의 origin 불일치")
    if owner["request"].get("auth_context_id") != owner_context:
        return review("CONFLICTING_CONTEXT", "소유자 기준 요청의 인증 문맥 불일치")
    if requester_own["request"].get("auth_context_id") != requester_context:
        return review("CONFLICTING_CONTEXT", "요청자 기준 요청의 인증 문맥 불일치")
    if cross["request"].get("auth_context_id") != requester_context:
        return review("CONFLICTING_CONTEXT", "교차 요청이 비소유자 인증 문맥을 사용하지 않음")
    bystander = records[3] if args["operation"] == "read" and len(records) == 4 else None
    if bystander is not None:
        bystander_context = args.get("bystander_context_id", "")
        if not bystander_context:
            return review("CONFLICTING_CONTEXT", "제3 사용자 인증 문맥 ID가 누락됨")
        try:
            owner_relation = auth_store.credential_relation(owner_context, bystander_context)
            requester_relation = auth_store.credential_relation(
                requester_context, bystander_context
            )
        except AuthContextError:
            return review("CONFLICTING_CONTEXT", "등록되지 않은 제3 사용자 문맥")
        if "same" in {owner_relation, requester_relation}:
            return review("CONFLICTING_CONTEXT", "제3 사용자 인증 문맥이 독립적이지 않음")
        if "unverified" in {owner_relation, requester_relation}:
            return review(
                "AUTHENTICATION_UNVERIFIED", "제3 사용자의 독립된 인증 주체를 확인할 수 없음"
            )
        if bystander["request"].get("auth_context_id") != bystander_context:
            return review("CONFLICTING_CONTEXT", "제3 사용자 인증 문맥이 독립적이지 않음")
    evidence_mode = args.get("evidence_mode", "json_object")
    if evidence_mode == "json_object" and not args.get("object_pointer"):
        return review("OBJECT_ID_UNOBSERVED", "JSON 점검에는 object_pointer가 필요함")
    if args["operation"] == "write" and evidence_mode != "json_object":
        return review("STATE_EVIDENCE_MISSING", "변경형 점검은 JSON 상태 증거가 필요함")
    problem = _unobservable(
        records, require_no_store=evidence_mode == "json_object", auth_store=auth_store
    )
    if problem:
        return review("NOT_OBSERVABLE", problem)
    if any(r["response"]["status"] != 200 for r in (owner, requester_own)):
        return review("NOT_OBSERVABLE", "기준 응답이 정상 조회를 입증하지 못함")
    if evidence_mode == "body_digest" and _empty_baseline(owner, requester_own):
        return review(
            "NOT_OBSERVABLE", "기준 응답 본문이 비어 있어 객체 노출 여부를 확인할 수 없음"
        )
    challenge = next(
        (reason for record in records if (reason := _challenge_reason(record))),
        "",
    )
    if challenge:
        return review(
            "CHALLENGE_RESPONSE_NOT_DATA",
            f"WAF·Rate-limit·인증 Challenge 응답으로 판정할 수 없음: {challenge}",
            "Challenge가 없는 정상 요청·응답",
        )
    try:
        if evidence_mode == "json_object":
            owner_object = resolve_pointer(_json_body(owner), args["object_pointer"])
            requester_object = resolve_pointer(_json_body(requester_own), args["object_pointer"])
        else:
            owner_object = _request_value(owner, args)
            requester_object = _request_value(requester_own, args)
    except (PointerError, ValueError, KeyError, IndexError, TypeError):
        return review("OBJECT_ID_UNOBSERVED", "기준 객체 식별자가 누락됨", "두 주체의 객체 식별자")
    if not all(type(v) in (str, int) and str(v).strip() for v in (owner_object, requester_object)):
        return review("OBJECT_ID_UNOBSERVED", "기준 객체 식별자가 유효하지 않음")
    if str(owner_object) == str(requester_object):
        return review("CONFLICTING_CONTEXT", "두 기준 요청이 같은 객체를 반환함")
    access = (
        auth_store.object_access(owner_context, owner_object),
        auth_store.object_access(requester_context, requester_object),
        auth_store.object_access(requester_context, owner_object),
    )
    if "unknown" in access:
        return review(
            "AUTHORIZATION_UNKNOWN",
            "신뢰된 소유·위임 객체 인벤토리가 등록되지 않음",
            "두 주체의 전체 소유·위임 객체 인벤토리",
        )
    if access[0] != "owner" or access[1] != "owner":
        return review("CONFLICTING_CONTEXT", "기준 응답과 등록된 객체 소유권이 일치하지 않음")
    if access[2] in {"owner", "delegated"}:
        return review("AUTHORIZED_ACCESS", "요청자에게 대상 객체의 소유 또는 위임 권한이 있음")
    try:
        requested_object = _request_value(cross, args)
    except (ValueError, PointerError, KeyError, IndexError, TypeError):
        return review(
            "TARGET_ID_UNOBSERVED", "대상 식별자가 누락됨", "교차 요청의 대상 객체 식별자"
        )
    if str(requested_object) != str(owner_object):
        return review("CONFLICTING_CONTEXT", "교차 요청의 객체 ID가 소유자 기준 객체와 다름")

    cross_status = cross["response"]["status"]
    if args["operation"] == "read":
        if cross_status in DENIED:
            if (
                evidence_mode == "json_object"
                and _body_object(cross, args["object_pointer"]) == owner_object
            ):
                return review("CONFLICTING", "차단 응답 본문에 소유자 객체가 포함됨")
            if evidence_mode == "body_digest" and _denied_body_conflicts(owner, cross):
                return review(
                    "CONFLICTING",
                    "차단 응답 본문이 소유자 본문과 같거나 비교할 수 없어 차단을 확정하지 못함",
                )
            return result(
                Verdict.PASS,
                "BOLA_CASE_DENIED_IN_SCOPE",
                f"비소유자 요청이 HTTP {cross_status}로 차단되고 대상 객체가 노출되지 않음.",
            )
        if 200 <= cross_status < 300:
            exposed = (
                _body_object(cross, args["object_pointer"])
                if evidence_mode == "json_object"
                else _same_exposed_body(owner, cross)
            )
            if exposed == owner_object or exposed is True:
                if evidence_mode == "json_object" and not _owner_view_corroborated(owner, cross):
                    return review(
                        "OWNER_VIEW_NOT_CORROBORATED",
                        "교차 응답의 객체 ID는 일치하지만 소유자 원본 응답과 "
                        "내용이 충분히 일치하지 않음",
                        "소유자 원본 객체와 교차 응답의 동일 객체 내용",
                    )
                if bystander is not None and _bystander_can_read(
                    owner, bystander, args, evidence_mode, owner_object
                ):
                    return review(
                        "PUBLIC_OR_SHARED_RESOURCE",
                        "독립된 제3 사용자도 같은 객체를 읽어 공개·공유 자원 "
                        "가능성을 배제할 수 없음",
                        "업무 정책상 소유자 전용 객체라는 근거",
                    )
                return result(
                    Verdict.FAIL,
                    (
                        "BOLA_CASE_FILE_READ_CONFIRMED"
                        if evidence_mode == "body_digest"
                        else "BOLA_CASE_READ_CONFIRMED"
                    ),
                    (
                        "비소유자 인증으로 소유자 파일과 동일한 본문이 반환됨."
                        if evidence_mode == "body_digest"
                        else "비소유자 인증으로 소유자 객체가 반환됨."
                    ),
                )
        return review("SUSPECTED_UNCONFIRMED", "교차 응답에서 대상 객체 노출을 확정하지 못함")

    state_pointer = args.get("state_pointer", "")
    if not state_pointer:
        return review("STATE_EVIDENCE_MISSING", "변경형 점검에는 state_pointer가 필요함")
    if cross["request"]["method"] not in WRITE_METHODS:
        return review("CONFLICTING_CONTEXT", "write 점검의 교차 요청이 변경 메서드가 아님")
    followup = records[3]
    if (
        followup["request"]["method"] != "GET"
        or followup["request"].get("auth_context_id") != owner_context
    ):
        return review("CONFLICTING_CONTEXT", "소유자 사후 조회의 메서드 또는 인증 문맥 불일치")
    try:
        original = resolve_pointer(_json_body(owner), state_pointer)
        after = resolve_pointer(_json_body(followup), state_pointer)
    except (PointerError, ValueError, KeyError, IndexError, TypeError):
        return review("STATE_EVIDENCE_MISSING", "상태 값이 누락됨", "변경 전·후 상태 값")
    if cross_status in DENIED and after == original:
        return result(
            Verdict.PASS,
            "BOLA_CASE_WRITE_DENIED_IN_SCOPE",
            f"비소유자 변경이 HTTP {cross_status}로 차단되고 상태가 유지됨.",
        )
    if not (200 <= cross_status < 300) or after == original:
        return review("SUSPECTED_UNCONFIRMED", "성공적인 비인가 상태 변경을 확인하지 못함")

    restored = False
    if len(records) == 6:
        restore, restore_verify = records[4:]
        try:
            restore_target = _request_value(restore, args)
            restored = (
                restore["request"]["method"] in WRITE_METHODS
                and restore["request"].get("auth_context_id") == owner_context
                and str(restore_target) == str(owner_object)
                and 200 <= restore["response"]["status"] < 300
                and restore_verify["request"]["method"] == "GET"
                and restore_verify["request"].get("auth_context_id") == owner_context
                and resolve_pointer(_json_body(restore_verify), state_pointer) == original
            )
        except (ValueError, PointerError, KeyError, IndexError, TypeError):
            restored = False
    limitations = () if restored else ("원상복구 성공이 확인되지 않아 즉시 수동 복구 필요",)
    next_checks = (
        ("원래 상태를 소유자 인증으로 복구하고 재조회",)
        if not restored
        else ("같은 객체의 다른 변경·삭제 메서드 점검",)
    )
    return result(
        Verdict.FAIL,
        "BOLA_CASE_WRITE_CONFIRMED",
        "비소유자 요청 후 소유자 사후 조회에서 실제 상태 변경이 확인됨.",
        limitations=limitations,
        next_checks=next_checks,
    )


def _request_value(record: dict, args: dict[str, Any]) -> Any:
    request = record["request"]
    location = args["location"]
    if location == "path":
        segments = [value for value in urlsplit(request["url"]).path.split("/") if value]
        index = args.get("path_index")
        if index is None:
            raise ValueError("path location requires path_index")
        return segments[index]
    if location in {"query", "form"}:
        name, occurrence = args.get("name"), args.get("occurrence", 0)
        source = (
            urlsplit(request["url"]).query
            if location == "query"
            else request.get("body", {}).get("text", "")
        )
        values = [value for key, value in parse_qsl(source) if key == name]
        if not name or occurrence >= len(values):
            raise ValueError(f"{location} location requires an existing name and occurrence")
        return values[occurrence]
    if location == "header":
        name = args.get("name", "")
        if name.lower() in SECRET_HEADERS:
            raise ValueError("secret headers cannot be object identifier locations")
        values = [
            item["value"]
            for item in request.get("headers", [])
            if item["name"].lower() == name.lower()
        ]
        if len(values) != 1:
            raise ValueError("header location requires exactly one matching header")
        return values[0]
    pointer = args.get("pointer", "")
    if location == "graphql" and not pointer.startswith("/variables/"):
        raise ValueError("GraphQL pointer must start with /variables/")
    try:
        document = json.loads(request.get("body", {}).get("text", ""))
    except json.JSONDecodeError as exc:
        raise ValueError("request body is not JSON") from exc
    return resolve_pointer(document, pointer)


def _json_body(record: dict) -> Any:
    try:
        return json.loads(record["response"]["body"]["text"])
    except (json.JSONDecodeError, TypeError, KeyError) as exc:
        raise ValueError("BOLA verifier requires JSON response evidence") from exc


def _body_object(record: dict, pointer: str) -> Any:
    try:
        return resolve_pointer(_json_body(record), pointer)
    except (ValueError, PointerError):
        return None


def _digest_payload_observed(record: dict, args: dict[str, Any]) -> bool:
    """Whether a body_digest baseline carries object data beyond echoing its own request.

    Non-JSON bodies (files) are compared by digest only. A JSON body must hold at least one
    non-empty scalar that is not the requested URL, path, path segment or object identifier,
    not a trivial status value, and not under a status/meta/pagination envelope key; an
    empty object/collection, a static envelope or a bare echo cannot show whose object it is.
    """
    text = record["response"]["body"]["text"]
    try:
        document = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return True
    url = record["request"]["url"]
    parts = urlsplit(url)
    echoes = {
        url, parts.path, unquote(parts.path), parts.path.rstrip("/"),
        unquote(parts.path).rstrip("/"), str(_request_value(record, args)).strip(),
        *(segment for segment in parts.path.split("/") if segment),
        *(unquote(segment) for segment in parts.path.split("/") if segment),
        *(value for _, value in parse_qsl(parts.query)),
    }
    return _json_has_payload(document, echoes)


# Envelope keys whose values describe the response or the request, not the object read.
_DIGEST_ENVELOPE_KEYS = frozenset({
    "status", "code", "message", "msg", "success", "ok", "error", "errors",
    "detail", "path", "url", "uri", "href", "self", "method", "timestamp", "time",
    "request_id", "requestid", "trace_id", "traceid", "meta", "metadata", "page",
    "pagination", "paging", "links", "_links", "size", "total", "count", "offset",
    "limit", "version",
})
# Scalars a static envelope returns whatever object was addressed. "result" is deliberately not
# an envelope key: `{"result": [...]}` carries data, while `"result": "ok"`/`true` stays
# trivial through these values.
_DIGEST_TRIVIAL_VALUES = frozenset({
    "ok", "success", "succeeded", "true", "false", "null", "none", "0", "200", "done",
})


def _json_has_payload(value: Any, echoes: set[str]) -> bool:
    # An explicit stack: a deeply nested body must not raise RecursionError here.
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(
                child for key, child in item.items()
                if str(key).strip().lower() not in _DIGEST_ENVELOPE_KEYS
                and str(key).strip().lower() not in VOLATILE_JSON_KEYS
            )
        elif isinstance(item, list):
            stack.extend(item)
        elif item is not None and not isinstance(item, bool):
            text = str(item).strip()
            if text and text not in echoes and text.lower() not in _DIGEST_TRIVIAL_VALUES:
                return True
    return False


def _same_raw_body(left: dict, right: dict) -> bool:
    """Byte-identical, non-empty response bodies (stored sha256 and size, or the text's)."""
    left_body = left["response"]["body"]
    right_body = right["response"]["body"]
    left_digest = (
        left_body.get("sha256") or hashlib.sha256(left_body.get("text", "").encode()).hexdigest()
    )
    right_digest = (
        right_body.get("sha256") or hashlib.sha256(right_body.get("text", "").encode()).hexdigest()
    )
    return bool(left_body.get("bytes", len(left_body.get("text", "")))) and (
        left_digest == right_digest and left_body.get("bytes") == right_body.get("bytes")
    )


class _JsonNumber(str):
    """A JSON number kept as its exact source text (`1.0`, `1.00` and `1` stay distinct)."""


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _strict_json(text: Any) -> Any:
    """Parse JSON without losing anything two different bodies could differ in.

    Duplicate keys and NaN/Infinity raise ValueError; numbers keep their source text.
    """
    if not isinstance(text, str):
        raise ValueError("response body is not text")
    return json.loads(
        text,
        object_pairs_hook=_unique_pairs,
        parse_float=_JsonNumber,
        parse_int=_JsonNumber,
        parse_constant=_reject_constant,
    )


def _digest_root(value: Any) -> Any:
    """The body without per-response envelope keys on its root object; nothing nested changes."""
    if isinstance(value, dict):
        return {
            key: child for key, child in value.items()
            if key.lower() not in DIGEST_VOLATILE_ROOT_KEYS
        }
    return value


class _Piece(str):
    """Literal output text on the `_typed_text` stack, as opposed to a JSON value."""


def _typed_text(value: Any) -> str:
    """Canonical text of a JSON value tagged by type, so 1, 1.0, "1" and true never collide.

    Built with an explicit stack rather than recursion, so nesting depth cannot raise
    RecursionError once the parser has accepted the body. Object keys are sorted; every string
    is JSON-escaped, so tags and separators cannot be forged by content.
    """
    out: list[str] = []
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, _Piece):
            out.append(item)
        elif isinstance(item, dict):
            parts: list[Any] = [_Piece("o{")]
            for index, (key, child) in enumerate(sorted(item.items())):
                prefix = "," if index else ""
                parts += [_Piece(prefix + json.dumps(key, ensure_ascii=False) + ":"), child]
            parts.append(_Piece("}"))
            stack.extend(reversed(parts))
        elif isinstance(item, list):
            parts = [_Piece("a[")]
            for index, child in enumerate(item):
                parts += [*((_Piece(","),) if index else ()), child]
            parts.append(_Piece("]"))
            stack.extend(reversed(parts))
        elif item is None:
            out.append("n")
        elif isinstance(item, bool):
            out.append("b:true" if item else "b:false")
        elif isinstance(item, _JsonNumber):
            out.append("d:" + json.dumps(str(item)))
        else:
            out.append("s:" + json.dumps(item, ensure_ascii=False))
    return "".join(out)


def _digest_json(record: dict) -> tuple[Any, str] | None:
    """The body_digest view of a JSON body and its canonical text, or None.

    None when the body is not JSON, or is JSON a lossless comparison cannot hold (duplicate
    keys, NaN/Infinity): the caller then compares raw digest and size only. RecursionError
    from a body nested deeper than the parser accepts propagates, so each caller can fail
    closed instead of treating the body as an opaque file.
    """
    try:
        value = _digest_root(_strict_json(record["response"]["body"]["text"]))
    except (ValueError, TypeError, KeyError):
        return None
    return value, _typed_text(value)


def _lenient_json_root(record: dict) -> tuple[bool, Any]:
    """Whether the body parses as JSON at all (`json.loads`), and its root-stripped value.

    RecursionError propagates: a body too deep to parse is not shown to be a non-JSON file.
    """
    try:
        return True, _digest_root(_json_body(record))
    except ValueError:
        return False, None


def _canonical_json(record: dict) -> tuple[Any, str] | None:
    """json_object view: the body without volatile keys at any depth, or None if not JSON."""
    try:
        value = _normalized_json(_json_body(record))
    except ValueError:
        return None
    return value, json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _has_nonempty_normalized_payload(value: Any) -> bool:
    """Whether a normalized JSON value still holds a non-empty scalar (not just `{}`/`[]`).

    Walks an explicit stack, so a deeply nested body cannot raise RecursionError here.
    """
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif item is not None and str(item).strip():
            return True
    return False


def _same_baseline_body(owner: dict, requester_own: dict) -> bool:
    """Whether two body_digest baselines show one body, so not two distinct objects.

    Fails toward "same": bodies that differ only in root envelope keys (cursors, request IDs,
    response timestamps) are the same body even when nothing is left after normalization, so
    per-request noise cannot fake two distinct baselines. Non-JSON bodies compare by digest and
    size. A baseline nested deeper than the parser accepts (RecursionError) is indeterminate
    and counts as the same body: it cannot show a second, distinct object.
    """
    if _same_raw_body(owner, requester_own):
        return True
    try:
        left, right = _digest_json(owner), _digest_json(requester_own)
    except RecursionError:
        return True
    return left is not None and right is not None and left[1] == right[1]


def _same_exposed_body(owner: dict, other: dict) -> bool:
    """Whether a body_digest cross or bystander response returned the owner's body.

    Fails toward "not exposed": two JSON bodies match after dropping root envelope keys only
    when object data remains (`{"items": [...]}`), never when both reduce to `{}`/`[]`, and
    a byte-identical JSON shell (`{"items": []}`) is no exposure either. Non-JSON bodies
    (files, HTML, text) and JSON a lossless parse rejects compare by digest and size only.
    A body nested deeper than the parser accepts (RecursionError) is never exposed: it is
    neither shown to hold object data nor shown to be an opaque file. Only for the cross
    response is "not exposed" the cautious answer; `_bystander_can_read` reads the same
    comparison with the opposite polarity.
    """
    try:
        return _same_exposed_parsed(owner, other)
    except RecursionError:
        return False


def _denied_body_conflicts(owner: dict, cross: dict) -> bool:
    """Whether a denied body_digest cross response cannot stand as a denial.

    A denial must show a body other than the owner's, so this asks the baseline question,
    whose doubt falls on "same": byte-identical bodies (even an empty JSON shell such as
    `{"items": []}`), bodies equal once root envelope keys are dropped, and bodies nested
    deeper than the parser accepts all conflict and never attest a PASS. The exposure
    comparison is unfit here: it requires surviving object data and answers "not exposed"
    when in doubt, which is cautious only for a success.
    """
    if _empty_body(owner) and _empty_body(cross):
        # Defense in depth: callers reject an empty owner baseline before asking this.
        return True
    return _same_baseline_body(owner, cross)


def _empty_body(record: dict) -> bool:
    """A captured body that is empty or whitespace only."""
    return not record["response"]["body"]["text"].strip()


def _empty_baseline(owner: dict, requester_own: dict) -> bool:
    """Whether either body_digest baseline is empty, which proves no readable object."""
    return _empty_body(owner) or _empty_body(requester_own)


def _same_exposed_parsed(owner: dict, other: dict) -> bool:
    """`_same_exposed_body` without a verdict for depth: RecursionError propagates."""
    if _same_raw_body(owner, other):
        strict = _digest_json(owner)
        if strict is not None:
            return _has_nonempty_normalized_payload(strict[0])
        parsed, value = _lenient_json_root(owner)
        return _has_nonempty_normalized_payload(value) if parsed else True
    left, right = _digest_json(owner), _digest_json(other)
    return (
        left is not None and right is not None and left[1] == right[1]
        and _has_nonempty_normalized_payload(left[0])
    )


def _owner_view_corroborated(owner: dict, cross: dict) -> bool:
    """교차 응답이 단순 ID 반사가 아니라 소유자의 실제 객체 보기와 같은지 확인한다."""
    left, right = _canonical_json(owner), _canonical_json(cross)
    if left is None or right is None or not _has_nonempty_normalized_payload(left[0]):
        return False
    return left[1] == right[1]


def _normalized_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _normalized_json(child)
            for key, child in sorted(value.items())
            if key.lower() not in VOLATILE_JSON_KEYS
        }
    if isinstance(value, list):
        return [_normalized_json(child) for child in value]
    return value


def _bystander_can_read(
    owner: dict,
    bystander: dict,
    args: dict[str, Any],
    evidence_mode: str,
    owner_object: Any,
) -> bool:
    response = bystander.get("response") or {}
    if not 200 <= response.get("status", 0) < 300:
        return False
    if evidence_mode == "body_digest":
        try:
            return _same_exposed_parsed(owner, bystander)
        except RecursionError:
            # Indeterminate: the bystander may have read the owner's object, so a FAIL is
            # withheld as a possibly public or shared resource.
            return True
    return _body_object(
        bystander, args["object_pointer"]
    ) == owner_object and _owner_view_corroborated(owner, bystander)


def _challenge_reason(record: dict) -> str:
    response = record.get("response") or {}
    status = response.get("status", 0)
    headers = {
        item.get("name", "").lower(): item.get("value", "").lower()
        for item in response.get("headers", [])
    }
    text = str(response.get("body", {}).get("text", "")).lower()[:20_000]
    if status in CHALLENGE_STATUS:
        return f"HTTP {status}"
    if "retry-after" in headers:
        return "Retry-After Header"
    marker = next((item for item in CHALLENGE_MARKERS if item in text), "")
    return marker


def _set_cookies_isolated(
    records: list[dict], set_cookies: list[str], auth_store: AuthContextStore | None
) -> bool:
    """True when no Set-Cookie of a response can have entered an auth context of the case.

    Every cookie must be plainly a non-credential cookie (`is_session_like_set_cookie`) and
    every request of the case must use a registered, header-authenticated context that no
    cookie may authenticate: `AuthContextStore.update_cookies` keeps such cookies out of
    those contexts, so the credential set and its snapshot stay what was sent. Without the
    store, an anonymous request, or any cookie-capable context, the case stays unobservable.
    """
    if auth_store is None or any(is_session_like_set_cookie(value) for value in set_cookies):
        return False
    for record in records:
        request = record.get("request")
        context_id = request.get("auth_context_id") if isinstance(request, dict) else None
        if not isinstance(context_id, str) or not context_id:
            return False
        if auth_store.cookie_auth_possible(context_id):
            return False
    return True


def _unobservable(
    records: list[dict], *, require_no_store: bool = True,
    auth_store: AuthContextStore | None = None,
) -> str:
    for record in records:
        response = record.get("response")
        execution = record.get("execution")
        if (
            not isinstance(response, dict)
            or _evidence(record) is None
            or not isinstance(execution, dict)
            or execution.get("timeout") is not False
            or execution.get("error", True) is not None
            or execution.get("redirects") != []
            or not isinstance(response.get("body"), dict)
            or response["body"].get("state") != "captured"
            or response["body"].get("truncated") is not False
            or not isinstance(response["body"].get("text"), str)
            or response["status"] == 206
        ):
            return "응답 누락·실행 오류·본문 잘림"
        if not isinstance(response.get("headers"), list) or not all(
            isinstance(h, dict)
            and isinstance(h.get("name"), str)
            and isinstance(h.get("value"), str)
            for h in response["headers"]
        ):
            return "응답 헤더 누락"
        headers = {item["name"].lower(): item["value"].lower() for item in response["headers"]}
        if "content-range" in headers:
            return "부분 응답"
        set_cookies = [
            item["value"] for item in response["headers"] if item["name"].lower() == "set-cookie"
        ]
        if set_cookies and not _set_cookies_isolated(records, set_cookies, auth_store):
            return "점검 중 세션 쿠키 변경으로 인증 문맥 혼선 가능"
        if (
            require_no_store
            and 200 <= response["status"] < 300
            and "no-store" not in {v.strip() for v in headers.get("cache-control", "").split(",")}
        ):
            return "성공 응답에 Cache-Control: no-store가 없어 캐시 반례를 배제할 수 없음"
    return ""


def _evidence(record: dict) -> EvidenceRef | None:
    response = record.get("response")
    status = response.get("status") if isinstance(response, dict) else None
    if type(status) is not int or not 100 <= status <= 599:
        return None
    return EvidenceRef(
        record["transaction_id"], "저장된 HTTP 상태", "/response/status", str(status)
    )
