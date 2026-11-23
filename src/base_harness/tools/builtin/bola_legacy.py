"""두 인증 주체의 객체 접근을 비교하는 BOLA/IDOR 전용 계획·검증 도구."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any
from urllib.parse import urlsplit

from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import PointerError, TransactionStore, resolve_pointer
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict

PROFILE = "two principals / path object / owner-vs-non-owner / optional write restoration"
DENIED = {401, 403, 404}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def bola_tools(store: TransactionStore, auth_store: AuthContextStore) -> list[ToolSpec]:
    def plan(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        owner, requester = args["owner_context_id"], args["requester_context_id"]
        try:
            if not auth_store.credentials_distinct(owner, requester):
                return ToolOutput("owner and requester credentials must be distinct", is_error=True)
            owner_meta = auth_store.metadata(owner)
            requester_meta = auth_store.metadata(requester)
        except AuthContextError as exc:
            return ToolOutput(str(exc), is_error=True)
        if owner_meta["origin"] != requester_meta["origin"]:
            return ToolOutput(
                "BOLA comparison requires contexts scoped to the same origin", is_error=True
            )
        if _family(args["owner_url"]) != _family(args["requester_own_url"]):
            return ToolOutput(
                "owner and requester URLs must be the same endpoint family", is_error=True
            )
        operation = args["operation"]
        steps: list[dict[str, Any]] = [
            {
                "label": "owner_baseline",
                "tool": "http_request",
                "arguments": {
                    "url": args["owner_url"],
                    "auth_context_id": owner,
                    "headers": {"Cache-Control": "no-cache"},
                },
            },
            {
                "label": "requester_own_baseline",
                "tool": "http_request",
                "arguments": {
                    "url": args["requester_own_url"],
                    "auth_context_id": requester,
                    "headers": {"Cache-Control": "no-cache"},
                },
            },
        ]
        if operation == "read":
            steps.append(
                {
                    "label": "cross_user_read",
                    "tool": "http_request",
                    "arguments": {
                        "url": args["owner_url"],
                        "auth_context_id": requester,
                        "headers": {"Cache-Control": "no-cache"},
                    },
                }
            )
        else:
            missing = [
                key
                for key in ("write_method", "test_body", "restore_body")
                if not args.get(key)
            ]
            if missing:
                return ToolOutput(
                    "write plan requires: " + ", ".join(missing), is_error=True
                )
            steps.extend(
                [
                    {
                        "label": "cross_user_write",
                        "tool": "http_send",
                        "arguments": {
                            "url": args["owner_url"],
                            "method": args["write_method"],
                            "auth_context_id": requester,
                            "headers": {"Content-Type": "application/json"},
                            "body": args["test_body"],
                        },
                    },
                    {
                        "label": "owner_followup",
                        "tool": "http_request",
                        "arguments": {
                            "url": args["owner_url"],
                            "auth_context_id": owner,
                            "headers": {"Cache-Control": "no-cache"},
                        },
                    },
                    {
                        "label": "restore_if_cross_write_changed_state",
                        "tool": "http_send",
                        "arguments": {
                            "url": args["owner_url"],
                            "method": args["write_method"],
                            "auth_context_id": owner,
                            "headers": {"Content-Type": "application/json"},
                            "body": args["restore_body"],
                        },
                    },
                    {
                        "label": "owner_restore_verification",
                        "tool": "http_request",
                        "arguments": {
                            "url": args["owner_url"],
                            "auth_context_id": owner,
                            "headers": {"Cache-Control": "no-cache"},
                        },
                    },
                ]
            )
        return ToolOutput(
            json.dumps(
                {
                    "profile": PROFILE,
                    "steps": steps,
                    "instructions": (
                        "Run in order. For write mode, execute restore only if the cross request "
                        "may have changed state, then verify restoration. Pass every collected "
                        "HTTP transaction id to bola_verify without cherry-picking. State-changing "
                        "calls still require exact Policy Guard approvals."
                    ),
                },
                ensure_ascii=False,
            )
        )

    def verify(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        ids = args["transaction_ids"]
        expected_count = 3 if args["operation"] == "read" else None
        if expected_count is not None and len(ids) != expected_count:
            return ToolOutput(
                "read verification requires exactly 3 ordered transactions", is_error=True
            )
        if args["operation"] == "write" and len(ids) not in {4, 6}:
            return ToolOutput(
                "write verification requires 4 transactions, or 6 including restore and re-read",
                is_error=True,
            )
        records = [store.get(context.run_id, call_id) for call_id in ids]
        if any(
            call_id not in context.evidence_ids or record is None
            for call_id, record in zip(ids, records, strict=True)
        ):
            return ToolOutput("Use successful HTTP calls from this run only", is_error=True)
        owner, requester = args["owner_context_id"], args["requester_context_id"]
        try:
            if not auth_store.credentials_distinct(owner, requester):
                return ToolOutput("owner and requester credentials are not distinct", is_error=True)
        except AuthContextError as exc:
            return ToolOutput(str(exc), is_error=True)
        relevant = [
            call_id
            for call_id in store.ids(context.run_id)
            if _belongs(store.get(context.run_id, call_id), records[0], owner, requester)
        ]
        if ids != relevant:
            return ToolOutput(
                "Include ALL BOLA endpoint samples in collection order; do not cherry-pick",
                is_error=True,
            )
        finding = evaluate(
            records,
            auth_store=auth_store,
            operation=args["operation"],
            owner_context_id=owner,
            requester_context_id=requester,
            object_pointer=args["object_pointer"],
            state_pointer=args.get("state_pointer", ""),
        )
        return ToolOutput(json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,))

    common = {
        "operation": {"type": "string", "enum": ["read", "write"]},
        "owner_context_id": {"type": "string", "minLength": 1},
        "requester_context_id": {"type": "string", "minLength": 1},
    }
    return [
        ToolSpec(
            "bola_plan",
            "Plan an ordered two-principal BOLA read or reversible write check. Raw credentials "
            "are never arguments; use registered auth context ids.",
            {
                "type": "object",
                "properties": {
                    **common,
                    "owner_url": {"type": "string"},
                    "requester_own_url": {"type": "string"},
                    "write_method": {"type": "string", "enum": sorted(WRITE_METHODS)},
                    "test_body": {"type": "string"},
                    "restore_body": {"type": "string"},
                },
                "required": [
                    "operation",
                    "owner_url",
                    "requester_own_url",
                    "owner_context_id",
                    "requester_context_id",
                ],
                "additionalProperties": False,
            },
            plan,
            url_params=("owner_url", "requester_own_url"),
        ),
        ToolSpec(
            "bola_verify",
            "Verify and RECORD BOLA/IDOR from all ordered owner/non-owner HTTP evidence. "
            "No model-supplied verdict. Missing ownership, delegation, state, or cleanup evidence "
            "yields REVIEW.",
            {
                "type": "object",
                "properties": {
                    **common,
                    "transaction_ids": {
                        "type": "array",
                        "minItems": 3,
                        "maxItems": 6,
                        "uniqueItems": True,
                        "items": {"type": "string"},
                    },
                    "object_pointer": {"type": "string", "minLength": 1},
                    "state_pointer": {"type": "string"},
                },
                "required": [
                    "operation",
                    "transaction_ids",
                    "owner_context_id",
                    "requester_context_id",
                    "object_pointer",
                ],
                "additionalProperties": False,
            },
            verify,
        ),
    ]


def evaluate(
    records: list[dict],
    *,
    auth_store: AuthContextStore,
    operation: str,
    owner_context_id: str,
    requester_context_id: str,
    object_pointer: str,
    state_pointer: str,
) -> Finding:
    target = records[0]["request"]["url"]
    evidence = tuple(_evidence(record) for record in records if record["response"])

    def result(
        verdict: Verdict,
        code: str,
        reason: str,
        *,
        missing: tuple[str, ...] = (),
        limitations: tuple[str, ...] = (),
        next_checks: tuple[str, ...] = (),
    ) -> Finding:
        return Finding(
            check="bola",
            verdict=verdict,
            title="BOLA/IDOR 객체 수준 인가 점검",
            target=target,
            rationale=f"{reason} 권한 근거: 등록된 소유·위임 객체 인벤토리.",
            reason_code=code,
            evidence=evidence,
            remediation=(
                "서버가 인증 주체를 기준으로 객체를 조회·잠그고, 모든 읽기·변경 경로에서 "
                "객체 소유권 또는 명시적 위임 권한을 검사한다."
            ),
            missing_evidence=missing,
            limitations=(
                PROFILE,
                "PASS는 이 객체·메서드·두 인증 주체 조합에 한정된다.",
                *limitations,
            ),
            next_checks=next_checks or ("다른 객체 유형과 읽기·수정·삭제 메서드를 별도 점검",),
        )

    def review(code: str, reason: str, *missing: str) -> Finding:
        return result(Verdict.REVIEW, code, reason, missing=tuple(missing or (reason,)))

    owner, requester_own, cross = records[:3]
    problem = _base_problem(
        owner, requester_own, cross, owner_context_id, requester_context_id, object_pointer
    )
    if problem:
        return review("CONFLICTING_CONTEXT", problem)
    observable = _unobservable(records)
    if observable:
        return review("NOT_OBSERVABLE", observable)
    owner_doc = _json_body(owner)
    requester_doc = _json_body(requester_own)
    try:
        owner_object = resolve_pointer(owner_doc, object_pointer)
        requester_object = resolve_pointer(requester_doc, object_pointer)
    except PointerError as exc:
        return review("OBJECT_ID_UNOBSERVED", str(exc), "두 주체의 객체 식별자")
    if owner_object == requester_object:
        return review("CONFLICTING_CONTEXT", "두 기준 요청이 같은 객체를 반환함")
    access = (
        auth_store.object_access(owner_context_id, owner_object),
        auth_store.object_access(requester_context_id, requester_object),
        auth_store.object_access(requester_context_id, owner_object),
    )
    if "unknown" in access:
        return review(
            "AUTHORIZATION_UNKNOWN",
            "신뢰된 소유·위임 객체 인벤토리가 등록되지 않음",
            "두 인증 컨텍스트의 전체 소유·위임 객체 인벤토리",
        )
    if access[0] != "owner" or access[1] != "owner":
        return review("CONFLICTING_CONTEXT", "기준 응답과 등록된 객체 소유권이 일치하지 않음")
    if access[2] in {"owner", "delegated"}:
        return review(
            "AUTHORIZED_ACCESS",
            "요청자에게 대상 객체의 소유 또는 위임 권한이 있어 비인가 비교가 아님",
        )

    cross_status = cross["response"]["status"]
    if operation == "read":
        if cross_status in DENIED:
            if _body_contains_object(cross, object_pointer, owner_object):
                return review("CONFLICTING", "차단 응답 본문에 소유자 객체가 포함됨")
            return result(
                Verdict.PASS,
                "BOLA_DENIED_IN_SCOPE",
                f"비소유자 교차 조회가 HTTP {cross_status}로 차단되고 객체가 노출되지 않음.",
            )
        if 200 <= cross_status < 300:
            try:
                exposed = resolve_pointer(_json_body(cross), object_pointer)
            except (PointerError, ValueError) as exc:
                return review("OBJECT_ID_UNOBSERVED", str(exc), "교차 응답의 객체 식별자")
            if exposed == owner_object:
                return result(
                    Verdict.FAIL,
                    "BOLA_CROSS_USER_READ_CONFIRMED",
                    "비소유자 인증으로 소유자 객체가 반환됨.",
                )
        return review("SUSPECTED_UNCONFIRMED", "교차 조회 결과로 객체 노출 여부를 확정할 수 없음")

    if not state_pointer:
        return review("STATE_EVIDENCE_MISSING", "변경형 점검에는 state_pointer가 필요함")
    if len(records) not in {4, 6}:
        return review("INCOMPLETE_TEST", "변경 요청 뒤 소유자 사후 조회가 필요함")
    followup = records[3]
    if (
        cross["request"]["method"] not in WRITE_METHODS
        or followup["request"]["method"] != "GET"
        or followup["request"]["auth_context_id"] != owner_context_id
        or followup["request"]["url"] != target
    ):
        return review("CONFLICTING_CONTEXT", "변경·사후 조회의 메서드, URL 또는 인증 문맥 불일치")
    try:
        original = resolve_pointer(owner_doc, state_pointer)
        after = resolve_pointer(_json_body(followup), state_pointer)
    except (PointerError, ValueError) as exc:
        return review("STATE_EVIDENCE_MISSING", str(exc), "변경 전·후 상태 값")
    if cross_status in DENIED and after == original:
        return result(
            Verdict.PASS,
            "BOLA_WRITE_DENIED_IN_SCOPE",
            f"비소유자 변경이 HTTP {cross_status}로 차단되고 소유자 상태가 유지됨.",
        )
    if not (200 <= cross_status < 300) or after == original:
        return review("SUSPECTED_UNCONFIRMED", "성공적인 비인가 상태 변경을 확인하지 못함")

    restoration_ok = False
    if len(records) == 6:
        restore, restore_verify = records[4:]
        try:
            restoration_ok = (
                restore["request"]["method"] in WRITE_METHODS
                and restore["request"]["auth_context_id"] == owner_context_id
                and restore["request"]["url"] == target
                and 200 <= restore["response"]["status"] < 300
                and restore_verify["request"]["method"] == "GET"
                and restore_verify["request"]["auth_context_id"] == owner_context_id
                and restore_verify["request"]["url"] == target
                and resolve_pointer(_json_body(restore_verify), state_pointer) == original
            )
        except (PointerError, ValueError, TypeError):
            restoration_ok = False
    limitations = (
        ()
        if restoration_ok
        else ("원상복구 성공이 확인되지 않았으므로 즉시 수동 복구 필요",)
    )
    next_checks = (
        ("원래 상태를 소유자 인증으로 복구하고 재조회",)
        if not restoration_ok
        else ("같은 객체 유형의 다른 변경·삭제 메서드 점검",)
    )
    return result(
        Verdict.FAIL,
        "BOLA_CROSS_USER_WRITE_CONFIRMED",
        "비소유자 변경 요청 후 소유자 사후 조회에서 상태 변경이 확인됨.",
        limitations=limitations,
        next_checks=next_checks,
    )


def _base_problem(
    owner: dict,
    requester_own: dict,
    cross: dict,
    owner_context_id: str,
    requester_context_id: str,
    object_pointer: str,
) -> str:
    del object_pointer
    if any(record["request"]["method"] != "GET" for record in (owner, requester_own)):
        return "소유자와 요청자의 기준 요청은 GET이어야 함"
    if owner["request"]["auth_context_id"] != owner_context_id:
        return "소유자 기준 요청의 인증 컨텍스트 불일치"
    if requester_own["request"]["auth_context_id"] != requester_context_id:
        return "요청자 기준 요청의 인증 컨텍스트 불일치"
    if cross["request"]["auth_context_id"] != requester_context_id:
        return "교차 요청이 비소유자 인증 컨텍스트를 사용하지 않음"
    if cross["request"]["url"] != owner["request"]["url"]:
        return "교차 요청 URL이 소유자 기준 객체 URL과 다름"
    if _family(owner["request"]["url"]) != _family(requester_own["request"]["url"]):
        return "두 기준 요청이 같은 endpoint family가 아님"
    return ""


def _unobservable(records: list[dict]) -> str:
    for record in records:
        response = record["response"]
        if not response or record["execution"].get("error") or response["body"].get("truncated"):
            return "응답 누락·실행 오류·본문 잘림"
        headers = {h["name"].lower(): h["value"].lower() for h in response["headers"]}
        if "set-cookie" in headers:
            return "점검 중 세션 쿠키가 변경되어 인증 문맥 혼선 가능"
        if 200 <= response["status"] < 300 and "no-store" not in headers.get("cache-control", ""):
            return "성공 응답에 Cache-Control: no-store가 없어 캐시 반례를 배제할 수 없음"
    return ""


def _json_body(record: dict) -> Any:
    response = record.get("response")
    if not response:
        raise ValueError("missing response")
    try:
        return json.loads(response["body"]["text"])
    except (json.JSONDecodeError, TypeError) as exc:
        raise ValueError("BOLA verifier requires JSON object evidence") from exc


def _body_contains_object(record: dict, pointer: str, expected: Any) -> bool:
    try:
        return resolve_pointer(_json_body(record), pointer) == expected
    except (PointerError, ValueError):
        return False


def _evidence(record: dict) -> EvidenceRef:
    text = record["response"]["body"]["text"]
    return EvidenceRef(
        call_id=record["transaction_id"],
        note=(
            f"HTTP {record['response']['status']}; "
            f"auth context {record['request']['auth_context_id']}"
        ),
        field="/response/body/text" if text else "",
        quote=text[:1000] if text else "",
    )


def _family(url: str) -> tuple[str, str, str]:
    parts = urlsplit(url)
    segments = [part for part in parts.path.split("/") if part]
    parent = "/" + "/".join(segments[:-1]) if segments else "/"
    return parts.scheme, parts.netloc, parent


def _belongs(record: dict, first: dict, owner: str, requester: str) -> bool:
    return bool(
        record
        and record["request"].get("auth_context_id") in {owner, requester}
        and _family(record["request"]["url"]) == _family(first["request"]["url"])
    )
