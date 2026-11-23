"""Path·Query·JSON·Header·GraphQL 객체 식별자를 지원하는 범용 BOLA verifier."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import PointerError, TransactionStore, resolve_pointer
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict

DENIED = {401, 403, 404}
CHALLENGE_STATUS = {429, 503}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"}
PROFILE = "observed request mutation / two trusted principals / path-query-json-header-graphql-file"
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
}
CHALLENGE_MARKERS = (
    "captcha",
    "rate limit",
    "too many requests",
    "cloudflare",
    "security challenge",
    "verify you are human",
)
OWNER_VIEW_SIMILARITY = 0.95


def bola_case_tools(store: TransactionStore, auth_store: AuthContextStore) -> list[ToolSpec]:
    def verify(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        ids = args["transaction_ids"]
        if args["operation"] == "read" and len(ids) not in {3, 4}:
            return ToolOutput(
                "read verification requires 3 transactions, or 4 with a bystander control",
                is_error=True,
            )
        if args["operation"] == "write" and len(ids) not in {4, 6}:
            return ToolOutput(
                "write verification requires 4 transactions, or 6 including restore and re-read",
                is_error=True,
            )
        records = [store.get(context.run_id, item) for item in ids]
        if any(
            item not in context.evidence_ids or record is None
            for item, record in zip(ids, records, strict=True)
        ):
            return ToolOutput("Use successful HTTP transactions from this run only", is_error=True)
        order = store.ids(context.run_id)
        if ids != sorted(ids, key=order.index):
            return ToolOutput("Transactions must be supplied in collection order", is_error=True)
        try:
            if not auth_store.credentials_distinct(args["owner_context_id"], args["requester_context_id"]):
                return ToolOutput("owner and requester credentials must be distinct", is_error=True)
        except AuthContextError as exc:
            return ToolOutput(str(exc), is_error=True)
        finding = evaluate_case(records, args, auth_store)
        return ToolOutput(json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,))

    return [
        ToolSpec(
            "bola_verify_case",
            "Verify and RECORD one BOLA/IDOR case for an observed object identifier in a path, "
            "query, JSON body, non-secret header or GraphQL variable. No model-supplied verdict.",
            {
                "type": "object",
                "properties": {
                    "operation": {"type": "string", "enum": ["read", "write"]},
                    "transaction_ids": {
                        "type": "array",
                        "minItems": 3,
                        "maxItems": 6,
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
                "required": [
                    "operation",
                    "transaction_ids",
                    "owner_context_id",
                    "requester_context_id",
                    "location",
                ],
                "additionalProperties": False,
            },
            verify,
        )
    ]


def evaluate_case(
    records: list[dict], args: dict[str, Any], auth_store: AuthContextStore
) -> Finding:
    owner, requester_own, cross = records[:3]
    owner_context = args["owner_context_id"]
    requester_context = args["requester_context_id"]
    target = cross["request"]["url"]
    evidence = tuple(_evidence(record) for record in records if record.get("response"))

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
            title="BOLA/IDOR 범용 객체 수준 인가 점검",
            target=target,
            rationale=f"{reason} 권한 근거: 등록된 소유·위임 객체 인벤토리.",
            evidence=evidence,
            remediation=(
                "모든 객체 읽기·변경 경로에서 인증 주체와 객체 소유권 또는 명시적 위임 "
                "권한을 서버 측 조회 조건으로 함께 검사한다."
            ),
            reason_code=code,
            missing_evidence=missing,
            limitations=(
                PROFILE,
                "PASS는 관찰된 Endpoint·Method·객체 위치·두 주체 조합에 한정된다.",
                *limitations,
            ),
            next_checks=next_checks or ("다른 객체 위치와 CRUD 메서드를 별도 재현",),
        )

    def review(code: str, reason: str, *missing: str) -> Finding:
        return result(Verdict.REVIEW, code, reason, missing=tuple(missing or (reason,)))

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
            distinct = (
                auth_store.credentials_distinct(owner_context, bystander_context)
                and auth_store.credentials_distinct(requester_context, bystander_context)
            )
        except AuthContextError as exc:
            return review("CONFLICTING_CONTEXT", str(exc))
        if not distinct or bystander["request"].get("auth_context_id") != bystander_context:
            return review("CONFLICTING_CONTEXT", "제3 사용자 인증 문맥이 독립적이지 않음")
    evidence_mode = args.get("evidence_mode", "json_object")
    if evidence_mode == "json_object" and not args.get("object_pointer"):
        return review("OBJECT_ID_UNOBSERVED", "JSON 점검에는 object_pointer가 필요함")
    if args["operation"] == "write" and evidence_mode != "json_object":
        return review("STATE_EVIDENCE_MISSING", "변경형 점검은 JSON 상태 증거가 필요함")
    problem = _unobservable(records, require_no_store=evidence_mode == "json_object")
    if problem:
        return review("NOT_OBSERVABLE", problem)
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
    except (PointerError, ValueError) as exc:
        return review("OBJECT_ID_UNOBSERVED", str(exc), "두 주체의 객체 식별자")
    if owner_object == requester_object:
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
    except (ValueError, PointerError, KeyError, IndexError) as exc:
        return review("TARGET_ID_UNOBSERVED", str(exc), "교차 요청의 대상 객체 식별자")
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
            return result(
                Verdict.PASS,
                "BOLA_CASE_DENIED_IN_SCOPE",
                f"비소유자 요청이 HTTP {cross_status}로 차단되고 대상 객체가 노출되지 않음.",
            )
        if 200 <= cross_status < 300:
            exposed = (
                _body_object(cross, args["object_pointer"])
                if evidence_mode == "json_object"
                else _same_body(owner, cross)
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
    except (PointerError, ValueError) as exc:
        return review("STATE_EVIDENCE_MISSING", str(exc), "변경 전·후 상태 값")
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


def _same_body(owner: dict, cross: dict) -> bool:
    owner_body = owner["response"]["body"]
    cross_body = cross["response"]["body"]
    owner_digest = (
        owner_body.get("sha256") or hashlib.sha256(owner_body.get("text", "").encode()).hexdigest()
    )
    cross_digest = (
        cross_body.get("sha256") or hashlib.sha256(cross_body.get("text", "").encode()).hexdigest()
    )
    return bool(owner_body.get("bytes", len(owner_body.get("text", "")))) and (
        owner_digest == cross_digest and owner_body.get("bytes") == cross_body.get("bytes")
    )


def _owner_view_corroborated(owner: dict, cross: dict) -> bool:
    """교차 응답이 단순 ID 반사가 아니라 소유자의 실제 객체 보기와 같은지 확인한다."""
    try:
        left = _normalized_json(_json_body(owner))
        right = _normalized_json(_json_body(cross))
    except ValueError:
        return False
    left_text = json.dumps(left, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    right_text = json.dumps(right, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    if not left_text or not right_text:
        return False
    similarity = SequenceMatcher(None, left_text, right_text, autojunk=False).ratio()
    return similarity >= OWNER_VIEW_SIMILARITY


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
        return _same_body(owner, bystander)
    return (
        _body_object(bystander, args["object_pointer"]) == owner_object
        and _owner_view_corroborated(owner, bystander)
    )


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


def _unobservable(records: list[dict], *, require_no_store: bool = True) -> str:
    for record in records:
        response = record.get("response")
        if not response or record["execution"].get("error") or response["body"].get("truncated"):
            return "응답 누락·실행 오류·본문 잘림"
        headers = {item["name"].lower(): item["value"].lower() for item in response["headers"]}
        if "set-cookie" in headers:
            return "점검 중 세션 쿠키 변경으로 인증 문맥 혼선 가능"
        if (
            require_no_store
            and 200 <= response["status"] < 300
            and "no-store" not in headers.get("cache-control", "")
        ):
            return "성공 응답에 Cache-Control: no-store가 없어 캐시 반례를 배제할 수 없음"
    return ""


def _evidence(record: dict) -> EvidenceRef:
    text = record["response"]["body"]["text"]
    content_type = next(
        (
            item["value"]
            for item in record["response"]["headers"]
            if item["name"].lower() == "content-type"
        ),
        "",
    )
    is_json = "json" in content_type.lower() or text.lstrip().startswith(("{", "["))
    body = record["response"]["body"]
    digest_note = (
        f"; {content_type or 'unknown content-type'}; {body.get('bytes', 0)} bytes; "
        f"sha256={body.get('sha256', '')}"
        if not is_json
        else ""
    )
    return EvidenceRef(
        record["transaction_id"],
        f"HTTP {record['response']['status']}; "
        f"{record['request'].get('auth_context_id', '')}{digest_note}",
        "/response/body/text" if text and is_json else "",
        text[:1000] if text and is_json else "",
    )
