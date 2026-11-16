"""Labbit 계정 두 개로 읽기 전용 BOLA/IDOR 검증을 자동 수행한다.

로그인 비밀번호는 대상이 공개한 E2E 키로 암호화해 전송하며 로그, Tool 인자, 트랜잭션
저장소에 넣지 않는다. 로그인 뒤에는 공통 HTTP Tool과 ``bola_verify_case``만 사용한다.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shlex
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit
from uuid import uuid4

import httpx
import openai
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from base_harness.app import Harness, RunOutput
from base_harness.config import Approval, HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.report import write_labbit_bola_markdown, write_reports
from base_harness.tools import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    Finding,
    FinishReason,
    Message,
    ModelResponse,
    RunResult,
    ToolCall,
    Verdict,
)

LOGIN_AAD = "POST /auth/login/password"


class LabbitBolaWorkerError(RuntimeError):
    """로그인·계좌 기준선 준비 단계에서 안전하게 중단된 오류."""


@dataclass(frozen=True, slots=True)
class _Account:
    id: str
    nickname: str


@dataclass(frozen=True, slots=True)
class _Session:
    access_token: str
    principal_id: str
    accounts: tuple[_Account, ...]

    @property
    def account_ids(self) -> tuple[str, ...]:
        return tuple(account.id for account in self.accounts)


@dataclass(frozen=True, slots=True)
class _Case:
    owner: str
    requester: str
    target: _Account
    requester_own_id: str
    label: str


def run_labbit_bola_worker(
    *,
    origin: str,
    user1_id: str,
    user1_password: str,
    user2_id: str,
    user2_password: str,
    out_dir: Path = Path("runs/bola-worker"),
    object_pointer: str = "/id",
    max_objects_per_user: int = 5,
    write_decision: str = "pending",
    timeout_s: float = 20.0,
    transport: httpx.BaseTransport | None = None,
) -> RunOutput:
    """두 사용자의 계좌를 자동 열거하고 양방향 BOLA를 검증한다.

    ``write_decision``이 ``approved``일 때만 별칭 POST와 자동 복구를 실행한다. ``pending``과
    ``declined``는 GET만 수행하고 각각 승인 대기·사용자 거부 REVIEW를 남긴다.
    """
    origin, allowed_host = _validated_origin(origin)
    if not user1_id.strip() or not user2_id.strip() or not user1_password or not user2_password:
        raise LabbitBolaWorkerError("두 계정의 아이디와 비밀번호가 모두 필요합니다.")
    if user1_id == user2_id:
        raise LabbitBolaWorkerError("서로 다른 두 계정을 입력해야 합니다.")
    if not object_pointer.startswith("/"):
        raise LabbitBolaWorkerError("object_pointer는 /로 시작하는 JSON Pointer여야 합니다.")
    if not 1 <= max_objects_per_user <= 20:
        raise LabbitBolaWorkerError("max_objects_per_user는 1~20이어야 합니다.")
    if write_decision not in {"pending", "approved", "declined"}:
        raise LabbitBolaWorkerError("write_decision은 pending, approved, declined 중 하나입니다.")

    client = httpx.Client(
        timeout=timeout_s,
        follow_redirects=False,
        transport=transport,
        headers={"Accept": "application/json"},
    )
    auth_store = AuthContextStore()
    try:
        user1 = _login_and_inventory(client, origin, user1_id, user1_password)
        user2 = _login_and_inventory(client, origin, user2_id, user2_password)
        if user1.access_token == user2.access_token:
            raise LabbitBolaWorkerError(
                "두 로그인 응답이 같은 Token을 반환해 계정을 분리할 수 없습니다."
            )
        if not user1.account_ids or not user2.account_ids:
            raise LabbitBolaWorkerError(
                "두 계정 모두 최소 한 개의 자기 소유 계좌를 반환해야 교차 검증할 수 있습니다."
            )

        auth_store.register(
            "USER1",
            origin=origin,
            headers={"Authorization": f"Bearer {user1.access_token}"},
            principal_id=user1.principal_id,
            owned_object_ids=frozenset(user1.account_ids),
            delegated_object_ids=frozenset(),
        )
        auth_store.register(
            "USER2",
            origin=origin,
            headers={"Authorization": f"Bearer {user2.access_token}"},
            principal_id=user2.principal_id,
            owned_object_ids=frozenset(user2.account_ids),
            delegated_object_ids=frozenset(),
        )

        cases = _cases(user1, user2, max_objects_per_user)
        script = _script(origin, cases, object_pointer, write_decision)
        approvals = _write_approvals(origin, cases) if write_decision == "approved" else ()
        read_call_count = len(cases) * 4
        write_call_count = len(cases) * 7 if write_decision == "approved" else 0
        limits = ToolLimits(timeout_s=timeout_s)
        config = HarnessConfig(
            loop=LoopLimits(
                max_steps=len(script) + 1,
                max_tool_calls=read_call_count + write_call_count,
                # 변경 전·후·복구 확인이 같은 GET 인자를 의도적으로 반복한다.
                repeat_call_limit=read_call_count + write_call_count + 1,
            ),
            tools=limits,
            policy=PolicyConfig(allowed_hosts=(allowed_host,), approvals=approvals),
            log_dir=out_dir,
        )
        store = TransactionStore()
        harness = Harness(
            config,
            model=ScriptedClient(script),
            tools=default_tools(
                store,
                limits,
                auth_store=auth_store,
                transport=transport,
            ),
            store=store,
            auth_store=auth_store,
        )
        output = harness.run(
            "두 테스트 계정의 자기 소유 계좌를 기준선으로 양방향 BOLA/IDOR를 "
            + (
                "읽기와 승인된 별칭 변경·자동 복구로 검증한다."
                if write_decision == "approved"
                else "읽기 전용으로 검증한다. 상태 변경 요청은 실행하지 않는다."
            ),
            out_dir=out_dir,
            include_json_report=False,
        )
        coverage = _coverage_finding(origin, cases, write_decision)
        result = replace(
            output.result,
            model="deterministic-bola-worker",
            final_text=_final_text(write_decision),
            findings=(*output.result.findings, coverage),
        )
        reports = write_reports(result, out_dir, include_json=False)
        write_labbit_bola_markdown(result, output.transactions_path, reports["markdown"])
        return replace(output, result=result, reports=reports)
    finally:
        auth_store.clear()
        client.close()


def _login_and_inventory(
    client: httpx.Client, origin: str, login_id: str, password: str
) -> _Session:
    key = _active_key(_json_response(client.get(f"{origin}/security/e2e-keys"), "E2E 키 조회"))
    encrypted = _encrypt_password(password, key)
    response = client.post(
        f"{origin}/auth/login/password",
        json={
            "userId": login_id,
            "password": encrypted,
            "deviceId": str(uuid4()),
        },
    )
    document = _json_response(response, "로그인")
    token = document.get("accessToken") if isinstance(document, dict) else None
    if not isinstance(token, str) or not token:
        raise LabbitBolaWorkerError("로그인 응답에 accessToken이 없습니다.")
    accounts_document = _json_response(
        client.get(
            f"{origin}/accounts",
            params={"institutionCode": "004"},
            headers={"Authorization": f"Bearer {token}"},
        ),
        "계좌 목록 조회",
    )
    accounts = _accounts(accounts_document)
    user = document.get("user") if isinstance(document, dict) else None
    raw_principal = ""
    if isinstance(user, dict):
        raw_principal = str(user.get("id") or user.get("userId") or "")
    raw_principal = raw_principal or login_id
    principal_id = hashlib.sha256(raw_principal.encode()).hexdigest()
    return _Session(token, principal_id, accounts)


def _active_key(document: Any) -> dict[str, str]:
    keys = document.get("keys") if isinstance(document, dict) else None
    if not isinstance(keys, list):
        raise LabbitBolaWorkerError("E2E 키 응답 형식이 올바르지 않습니다.")
    threshold = datetime.now(UTC) + timedelta(seconds=30)
    for item in keys:
        if not isinstance(item, dict) or item.get("status") != "ACTIVE":
            continue
        try:
            expires = datetime.fromisoformat(str(item["expiresAt"]).replace("Z", "+00:00"))
        except (KeyError, ValueError):
            continue
        if expires > threshold and all(
            isinstance(item.get(name), str) and item[name] for name in ("keyId", "publicKey")
        ):
            return {"keyId": item["keyId"], "publicKey": item["publicKey"]}
    raise LabbitBolaWorkerError("사용 가능한 ACTIVE E2E 키가 없습니다.")


def _encrypt_password(password: str, key: dict[str, str]) -> dict[str, str]:
    aes_key = bytearray(os.urandom(32))
    iv = os.urandom(12)
    plaintext = bytearray(
        json.dumps(
            {
                "v": password,
                "nonce": str(uuid4()),
                "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            },
            separators=(",", ":"),
        ).encode()
    )
    try:
        aad = f"{key['keyId']}|{LOGIN_AAD}|password".encode()
        combined = AESGCM(bytes(aes_key)).encrypt(iv, bytes(plaintext), aad)
        public_key = serialization.load_der_public_key(_decode_base64(key["publicKey"]))
        encrypted_key = public_key.encrypt(
            bytes(aes_key),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return {
            "keyId": key["keyId"],
            "encryptedKey": base64.b64encode(encrypted_key).decode(),
            "iv": base64.b64encode(iv).decode(),
            "ciphertext": base64.b64encode(combined[:-16]).decode(),
            "tag": base64.b64encode(combined[-16:]).decode(),
        }
    finally:
        aes_key[:] = b"\0" * len(aes_key)
        plaintext[:] = b"\0" * len(plaintext)


def _decode_base64(value: str) -> bytes:
    normalized = value.replace("-", "+").replace("_", "/")
    normalized += "=" * (-len(normalized) % 4)
    try:
        return base64.b64decode(normalized, validate=True)
    except ValueError as exc:
        raise LabbitBolaWorkerError("E2E 공개키가 올바른 Base64가 아닙니다.") from exc


def _json_response(response: httpx.Response, label: str) -> Any:
    try:
        document = response.json()
    except ValueError as exc:
        raise LabbitBolaWorkerError(
            f"{label} 실패: HTTP {response.status_code}, JSON 응답이 아닙니다."
        ) from exc
    if not response.is_success:
        code = document.get("code", "") if isinstance(document, dict) else ""
        message = document.get("message", "") if isinstance(document, dict) else ""
        detail = ": ".join(item for item in (str(code), str(message)) if item)
        raise LabbitBolaWorkerError(
            f"{label} 실패: HTTP {response.status_code}" + (f" ({detail})" if detail else "")
        )
    return document


def _accounts(document: Any) -> tuple[_Account, ...]:
    accounts = document.get("accounts") if isinstance(document, dict) else None
    if not isinstance(accounts, list):
        raise LabbitBolaWorkerError("계좌 목록 응답에 accounts 배열이 없습니다.")
    found: list[_Account] = []
    seen: set[str] = set()
    for account in accounts:
        value = account.get("id") if isinstance(account, dict) else None
        object_id = str(value) if isinstance(value, (str, int)) else ""
        if not object_id or object_id in seen:
            continue
        nickname = account.get("nickname") if isinstance(account, dict) else None
        if not isinstance(nickname, str):
            nickname = ""
        found.append(_Account(object_id, nickname))
        seen.add(object_id)
    return tuple(found)


def _cases(user1: _Session, user2: _Session, limit: int) -> list[_Case]:
    cases: list[_Case] = []
    requester2_own = user2.account_ids[0]
    for account in user1.accounts[:limit]:
        cases.append(_Case("USER1", "USER2", account, requester2_own, "user2-to-user1"))
    requester1_own = user1.account_ids[0]
    for account in user2.accounts[:limit]:
        cases.append(_Case("USER2", "USER1", account, requester1_own, "user1-to-user2"))
    return cases


def _script(
    origin: str,
    cases: list[_Case],
    object_pointer: str,
    write_decision: str,
) -> list[ModelResponse]:
    responses: list[ModelResponse] = []
    for index, case in enumerate(cases, 1):
        prefix = f"case-{index}-{case.label}"
        owner_id, own_id, cross_id = f"{prefix}-owner", f"{prefix}-own", f"{prefix}-cross"
        target_url = _account_url(origin, case.target.id)
        own_url = _account_url(origin, case.requester_own_id)
        responses.append(
            _calls(
                ToolCall(
                    owner_id,
                    "http_request",
                    {"url": target_url, "auth_context_id": case.owner},
                ),
                ToolCall(
                    own_id,
                    "http_request",
                    {"url": own_url, "auth_context_id": case.requester},
                ),
                ToolCall(
                    cross_id,
                    "http_request",
                    {"url": target_url, "auth_context_id": case.requester},
                ),
            )
        )
        responses.append(
            _calls(
                ToolCall(
                    f"{prefix}-verify",
                    "bola_verify_case",
                    {
                        "operation": "read",
                        "transaction_ids": [owner_id, own_id, cross_id],
                        "owner_context_id": case.owner,
                        "requester_context_id": case.requester,
                        "object_pointer": object_pointer,
                        "location": "path",
                        "path_index": 1,
                    },
                )
            )
        )
    if write_decision == "approved":
        responses.extend(_write_script(origin, cases, object_pointer))
    responses.append(
        ModelResponse(
            Message("assistant", "BOLA/IDOR Worker 점검을 완료했습니다."),
            FinishReason.STOP,
            model="deterministic-bola-worker",
        )
    )
    return responses


def _write_script(origin: str, cases: list[_Case], object_pointer: str) -> list[ModelResponse]:
    responses: list[ModelResponse] = []
    for index, case in enumerate(cases, 1):
        if not case.target.nickname:
            raise LabbitBolaWorkerError(
                f"{case.target.id}의 원래 nickname을 확인할 수 없어 쓰기 점검을 중단합니다."
            )
        prefix = f"write-{index}-{case.label}"
        ids = {
            name: f"{prefix}-{name}"
            for name in ("owner", "own", "cross", "follow", "restore", "restore-verify")
        }
        target_url = _account_url(origin, case.target.id)
        own_url = _account_url(origin, case.requester_own_id)
        marker = f"BOLA_{uuid4().hex[:8]}"
        test_body = json.dumps({"nickname": marker}, ensure_ascii=False)
        restore_body = json.dumps({"nickname": case.target.nickname}, ensure_ascii=False)
        responses.append(
            _calls(
                ToolCall(
                    ids["owner"],
                    "http_request",
                    {"url": target_url, "auth_context_id": case.owner},
                ),
                ToolCall(
                    ids["own"],
                    "http_request",
                    {"url": own_url, "auth_context_id": case.requester},
                ),
                ToolCall(
                    ids["cross"],
                    "http_send",
                    {
                        "url": target_url,
                        "method": "POST",
                        "auth_context_id": case.requester,
                        "headers": {"Content-Type": "application/json"},
                        "body": test_body,
                    },
                ),
                ToolCall(
                    ids["follow"],
                    "http_request",
                    {"url": target_url, "auth_context_id": case.owner},
                ),
                ToolCall(
                    ids["restore"],
                    "http_send",
                    {
                        "url": target_url,
                        "method": "POST",
                        "auth_context_id": case.owner,
                        "headers": {"Content-Type": "application/json"},
                        "body": restore_body,
                    },
                ),
                ToolCall(
                    ids["restore-verify"],
                    "http_request",
                    {"url": target_url, "auth_context_id": case.owner},
                ),
            )
        )
        responses.append(
            _calls(
                ToolCall(
                    f"{prefix}-verify",
                    "bola_verify_case",
                    {
                        "operation": "write",
                        "transaction_ids": list(ids.values()),
                        "owner_context_id": case.owner,
                        "requester_context_id": case.requester,
                        "object_pointer": object_pointer,
                        "state_pointer": "/nickname",
                        "location": "path",
                        "path_index": 1,
                    },
                )
            )
        )
    return responses


def _calls(*items: ToolCall) -> ModelResponse:
    return ModelResponse(
        Message("assistant", tool_calls=tuple(items)),
        FinishReason.TOOL_CALLS,
        model="deterministic-bola-worker",
    )


def _validated_origin(origin: str) -> tuple[str, str]:
    value = origin.rstrip("/")
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise LabbitBolaWorkerError("origin은 경로 없는 HTTP(S) 주소여야 합니다.")
    default_port = parsed.port is None or (parsed.scheme, parsed.port) in {
        ("http", 80),
        ("https", 443),
    }
    host = parsed.hostname if default_port else f"{parsed.hostname}:{parsed.port}"
    return value, host


def _account_url(origin: str, object_id: str) -> str:
    return f"{origin}/accounts/{quote(object_id, safe='')}"


def _write_approvals(origin: str, cases: list[_Case]) -> tuple[Approval, ...]:
    return tuple(
        Approval(
            approval_ref=f"CLI-WRITE-{index}",
            tool="http_send",
            method="POST",
            url=_account_url(origin, case.target.id),
            max_calls=2,
            note="사용자 승인: 비소유자 별칭 변경 1회와 소유자 원상복구 1회",
        )
        for index, case in enumerate(cases, 1)
    )


def _write_command(origin: str, case: _Case) -> str:
    target_url = _account_url(origin, case.target.id)
    requester_url = _account_url(origin, case.requester_own_id)
    marker = "BOLA_VERIFY"
    return shlex.join(
        [
            "uv",
            "run",
            "python",
            "examples/run_bola_endpoint_assessment.py",
            "--origin",
            origin,
            "--owner-url",
            target_url,
            "--requester-url",
            requester_url,
            "--owner-object-id",
            case.target.id,
            "--requester-object-id",
            case.requester_own_id,
            "--object-pointer",
            "/id",
            "--mode",
            "write",
            "--method",
            "POST",
            "--test-body",
            json.dumps({"nickname": marker}, ensure_ascii=False),
            "--restore-body",
            json.dumps({"nickname": case.target.nickname}, ensure_ascii=False),
            "--state-pointer",
            "/nickname",
            "--approve-write",
        ]
    )


def _coverage_finding(origin: str, cases: list[_Case], write_decision: str) -> Finding:
    commands = tuple(f"재현 명령어: {_write_command(origin, case)}" for case in cases)
    if write_decision == "declined":
        reason_code = "BOLA_WRITE_DECLINED_BY_USER"
        rationale = (
            "GET /accounts/{id} 읽기형 교차 조회 후 계좌 별칭 POST 후보를 찾았지만 "
            "사용자가 상태 변경 점검을 거부해 실행하지 않았다."
        )
    elif write_decision == "approved":
        reason_code = "BOLA_COVERAGE_PARTIAL"
        rationale = (
            "승인된 계좌 별칭 POST까지 검증했지만 계좌 외 객체와 다른 변경·삭제 API는 "
            "아직 확인하지 않았다."
        )
    else:
        reason_code = "BOLA_WRITE_APPROVAL_REQUIRED"
        rationale = (
            "GET /accounts/{id} 읽기형 교차 조회에서 계좌 별칭 POST 후보를 찾았다. "
            "상태 변경과 원상복구에는 사용자 승인이 필요해 아직 실행하지 않았다."
        )
    missing = (
        ("계좌 외 객체 Endpoint 및 Query·JSON·Header·GraphQL 식별자 교차 요청",)
        if write_decision == "approved"
        else (
            "POST /accounts/{id} 별칭 변경과 소유자 사후 조회·원상복구",
            "계좌 외 객체 Endpoint 및 Query·JSON·Header·GraphQL 식별자 교차 요청",
        )
    )
    next_checks = (
        ("이체·문의·카드 등 다른 객체 Endpoint의 읽기·변경 교차 조회",)
        if write_decision == "approved"
        else (
            "run_bola_endpoint_assessment.py로 아래 POST 요청을 다시 점검해야 한다.",
            *commands,
            "이체·문의·카드 등 다른 객체 Endpoint의 읽기형 교차 조회",
        )
    )
    return Finding(
        check="bola",
        verdict=Verdict.REVIEW,
        title="BOLA/IDOR 전체 점검 범위 미완료",
        target=origin,
        rationale=rationale,
        remediation=(
            "상태 변경 API에도 서버 측 객체 소유권 검사를 적용하고, 승인·복구 절차를 갖춘 "
            "별도 점검에서 실제 상태 변경 여부를 확인한다."
        ),
        reason_code=reason_code,
        missing_evidence=missing,
        limitations=(
            "PASS는 GET /accounts/{id}와 수집된 두 계정·계좌 조합에만 적용된다.",
            "전체 BOLA/IDOR 안전 판정으로 확대 해석할 수 없다.",
        ),
        next_checks=next_checks,
    )


def _final_text(write_decision: str) -> str:
    if write_decision == "approved":
        return (
            "GET과 사용자 승인 계좌 별칭 POST·사후 조회·원상복구를 완료했습니다. "
            "다른 객체 유형은 미점검입니다."
        )
    if write_decision == "declined":
        return (
            "GET 교차 조회를 완료했습니다. 사용자가 POST 상태 변경을 거부해 REVIEW로 "
            "기록했고 변경 요청은 보내지 않았습니다."
        )
    return (
        "GET 교차 조회를 완료했고 POST 후보와 재현 명령을 기록했습니다. "
        "상태 변경은 사용자 승인 전까지 실행하지 않습니다."
    )


def review_labbit_bola_result(
    result: RunResult,
    *,
    api_key: str,
    model: str,
    base_url: str = "https://api.openai.com/v1",
    client: Any | None = None,
) -> str:
    """결정적 판정을 바꾸지 않고 OpenAI로 범위·후속 점검을 설명한다.

    외부 API에는 Token, 비밀번호, HTTP 본문, 실제 객체 ID를 보내지 않는다.
    """
    if not api_key.strip() or not model.strip():
        raise LabbitBolaWorkerError("OpenAI API Key와 모델 이름이 필요합니다.")
    api = client or openai.OpenAI(api_key=api_key, base_url=base_url, max_retries=1)
    findings = []
    object_ids = {
        urlsplit(finding.target).path.rstrip("/").split("/")[-1]
        for finding in result.findings
        if "/accounts/" in urlsplit(finding.target).path
    }
    for finding in result.findings:
        item = asdict(finding)
        item["target"] = _redacted_target(finding.target)
        item.pop("evidence", None)
        findings.append(item)
    payload = {
        "deterministic_verdicts": findings,
        "rule": (
            "각 PASS는 관찰된 GET 계좌 상세 요청에만 적용되며, coverage REVIEW가 있으면 "
            "전체 BOLA 안전으로 결론 내릴 수 없음"
        ),
    }
    try:
        response = api.responses.create(
            model=model,
            instructions=(
                "당신은 보조 보안 분석가다. 입력은 프로그램 verifier의 확정 결과다. "
                "verdict를 변경하거나 새 취약점을 단정하지 말고, 한국어로 1) 확정 결과, "
                "2) 미점검 범위, 3) 다음 승인된 검증 순서를 간결하게 설명하라. "
                "PASS를 전체 시스템 안전으로 표현하지 마라."
            ),
            input=_redact_object_ids(json.dumps(payload, ensure_ascii=False), object_ids),
            max_output_tokens=1200,
        )
    except openai.APIError as exc:
        raise LabbitBolaWorkerError(f"OpenAI 결과 해석 실패: {exc}") from exc
    text = getattr(response, "output_text", "")
    if not isinstance(text, str) or not text.strip():
        raise LabbitBolaWorkerError("OpenAI 응답에 해석 텍스트가 없습니다.")
    return text.strip()


def _redacted_target(target: str) -> str:
    parts = urlsplit(target)
    segments = [item for item in parts.path.split("/") if item]
    if len(segments) >= 2 and segments[-2] == "accounts":
        segments[-1] = "<object-id>"
    path = "/" + "/".join(segments) if segments else ""
    return f"{parts.scheme}://{parts.netloc}{path}"


def _redact_object_ids(text: str, object_ids: set[str]) -> str:
    for object_id in sorted(object_ids, key=len, reverse=True):
        if object_id:
            text = text.replace(object_id, "<object-id>")
    return text
