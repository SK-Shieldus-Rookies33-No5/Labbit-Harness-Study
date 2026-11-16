"""Labbit 계정 로그인부터 양방향 BOLA 판정까지의 Worker 통합 검사."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from base_harness.types import Verdict
from base_harness.workers import review_labbit_bola_result, run_labbit_bola_worker


def test_worker_logs_in_discovers_accounts_and_verifies_both_directions(tmp_path) -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_der = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    observed_passwords: dict[str, str] = {}
    raw_login_bodies: list[str] = []
    nicknames = {"account-a": "original-a", "account-b": "original-b"}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/security/e2e-keys":
            return response(
                {
                    "keys": [
                        {
                            "keyId": "key-1",
                            "publicKey": base64.b64encode(public_der).decode(),
                            "status": "ACTIVE",
                            "expiresAt": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                        }
                    ]
                }
            )
        if request.url.path == "/auth/login/password":
            raw = request.content.decode()
            raw_login_bodies.append(raw)
            body = json.loads(raw)
            observed_passwords[body["userId"]] = decrypt_password(private_key, body["password"])
            number = "1" if body["userId"] == "test1" else "2"
            return response(
                {
                    "accessToken": f"token-{number}",
                    "refreshToken": f"refresh-{number}",
                    "user": {"id": f"user-{number}"},
                }
            )
        token = request.headers.get("Authorization", "")
        if request.url.path == "/accounts":
            account = "account-a" if token == "Bearer token-1" else "account-b"
            return response({"accounts": [{"id": account, "nickname": nicknames[account]}]})
        if request.url.path == "/accounts/account-a":
            # USER2가 USER1의 객체를 읽을 수 있는 취약 사례.
            if request.method == "POST":
                nicknames["account-a"] = json.loads(request.content)["nickname"]
            return response({"id": "account-a", "nickname": nicknames["account-a"]})
        if request.url.path == "/accounts/account-b":
            if request.method == "POST":
                if token != "Bearer token-2":
                    return response({"code": "NOT_FOUND"}, status=404)
                nicknames["account-b"] = json.loads(request.content)["nickname"]
            if token == "Bearer token-2":
                return response({"id": "account-b", "nickname": nicknames["account-b"]})
            return response({"code": "FORBIDDEN"}, status=403)
        return response({"code": "NOT_FOUND"}, status=404)

    output = run_labbit_bola_worker(
        origin="https://bank.test",
        user1_id="test1",
        user1_password="password-one",
        user2_id="test2",
        user2_password="password-two",
        out_dir=tmp_path,
        transport=httpx.MockTransport(handler),
    )

    assert observed_passwords == {"test1": "password-one", "test2": "password-two"}
    assert all(
        "password-one" not in item and "password-two" not in item for item in raw_login_bodies
    )
    assert [finding.verdict for finding in output.result.findings] == [
        Verdict.FAIL,
        Verdict.PASS,
        Verdict.REVIEW,
    ]
    assert output.result.findings[-1].reason_code == "BOLA_WRITE_APPROVAL_REQUIRED"
    assert any(
        "examples/run_bola_endpoint_assessment.py" in item
        and "https://bank.test/accounts/account-a" in item
        and "--approve-write" in item
        for item in output.result.findings[-1].next_checks
    )
    exported = output.transactions_path.read_text(encoding="utf-8")
    assert "token-1" not in exported and "token-2" not in exported
    assert "password-one" not in exported and "password-two" not in exported
    assert "json" not in output.reports
    assert output.reports["markdown"].exists()
    report = output.reports["markdown"].read_text(encoding="utf-8")
    assert "# BOLA/IDOR 점검 보고서" in report
    assert "파일·첨부파일 BOLA 점검 연결 상태" in report
    assert "Content-Disposition" in report

    fake_responses = FakeResponses()
    review = review_labbit_bola_result(
        output.result,
        api_key="sk-test",
        model="test-model",
        client=SimpleNamespace(responses=fake_responses),
    )
    assert review == "읽기형 결과와 미점검 범위를 구분했습니다."
    sent = fake_responses.arguments["input"]
    assert "account-a" not in sent and "account-b" not in sent
    assert "token-1" not in sent and "password-one" not in sent
    assert "<object-id>" in sent

    declined = run_labbit_bola_worker(
        origin="https://bank.test",
        user1_id="test1",
        user1_password="password-one",
        user2_id="test2",
        user2_password="password-two",
        out_dir=tmp_path / "declined",
        write_decision="declined",
        transport=httpx.MockTransport(handler),
    )
    assert declined.result.findings[-1].reason_code == "BOLA_WRITE_DECLINED_BY_USER"
    declined_http = declined.transactions_path.read_text(encoding="utf-8")
    assert '"method": "POST"' not in declined_http

    approved = run_labbit_bola_worker(
        origin="https://bank.test",
        user1_id="test1",
        user1_password="password-one",
        user2_id="test2",
        user2_password="password-two",
        out_dir=tmp_path / "approved",
        write_decision="approved",
        transport=httpx.MockTransport(handler),
    )
    assert [finding.verdict for finding in approved.result.findings] == [
        Verdict.FAIL,
        Verdict.PASS,
        Verdict.FAIL,
        Verdict.PASS,
        Verdict.REVIEW,
    ]
    assert approved.result.findings[2].reason_code == "BOLA_CASE_WRITE_CONFIRMED"
    assert approved.result.findings[3].reason_code == "BOLA_CASE_WRITE_DENIED_IN_SCOPE"
    assert approved.result.findings[-1].reason_code == "BOLA_COVERAGE_PARTIAL"
    assert nicknames == {"account-a": "original-a", "account-b": "original-b"}
    approved_report = approved.reports["markdown"].read_text(encoding="utf-8")
    assert "취약 기능 수:** 1개" in approved_report
    assert "별칭 변경 재현 성공 사례:** 1건" in approved_report
    assert "공격자 USER2 → 소유자 USER1의 계좌" in approved_report
    assert "복구 결과: 성공" in approved_report


def decrypt_password(private_key, envelope: dict[str, str]) -> str:
    aes_key = private_key.decrypt(
        base64.b64decode(envelope["encryptedKey"]),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    combined = base64.b64decode(envelope["ciphertext"]) + base64.b64decode(envelope["tag"])
    plaintext = AESGCM(aes_key).decrypt(
        base64.b64decode(envelope["iv"]),
        combined,
        f"{envelope['keyId']}|POST /auth/login/password|password".encode(),
    )
    return json.loads(plaintext)["v"]


def response(document: dict, *, status: int = 200) -> httpx.Response:
    return httpx.Response(
        status,
        json=document,
        headers={"Cache-Control": "no-store", "Content-Type": "application/json"},
    )


class FakeResponses:
    def __init__(self) -> None:
        self.arguments: dict = {}

    def create(self, **arguments):
        self.arguments = arguments
        return SimpleNamespace(output_text="읽기형 결과와 미점검 범위를 구분했습니다.")
