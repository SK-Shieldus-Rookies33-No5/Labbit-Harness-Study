"""자연어 범위 해석과 아이디·비밀번호 로그인 어댑터 검사."""

import base64
import json

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from base_harness.workers import parse_bola_prompt, password_login, password_login_session


def test_parses_target_exact_scope_and_goal() -> None:
    spec = parse_bola_prompt(
        """대상: http://vuln-bank-target:8080
허가 범위: /api/ai/chat/anonymous 경로만 확인한다.
같은 호스트의 다른 경로와 외부 주소는 점검하지 않는다.""",
        "허가된 경로에서 비정상 JSON 요청과 정보 노출 여부를 확인한다.",
    )
    assert spec.origin == "http://vuln-bank-target:8080"
    assert spec.allowed_url_paths == ("/api/ai/chat/anonymous",)
    assert spec.seed_urls == ("http://vuln-bank-target:8080/api/ai/chat/anonymous",)
    assert "비정상 JSON" in spec.task


def test_scope_parser_does_not_treat_bola_idor_as_a_path() -> None:
    spec = parse_bola_prompt(
        """대상: https://bank.example
허가 범위: /api/** 경로의 BOLA/IDOR 취약점을 점검한다.""",
        "객체 권한을 점검한다.",
    )
    assert spec.allowed_url_paths == ("/api/**",)


def test_scope_parser_accepts_explicit_whole_host_scope() -> None:
    spec = parse_bola_prompt(
        """대상: https://bank.example
허가 범위: 대상 호스트 전체 경로에서 BOLA/IDOR를 점검한다.""",
        "객체 권한을 점검한다.",
    )
    assert spec.allowed_url_paths == ("/**",)


def test_password_login_submits_html_form_and_returns_session_cookie() -> None:
    observed: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path in {"/", "/app"}:
            return httpx.Response(
                200,
                text=(
                    '<form action="/login" method="post">'
                    '<input type="hidden" name="csrf" value="one">'
                    '<input type="text" name="username">'
                    '<input type="password" name="password">'
                    "</form>"
                ),
                headers={"Content-Type": "text/html"},
            )
        if request.method == "POST" and request.url.path == "/login":
            observed["body"] = request.content.decode()
            return httpx.Response(
                302,
                headers={"Set-Cookie": "session=abc123; Path=/; HttpOnly"},
            )
        return httpx.Response(404)

    headers = password_login(
        origin="https://target.example",
        login_id="user-a",
        password="correct-password",
        start_url="https://target.example/app",
        transport=httpx.MockTransport(handler),
    )
    assert "username=user-a" in observed["body"]
    assert "password=correct-password" in observed["body"]
    assert "csrf=one" in observed["body"]
    assert "session=abc123" in headers["Cookie"]


def test_password_login_discovers_and_uses_encrypted_json_contract() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_der = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_id = "test-key"
    observed: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/":
            return httpx.Response(
                200,
                text='<script src="/assets/app.js"></script>',
                headers={"Content-Type": "text/html"},
            )
        if request.method == "GET" and request.url.path == "/assets/app.js":
            return httpx.Response(
                200,
                text=(
                    'const keyUrl="/security/e2e-keys";'
                    'const loginUrl="/auth/login/password";'
                    "const loginPassword=async({userId,password,deviceId})=>{};"
                ),
                headers={"Content-Type": "application/javascript"},
            )
        if request.method == "GET" and request.url.path == "/security/e2e-keys":
            return httpx.Response(
                200,
                json={
                    "keys": [
                        {
                            "keyId": key_id,
                            "publicKey": base64.b64encode(public_der).decode(),
                            "status": "ACTIVE",
                            "expiresAt": "2099-12-31T00:00:00Z",
                        }
                    ]
                },
            )
        if request.method == "POST" and request.url.path == "/auth/login/password":
            body = json.loads(request.content)
            envelope = body["password"]
            aes_key = private_key.decrypt(
                base64.b64decode(envelope["encryptedKey"]),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            plaintext = AESGCM(aes_key).decrypt(
                base64.b64decode(envelope["iv"]),
                base64.b64decode(envelope["ciphertext"])
                + base64.b64decode(envelope["tag"]),
                f"{key_id}|POST /auth/login/password|password".encode(),
            )
            observed.update(json.loads(plaintext))
            assert body["userId"] == "user-a"
            return httpx.Response(200, json={"accessToken": "memory-only-token"})
        return httpx.Response(404)

    session = password_login_session(
        origin="https://target.example",
        login_id="user-a",
        password="correct-password",
        transport=httpx.MockTransport(handler),
    )
    assert session.adapter == "e2e_envelope_json"
    assert session.headers == {"Authorization": "Bearer memory-only-token"}
    assert observed["v"] == "correct-password"
    assert observed["nonce"]
    assert observed["ts"]


def test_password_login_uses_http_basic_only_after_server_challenge() -> None:
    expected = "Basic " + base64.b64encode(b"user-a:correct-password").decode()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("Authorization") == expected:
            return httpx.Response(200, text="authenticated")
        return httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="test"'})

    session = password_login_session(
        origin="https://target.example",
        login_id="user-a",
        password="correct-password",
        transport=httpx.MockTransport(handler),
    )
    assert session.adapter == "http_basic"
    assert session.headers == {"Authorization": expected}


def test_password_login_builds_plain_json_request_from_openapi_schema() -> None:
    observed: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/openapi.json":
            return httpx.Response(
                200,
                json={
                    "openapi": "3.1.0",
                    "paths": {
                        "/api/session/login": {
                            "post": {
                                "requestBody": {
                                    "content": {
                                        "application/json": {
                                            "schema": {
                                                "type": "object",
                                                "required": ["username", "password", "deviceId"],
                                                "properties": {
                                                    "username": {"type": "string"},
                                                    "password": {"type": "string"},
                                                    "deviceId": {"type": "string"},
                                                },
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                },
            )
        if request.method == "POST" and request.url.path == "/api/session/login":
            observed.update(json.loads(request.content))
            return httpx.Response(200, json={"data": {"access_token": "json-token"}})
        return httpx.Response(404)

    session = password_login_session(
        origin="https://target.example",
        login_id="user-a",
        password="correct-password",
        transport=httpx.MockTransport(handler),
    )
    assert session.adapter == "openapi_json"
    assert session.headers == {"Authorization": "Bearer json-token"}
    assert observed["username"] == "user-a"
    assert observed["password"] == "correct-password"
    assert observed["deviceId"]
