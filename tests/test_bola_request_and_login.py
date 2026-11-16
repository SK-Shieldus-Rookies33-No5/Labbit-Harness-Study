"""자연어 범위 해석과 아이디·비밀번호 로그인 어댑터 검사."""

import httpx

from base_harness.workers import parse_bola_prompt, password_login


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
        if request.url.path == "/security/e2e-keys":
            return httpx.Response(404, json={"code": "NOT_FOUND"})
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
