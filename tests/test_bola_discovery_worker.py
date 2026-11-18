"""시작 URL에서 경로·객체를 찾아 파일 BOLA까지 연결하는 검사."""

import json

import httpx

from base_harness.types import Verdict
from base_harness.workers import run_bola_crawl_worker


def test_crawler_finds_collection_objects_and_file_downloads(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        token = request.headers.get("Authorization", "")
        suffix = "a" if token == "Bearer owner-secret" else "b"
        path = request.url.path
        if path == "/":
            return httpx.Response(
                200,
                text='<a href="/accounts">accounts</a><a href="/files">files</a>',
                headers={"Content-Type": "text/html"},
            )
        if path == "/accounts":
            return httpx.Response(
                200,
                json={"accounts": [{"id": f"account-{suffix}"}]},
                headers={"Cache-Control": "no-store"},
            )
        if path == "/files":
            return httpx.Response(
                200,
                json={"files": [{"id": f"file-{suffix}.pdf"}]},
                headers={"Cache-Control": "no-store"},
            )
        if path in {"/accounts/account-a", "/accounts/account-b"}:
            object_id = path.rsplit("/", 1)[-1]
            return httpx.Response(
                200,
                json={"id": object_id},
                headers={"Cache-Control": "no-store"},
            )
        if path in {"/files/file-a.pdf", "/files/file-b.pdf"}:
            object_id = path.rsplit("/", 1)[-1]
            return httpx.Response(
                200,
                content=f"PDF:{object_id}".encode(),
                headers={"Content-Type": "application/pdf", "Cache-Control": "private"},
            )
        return httpx.Response(404, json={"code": "NOT_FOUND"})

    output = run_bola_crawl_worker(
        origin="https://target.example",
        owner_auth_headers={"Authorization": "Bearer owner-secret"},
        requester_auth_headers={"Authorization": "Bearer requester-secret"},
        out_dir=tmp_path / "runs",
        max_pages=30,
        transport=httpx.MockTransport(handler),
    )
    failures = [item for item in output.run.result.findings if item.verdict is Verdict.FAIL]
    assert {item.reason_code for item in failures} >= {
        "BOLA_CASE_READ_CONFIRMED",
        "BOLA_CASE_FILE_READ_CONFIRMED",
    }
    candidates = output.candidates_path.read_text(encoding="utf-8")
    assert "객체 유형: `file_attachment`" in candidates
    assert "자동 생성한 사이트 연결 프로필" in candidates
    assert "https://target.example/accounts/{object_id}" in candidates
    assert "https://target.example/files/{object_id}" in candidates
    evidence = output.run.transactions_path.read_text(encoding="utf-8")
    assert "owner-secret" not in evidence
    assert "requester-secret" not in evidence
    events = output.run.log_path.read_text(encoding="utf-8")
    assert '"name": "bola_scan_plan"' in events
    responses = [
        event["data"]
        for line in events.splitlines()
        if (event := json.loads(line))["event"] == "model_response"
    ]
    assert [call["name"] for call in responses[0]["tool_calls"]] == ["bola_scan_plan"]
    assert {call["name"] for call in responses[1]["tool_calls"]} == {"http_request"}
    assert [call["name"] for call in responses[2]["tool_calls"]] == ["bola_verify_case"]
    assert [call["name"] for call in responses[3]["tool_calls"]] == ["bola_scan_plan"]
    assert {call["name"] for call in responses[4]["tool_calls"]} == {"http_request"}
    assert {response["model"] for response in responses} == {"deterministic-bola-replan-loop"}


def test_crawler_probes_missing_surfaces_and_resolves_colon_templates(tmp_path) -> None:
    seen: set[str] = set()

    def handler(request: httpx.Request) -> httpx.Response:
        seen.add(request.url.path)
        suffix = "a" if request.headers.get("Authorization") == "owner" else "b"
        if request.url.path == "/":
            return httpx.Response(
                200,
                text='<a href="/assets/app.js">app</a>',
                headers={"Content-Type": "text/html"},
            )
        if request.url.path == "/assets/app.js":
            return httpx.Response(
                200,
                text='const detail = "/support/inquiry/:id";',
                headers={"Content-Type": "application/javascript"},
            )
        if request.url.path == "/inquiries":
            return httpx.Response(200, json={"items": [{"id": f"inquiry-{suffix}-1"}]})
        if request.url.path == f"/support/inquiry/inquiry-{suffix}-1":
            return httpx.Response(
                200,
                json={"id": f"inquiry-{suffix}-1"},
                headers={"Cache-Control": "no-store"},
            )
        return httpx.Response(404, json={"code": "NOT_FOUND"})

    output = run_bola_crawl_worker(
        origin="https://target.example",
        owner_auth_headers={"Authorization": "owner"},
        requester_auth_headers={"Authorization": "requester"},
        out_dir=tmp_path / "runs",
        max_pages=40,
        transport=httpx.MockTransport(handler),
        allowed_url_paths=("/**",),
    )

    assert "/cards" in seen
    assert "/api/cards" in seen
    assert "/support/inquiry/inquiry-a-1" in seen
    report = output.run.reports["markdown"].read_text(encoding="utf-8")
    assert "대표 BOLA 기능 경로 확인" in report
    assert "기능 미구현(취약점 판정 아님)" in report
    evidence = output.run.transactions_path.read_text(encoding="utf-8")
    assert '"url": "https://target.example/cards"' in evidence
    assert '"source": "same-origin-crawl-or-surface-probe"' in evidence


def test_crawler_catalogs_openapi_js_and_source_map_without_running_writes(tmp_path) -> None:
    seen: set[tuple[str, str]] = set()

    def handler(request: httpx.Request) -> httpx.Response:
        seen.add((request.method, request.url.path))
        if request.url.path == "/":
            return httpx.Response(
                200,
                text='<script src="/app.js"></script>',
                headers={"Content-Type": "text/html"},
            )
        if request.url.path == "/app.js":
            return httpx.Response(
                200,
                text=(
                    'axios.patch("/api/orders/${orderId}", body);\n'
                    'fetch("/api/orders/${orderId}");\n'
                    'fetch("/api/messages/${messageId}", {method: "DELETE"});\n'
                    "//# sourceMappingURL=app.js.map"
                ),
                headers={"Content-Type": "application/javascript"},
            )
        if request.url.path == "/app.js.map":
            return httpx.Response(
                200,
                json={"sourcesContent": ['axios.delete("/api/files/${fileId}")']},
            )
        if request.url.path == "/openapi.json":
            return httpx.Response(
                200,
                json={
                    "paths": {
                        "/api/accounts/{account_id}": {"get": {}, "patch": {}},
                    }
                },
            )
        return httpx.Response(404, json={"code": "NOT_FOUND"})

    output = run_bola_crawl_worker(
        origin="https://target.example",
        owner_auth_headers={"Authorization": "owner"},
        requester_auth_headers={"Authorization": "requester"},
        out_dir=tmp_path / "catalog-runs",
        max_pages=40,
        transport=httpx.MockTransport(handler),
        allowed_url_paths=("/**",),
    )
    candidates = output.candidates_path.read_text(encoding="utf-8")
    assert "자동 발견 Endpoint 카탈로그" in candidates
    assert "`PATCH` | `https://target.example/api/accounts/{account_id}`" in candidates
    assert "`PATCH` | `https://target.example/api/orders/{id}`" in candidates
    assert "`DELETE` | `https://target.example/api/files/{id}`" in candidates
    assert "`DELETE` | `https://target.example/api/messages/{id}`" in candidates
    assert not any(method in {"PATCH", "DELETE"} for method, _ in seen)
