"""The local UI hands a one-use session ticket to a run, never a cookie value."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.server import LocalRunServer, ServerConfig


def test_ui_uses_capture_ticket_and_invalidates_it_when_targets_change(tmp_path):
    sync_api = pytest.importorskip("playwright.sync_api")
    manager = Harness(
        HarnessConfig(log_dir=tmp_path, policy=PolicyConfig(allowed_hosts=("example.test",))),
        model=ScriptedClient([]),
    ).create_manager(out_dir=tmp_path)
    try:
        with (
            LocalRunServer(manager, ServerConfig()) as server,
            sync_api.sync_playwright() as playwright,
        ):
            try:
                browser = playwright.chromium.launch(headless=True)
            except sync_api.Error as exc:
                if "Executable doesn't exist" in str(exc):
                    pytest.skip("local Chromium is not installed")
                raise
            try:
                context = browser.new_context(service_workers="block")
                page = context.new_page()
                local_origin = urlsplit(server.url).netloc
                capture_posts: list[dict] = []
                submitted: list[dict] = []
                deleted: list[str] = []
                external: list[str] = []
                confirmed = False
                snapshot = {
                    "run_id": "capture-ui-test", "status": "completed",
                    "is_terminal": True, "objective_outcome": "incomplete",
                    "stop_reason": "planner_completed", "round_index": 1,
                    "tool_calls_used": 0, "findings_count": 0,
                }

                def route_request(route):
                    nonlocal confirmed
                    request = route.request
                    parsed = urlsplit(request.url)
                    if parsed.netloc != local_origin:
                        external.append(request.url)
                        route.abort()
                        return
                    path, method = parsed.path, request.method
                    if path == "/providers":
                        data, status = {
                            "providers": [], "default_provider": "",
                            "session_capture_available": True,
                        }, 200
                    elif path == "/session-captures" and method == "POST":
                        capture_posts.append(request.post_data_json)
                        confirmed = False
                        data, status = {"capture_id": "opaque-capture-01", "status": "waiting"}, 201
                    elif path == "/session-captures/opaque-capture-01/confirm":
                        confirmed = True
                        data = {"capture_id": "opaque-capture-01", "status": "checking"}
                        status = 200
                    elif path == "/session-captures/opaque-capture-01" and method == "GET":
                        data, status = {
                            "capture_id": "opaque-capture-01",
                            "status": "ready" if confirmed else "waiting",
                        }, 200
                    elif path == "/session-captures/opaque-capture-01" and method == "DELETE":
                        deleted.append(request.url)
                        data = {"capture_id": "opaque-capture-01", "status": "cancelled"}
                        status = 200
                    elif path == "/runs" and method == "POST":
                        submitted.append(request.post_data_json)
                        data, status = snapshot, 201
                    elif path == "/runs/capture-ui-test":
                        data, status = snapshot, 200
                    elif path == "/runs/capture-ui-test/events":
                        data, status = {"events": [], "next_cursor": 0, "has_more": False}, 200
                    elif path == "/runs/capture-ui-test/result":
                        data, status = {
                            "objective_outcome": "incomplete",
                            "stop_reason": "planner_completed",
                            "final_synthesis": "No execution evidence",
                            "vulnerabilities": [],
                        }, 200
                    elif path == "/runs/capture-ui-test/state":
                        data, status = {"findings": [], "summaries": []}, 200
                    else:
                        route.continue_()
                        return
                    route.fulfill(
                        status=status, content_type="application/json", body=json.dumps(data)
                    )

                page.route("**/*", route_request)

                def wait_for_status(value: str) -> None:
                    page.wait_for_function(
                        "(value) => document.querySelector('#session-status')"
                        ".textContent.includes(value)",
                        arg=value,
                    )

                assert page.goto(f"{server.url}/ui").status == 200
                page.fill("#objective", "Confirm reflected XSS execution")
                page.fill("#targets", "https://example.test/search?q=one")
                page.select_option("#scan-mode", "xss_execution")
                page.check("#xss-browser")
                page.click("#session-open")
                wait_for_status("전용 창에서 로그인")
                assert "로그인한 뒤 점검 대상 화면을 열고" in page.locator(
                    "#session-status"
                ).inner_text()
                assert "평소 로그인 페이지로 이동" in page.locator(
                    ".session-field .hint"
                ).first.inner_text()
                assert capture_posts == [{"url": "https://example.test/search?q=one"}]
                assert page.locator("#phpsessid").input_value() == ""
                page.click("#session-confirm")
                wait_for_status("브라우저 쿠키 확보")
                page.click("#start")
                page.locator("#result-panel").wait_for(state="visible", timeout=5000)
                assert submitted[0]["auth"] == {
                    "type": "capture_ticket", "id": "opaque-capture-01"
                }
                assert "PHPSESSID" not in json.dumps(submitted[0])
                assert page.locator("#phpsessid").input_value() == ""
                assert "확보한 브라우저 세션을 이번 점검에 전달했습니다" in page.locator(
                    "#session-status"
                ).inner_text()

                page.fill("#targets", "https://example.test/search?q=two")
                page.click("#session-open")
                wait_for_status("전용 창에서 로그인")
                page.click("#session-confirm")
                wait_for_status("브라우저 쿠키 확보")
                with page.expect_response(lambda response: (
                    response.url == f"{server.url}/session-captures/opaque-capture-01"
                    and response.request.method == "DELETE"
                )):
                    page.fill("#targets", "https://example.test/search?q=three")
                wait_for_status("대상 URL이 바뀌어")
                assert deleted == [f"{server.url}/session-captures/opaque-capture-01"]
                page.click("#start")
                assert "다시 로그인 연결" in page.locator("#form-error").inner_text()
                assert len(submitted) == 1
                assert not external
                context.close()
            finally:
                browser.close()
    finally:
        manager.shutdown(wait=True)


def test_general_capture_handles_browser_failure_consumed_ticket_and_reload(tmp_path):
    sync_api = pytest.importorskip("playwright.sync_api")
    manager = Harness(
        HarnessConfig(log_dir=tmp_path, policy=PolicyConfig(allowed_hosts=("example.test",))),
        model=ScriptedClient([]),
    ).create_manager(out_dir=tmp_path)
    try:
        with (
            LocalRunServer(manager, ServerConfig()) as server,
            sync_api.sync_playwright() as playwright,
        ):
            try:
                browser = playwright.chromium.launch(headless=True)
            except sync_api.Error as exc:
                if "Executable doesn't exist" in str(exc):
                    pytest.skip("local Chromium is not installed")
                raise
            try:
                context = browser.new_context(service_workers="block")
                page = context.new_page()
                local_origin = urlsplit(server.url).netloc
                capture_available = False
                created: list[str] = []
                deleted: list[str] = []
                submitted: list[dict] = []
                confirmed: set[str] = set()

                def route_request(route):
                    request = route.request
                    parsed = urlsplit(request.url)
                    if parsed.netloc != local_origin:
                        route.abort()
                        return
                    path, method = parsed.path, request.method
                    if path == "/providers":
                        data, status = {
                            "providers": [], "default_provider": "",
                            "session_capture_available": capture_available,
                        }, 200
                    elif path == "/session-captures" and method == "POST":
                        assert request.post_data_json == {
                            "url": "https://example.test/search?q=one"
                        }
                        ticket = f"{len(created) + 1:032x}"
                        created.append(ticket)
                        data, status = {"capture_id": ticket, "status": "opening"}, 201
                    elif path.startswith("/session-captures/"):
                        ticket = path.split("/")[2]
                        if method == "DELETE":
                            deleted.append(ticket)
                            data, status = {"capture_id": ticket, "status": "cancelled"}, 200
                        elif path.endswith("/confirm"):
                            confirmed.add(ticket)
                            data, status = {"capture_id": ticket, "status": "checking"}, 200
                        elif ticket == created[0]:
                            data, status = {
                                "capture_id": ticket, "status": "failed",
                                "reason_code": "browser_unavailable",
                            }, 200
                        else:
                            data, status = {
                                "capture_id": ticket,
                                "status": "ready" if ticket in confirmed else "waiting",
                            }, 200
                    elif path == "/runs" and method == "POST":
                        submitted.append(request.post_data_json)
                        data, status = {
                            "error": {
                                "code": "invalid_session",
                                "message": "session capture unavailable",
                            }
                        }, 409
                    else:
                        route.continue_()
                        return
                    route.fulfill(
                        status=status, content_type="application/json", body=json.dumps(data)
                    )

                page.route("**/*", route_request)
                assert page.goto(f"{server.url}/ui").status == 200
                page.locator("#session-open").wait_for(state="visible")
                page.wait_for_function(
                    "() => document.querySelector('#session-open').disabled"
                )
                assert "전용 로그인 창을 사용할 수 없습니다" in page.locator(
                    "#session-status"
                ).inner_text()

                capture_available = True
                page.reload()
                page.wait_for_function(
                    "() => !document.querySelector('#session-open').disabled"
                )
                page.fill("#objective", "Review authenticated page responses")
                page.fill("#targets", "https://example.test/search?q=one")
                page.click("#session-open")
                assert "반복 GET 안전 여부" in page.locator("#session-status").inner_text()
                assert not created

                page.check("#session-repeat-safe")
                page.click("#session-open")
                page.wait_for_function(
                    "() => document.querySelector('#session-status')"
                    ".textContent.includes('전용 로그인 창을 열 수 없습니다')"
                )
                assert len(created) == 1
                assert page.locator("#phpsessid").is_enabled()

                page.click("#session-open")
                page.wait_for_function(
                    "() => document.querySelector('#session-status')"
                    ".textContent.includes('전용 창에서 로그인')"
                )
                assert created[0] in deleted
                assert len(created) == 2
                page.click("#session-confirm")
                page.wait_for_function(
                    "() => document.querySelector('#session-status')"
                    ".textContent.includes('브라우저 쿠키 확보')"
                )
                page.click("#start")
                page.wait_for_function(
                    "() => document.querySelector('#form-error')"
                    ".textContent.includes('이미 사용됐습니다')"
                )
                assert submitted[0]["auth"] == {
                    "type": "capture_ticket", "id": created[1]
                }
                assert submitted[0]["metadata"] == {}
                assert page.locator("#session-open").is_enabled()
                assert "다시 사용할 수 없습니다" in page.locator(
                    "#session-status"
                ).inner_text()

                page.click("#session-open")
                page.wait_for_function(
                    "() => document.querySelector('#session-status')"
                    ".textContent.includes('전용 창에서 로그인')"
                )
                assert len(created) == 3
                page.reload()
                page.wait_for_function(
                    "() => !document.querySelector('#session-open').disabled"
                )
                assert created[2] in deleted
                assert "브라우저 쿠키 확보" not in page.locator("#session-status").inner_text()
                assert page.evaluate(
                    "() => sessionStorage.getItem('labbit.sessionCaptureCleanupId')"
                ) is None

                page.fill("#targets", "https://example.test/search?q=one")
                page.check("#session-repeat-safe")
                page.click("#session-open")
                page.wait_for_function(
                    "() => document.querySelector('#session-status')"
                    ".textContent.includes('전용 창에서 로그인')"
                )
                assert len(created) == 4
                page.select_option("#scan-mode", "xss_execution")
                page.wait_for_function(
                    "() => document.querySelector('#session-status')"
                    ".textContent.includes('점검 설정이 바뀌어')"
                )
                assert created[3] in deleted
                assert page.locator("#session-repeat-safe-label").is_hidden()
                context.close()
            finally:
                browser.close()
    finally:
        manager.shutdown(wait=True)
