"""Check the local XSS form's real browser submission without starting a scan."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.server import LocalRunServer, ServerConfig


def test_xss_ui_form_submits_scope_and_shows_terminal_result(tmp_path):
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
                submitted: list[dict] = []
                external: list[str] = []
                origin = urlsplit(server.url).netloc
                snapshot = {
                    "run_id": "local-ui-smoke", "status": "completed",
                    "is_terminal": True, "objective_outcome": "incomplete",
                    "stop_reason": "planner_completed", "round_index": 1,
                    "tool_calls_used": 0, "findings_count": 0,
                }

                def route_request(route):
                    request = route.request
                    parsed = urlsplit(request.url)
                    if parsed.netloc != origin:
                        external.append(request.url)
                        route.abort()
                        return
                    path = parsed.path
                    if path == "/providers":
                        response = {
                            "providers": [
                                {"id": "openai", "label": "OpenAI API", "model": "gpt-6-luna",
                                 "kind": "cloud", "available": True},
                                {"id": "local", "label": "Local model", "model": "local-test",
                                 "kind": "local", "available": True},
                                {"id": "offline", "label": "Offline model", "model": "offline-test",
                                 "kind": "local", "available": False},
                            ],
                            "default_provider": "openai",
                        }
                        status = 200
                    elif path == "/runs" and request.method == "POST":
                        submitted.append(request.post_data_json)
                        response = snapshot
                        status = 201
                    elif path == "/runs/local-ui-smoke":
                        response = snapshot
                        status = 200
                    elif path == "/runs/local-ui-smoke/events":
                        response = {"events": [], "next_cursor": 0, "has_more": False}
                        status = 200
                    elif path == "/runs/local-ui-smoke/result":
                        response = {
                            "objective_outcome": "incomplete",
                            "stop_reason": "planner_completed",
                            "final_synthesis": "Local UI smoke test completed",
                            "vulnerabilities": [],
                        }
                        status = 200
                    elif path == "/runs/local-ui-smoke/state":
                        response = {"findings": [], "summaries": [
                            {"intent_id": "xss_keyword_verify", "tool_activities": [
                                {"tool_name": "xss_probe_plan", "status": "ok"},
                                {"tool_name": "xss_browser_probe", "status": "ok"},
                            ]},
                            {"intent_id": "xss_pageindex_verify", "tool_activities": [
                                {"tool_name": "xss_probe_plan", "status": "ok"},
                                {"tool_name": "xss_browser_probe", "status": "error",
                                 "preview": json.dumps({
                                     "reason_code": "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED",
                                     "limit": 512, "used": 512, "denied": 1,
                                 })},
                            ]},
                            {"intent_id": "xss_sorting_verify", "tool_activities": [
                                {"tool_name": "xss_probe_plan", "status": "ok"},
                                {"tool_name": "xss_browser_probe", "status": "error",
                                 "preview": json.dumps({
                                     "reason_code": "XSS_BROWSER_BLOCKED_REQUESTS",
                                     "blocked_request_paths": ["/assets/missing.css"],
                                     "blocked_other_origins": ["https://fonts.gstatic.com"],
                                 })},
                            ]},
                        ]}
                        status = 200
                    else:
                        route.continue_()
                        return
                    route.fulfill(
                        status=status, content_type="application/json",
                        body=json.dumps(response),
                    )

                page.route("**/*", route_request)
                assert page.goto(f"{server.url}/ui").status == 200
                assert page.locator("#provider").input_value() == "openai"
                assert page.locator('#provider option[value="offline"]').is_disabled()
                page.select_option("#provider", "local")
                page.fill("#objective", "Confirm reflected XSS execution")
                page.fill("#targets", "https://example.test/search?q=hello")
                assert page.locator("#mode-state").inner_text() == "브라우저 검증 OFF"
                page.click("#start")
                assert "XSS 실행 검증" in page.locator("#form-error").inner_text()
                assert not submitted
                page.select_option("#scan-mode", "xss_execution")
                assert page.locator("#mode-state").inner_text() == "안전 확인 필요"
                page.click("#start")
                assert "반복 GET 안전" in page.locator("#form-error").inner_text()
                assert not submitted
                page.check("#xss-browser")
                assert page.locator("#mode-state").inner_text() == "브라우저 검증 ON"
                assert page.locator("#phpsessid").is_visible()
                assert "매 실행마다" in page.locator(".session-field").inner_text()
                page.locator("#run-options > summary").click()
                page.fill("#phpsessid", "LocalSession2468")
                page.locator("#xss-options summary").click()
                page.fill("#xss-static-paths", "/assets/site.js")
                page.fill("#xss-versioned-fonts", "/fonts/site.woff2?v=1.2")
                page.fill("#xss-external-origins", "https://fonts.googleapis.com")
                page.click("#start")

                page.locator("#result-panel").wait_for(state="visible", timeout=5000)
                assert (
                    page.locator('.stage[aria-current="step"]').get_attribute("data-stage")
                    == "2"
                )
                assert page.locator("#badge").inner_text() == "미완료"
                assert "planner_completed" in page.locator("#stop-reason").inner_text()
                assert "512/512회" in page.locator("#run-error").inner_text()
                assert "pageindex" in page.locator("#run-error").inner_text()
                assert "브라우저 도구 정상 응답 1개, 정상 응답 없음 2개" in page.locator(
                    "#xss-coverage"
                ).inner_text()
                assert "브라우저 요청 차단" in page.locator("#run-error").inner_text()
                assert "/assets/missing.css" in page.locator("#xss-static-paths").input_value()
                assert "https://fonts.gstatic.com" in page.locator(
                    "#xss-external-origins"
                ).input_value()
                assert page.locator("#phpsessid").input_value() == ""
                assert len(submitted) == 1
                body = submitted[0]
                assert body["scope"] == {
                    "target_urls": ["https://example.test/search?q=hello"]
                }
                assert body["provider_id"] == "local"
                assert body["auth"] == {
                    "type": "phpsessid", "value": "LocalSession2468"
                }
                assert body["constraints"] == {
                    "max_rounds": 0, "max_total_intents": 32,
                    "max_total_steps": 160, "max_total_tool_calls": 160,
                }
                assert body["metadata"]["goal_kind"] == "xss_execution"
                assert body["metadata"]["xss_browser"] == "enabled"
                assert body["metadata"]["xss_repeat_safe_get"] == "confirmed"
                assert body["metadata"]["xss_auto_static_recovery"] == "enabled"
                assert body["metadata"]["xss_browser_requests_per_candidate"] == "2000"
                assert json.loads(body["metadata"]["xss_static_paths"]) == [
                    "/assets/site.js"
                ]
                assert json.loads(body["metadata"]["xss_versioned_font_paths"]) == [
                    "/fonts/site.woff2?v=1.2"
                ]
                assert json.loads(body["metadata"]["xss_external_static_origins"]) == [
                    "https://fonts.googleapis.com"
                ]
                assert body["background"] is True
                page.click("#start")
                page.locator("#result-panel").wait_for(state="visible", timeout=5000)
                assert len(submitted) == 2
                assert "auth" not in submitted[1]
                assert "로그인 세션 없이 익명 요청" in page.locator("#run-error").inner_text()
                assert not external
                context.close()
            finally:
                browser.close()
    finally:
        manager.shutdown(wait=True)


def test_xss_ui_stored_browser_budget_counts_each_worker_once(tmp_path):
    """Stored browser tools expose quota failures without inflating worker coverage."""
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
                origin = urlsplit(server.url).netloc
                snapshot = {
                    "run_id": "local-ui-stored", "status": "completed",
                    "is_terminal": True, "objective_outcome": "incomplete",
                    "stop_reason": "planner_completed", "round_index": 1,
                    "tool_calls_used": 0, "findings_count": 0,
                }
                exhausted = json.dumps({
                    "reason_code": "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED",
                    "limit": 512, "used": 512, "denied": 1,
                })

                def route_request(route):
                    request = route.request
                    parsed = urlsplit(request.url)
                    if parsed.netloc != origin:
                        route.abort()
                        return
                    path = parsed.path
                    if path == "/providers":
                        response = {"providers": [], "default_provider": ""}
                        status = 200
                    elif path == "/runs" and request.method == "POST":
                        response = snapshot
                        status = 201
                    elif path == "/runs/local-ui-stored":
                        response = snapshot
                        status = 200
                    elif path == "/runs/local-ui-stored/events":
                        response = {"events": [], "next_cursor": 0, "has_more": False}
                        status = 200
                    elif path == "/runs/local-ui-stored/result":
                        response = {"objective_outcome": "incomplete",
                                    "stop_reason": "planner_completed", "vulnerabilities": []}
                        status = 200
                    elif path == "/runs/local-ui-stored/state":
                        response = {"findings": [], "summaries": [
                            {"intent_id": "xss_memo_verify", "tool_activities": [
                                {"tool_name": "xss_browser_observe_stored_generic",
                                 "status": "error", "preview": exhausted},
                            ]},
                            {"intent_id": "xss_account_verify", "tool_activities": [
                                {"tool_name": "xss_browser_observe",
                                 "status": "error", "preview": exhausted},
                            ]},
                            {"intent_id": "xss_profile_verify", "tool_activities": [
                                {"tool_name": "xss_browser_observe_stored_generic", "status": "ok"},
                                {"tool_name": "xss_browser_observe", "status": "ok"},
                            ]},
                        ]}
                        status = 200
                    else:
                        route.continue_()
                        return
                    route.fulfill(status=status, content_type="application/json",
                                  body=json.dumps(response))

                page.route("**/*", route_request)
                assert page.goto(f"{server.url}/ui").status == 200
                page.fill("#objective", "Verify stored XSS browser execution")
                page.fill("#targets", "https://example.test/memo")
                page.select_option("#scan-mode", "xss_execution")
                page.check("#xss-browser")
                page.locator("#xss-options summary").click()
                assert "공유 상한 2,500회" in page.locator(
                    "#xss-browser-budget-estimate"
                ).inner_text()
                page.click("#start")
                page.locator("#result-panel").wait_for(state="visible", timeout=5000)
                budget_text = page.locator("#run-error").inner_text()
                assert "512/512회" in budget_text
                assert "2개 입력(memo, account)" in budget_text
                assert "입력 점검 작업 3개" in page.locator("#xss-coverage").inner_text()
                assert "정상 응답 1개, 정상 응답 없음 2개" in page.locator(
                    "#xss-coverage"
                ).inner_text()
                context.close()
            finally:
                browser.close()
    finally:
        manager.shutdown(wait=True)
