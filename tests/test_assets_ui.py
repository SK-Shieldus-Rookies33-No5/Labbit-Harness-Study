"""Production Assets page, fixed loopback fixtures, and selection races."""

import json
import os
import re
import select
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import expect, sync_playwright
from test_asset_observations import AUTH, MARKER, PATH, A, archive_service  # noqa: F401
from test_read_runs import request

from base_harness.ui_jobs import UiJobServer

WEB = Path(__file__).resolve().parents[1] / "artex-web"
pytestmark = pytest.mark.skipif(
    not (WEB / ".next/BUILD_ID").is_file(), reason="build artex-web first"
)


@pytest.fixture
def gateway(archive_service):  # noqa: F811
    service, _ = archive_service
    with UiJobServer(service, port=0, token_principals={"a": "alice", "b": "bob"}) as jobs:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = dict(
            os.environ, ARTEX_UI_PORT=str(port), HARNESS_JOBS_PORT=str(urlsplit(jobs.url).port)
        )
        with subprocess.Popen(
            ["node", "server.mjs"],
            cwd=WEB,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        ) as process:
            try:
                deadline = time.monotonic() + 20
                while True:  # Next.js may print notices before the ready line
                    remaining = deadline - time.monotonic()
                    assert remaining > 0 and select.select([process.stdout], [], [], remaining)[0]
                    if "Artex local UI:" in process.stdout.readline():
                        break
                yield f"http://127.0.0.1:{port}"
            finally:
                process.terminate()
                process.wait(timeout=10)


def test_asset_gateway(gateway, archive_service, monkeypatch):  # noqa: F811
    service, _ = archive_service
    path = "/api/harness" + PATH
    assert json.loads(request(gateway, "GET", path, headers=AUTH)[1])["hosts"][0]["host"] == A
    assert request(gateway, "GET", path)[0] == 401
    assert request(gateway, "GET", path, headers=[("Authorization", "Bearer b")])[0] == 403
    monkeypatch.setattr(
        service, "asset_observations", lambda *_: pytest.fail("unexpected proxy read")
    )
    for suffix in ("?", "?run_id=other", "??ignored"):
        assert request(gateway, "GET", path + suffix, headers=AUTH)[0] == 400
    for method in ("HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
        assert request(gateway, method, path, headers=AUTH)[0] == 405
    assert request(gateway, "GET", path, body=b"x", headers=AUTH)[0] == 400
    assert (
        request(gateway, "GET", path, headers=[*AUTH, ("Transfer-Encoding", "chunked")])[0] == 400
    )
    for alternate in (
        path + "/",
        path.replace("run-a", "run-a%2frun-b"),
        path.replace("run-a", "../run-a"),
    ):
        assert request(gateway, "GET", alternate, headers=AUTH)[0] in (403, 404)


def test_assets_browser_selection(gateway, tmp_path):
    api = "/api/harness/"
    trace, outside, requests = [], [], []
    job = {
        "job_id": "pub-job",
        "schema_version": "experiment-1",
        "objective": MARKER,
        "name": MARKER,
        "target": {
            "base_url": "https://configured.invalid/" + MARKER,
            "allowed_hosts": ["declared.invalid:8443"],
        },
    }
    runs = [
        {
            "run_id": run,
            "job_id": "pub-job",
            "status": "completed",
            "is_terminal": True,
            "settlement_missing": False,
        }
        for run in ("run-a", "run-b")
    ]
    with sync_playwright() as playwright, playwright.chromium.launch() as browser:
        page = browser.new_page(
            viewport={"width": 390, "height": 844}, extra_http_headers=dict(AUTH)
        )

        page.on("request", lambda req: requests.append({"method": req.method, "url": req.url}))

        def route_resource(route):
            url = urlsplit(route.request.url)
            if url.netloc != urlsplit(gateway).netloc or route.request.method != "GET":
                outside.append(route.request.url)
                return route.abort()
            if url.path.startswith(api):
                trace.append(url.path)
            if url.path == api + "jobs":
                return route.fulfill(json={"jobs": [job], "total": 1})
            if url.path == api + "runs":
                return route.fulfill(json={"runs": runs, "total": 2})
            route.continue_()

        page.route("**/*", route_resource)
        page.goto(gateway + "/function/assets/?run_id=run-a")
        selectors = page.get_by_role("combobox")
        expect(selectors).to_have_count(2)
        expect(selectors.nth(1)).to_have_value("")
        selectors.nth(0).select_option("pub-job")
        expect(page.get_by_text("declared.invalid:8443")).to_be_visible()
        assert not any(path.endswith("asset-observations") for path in trace)
        selectors.nth(1).focus()
        selectors.nth(1).press("ArrowDown")
        selectors.nth(1).press("Enter")
        expect(page.get_by_role("cell", name=A, exact=True)).to_be_visible()
        page.get_by_role("button", name="HTTP", exact=False).click()
        expect(page.get_by_role("cell", name="8443", exact=True)).to_be_visible()
        assert page.locator('a[href="/function/tasks/detail?run_id=run-a"]').count() == 1
        assert MARKER not in page.locator("main").last.inner_html()
        evidence = Path(os.getenv("ASSETS_TEST_EVIDENCE", tmp_path))
        evidence.mkdir(exist_ok=True, parents=True)
        page.screenshot(path=evidence / "populated.png")

        # Hold two fetches even after abort, then deliver B and the earlier A after the new A.
        page.evaluate("""() => {
          const original = window.fetch;
          window.pendingAssets = [];
          window.fetch = (url, init) => String(url).endsWith('/asset-observations')
            ? new Promise(resolve => window.pendingAssets.push(
                (body, status = 200) => resolve(Response.json(body, {status}))))
            : original(url, init);
        }""")
        page.get_by_role("button", name=re.compile("다시 조회|重新读取")).click()
        page.wait_for_function("pendingAssets.length === 1")
        expect(page.get_by_role("table")).to_have_count(0)
        selectors.nth(1).select_option("run-b")
        page.wait_for_function("pendingAssets.length === 2")
        selectors.nth(1).select_option("run-a")
        page.wait_for_function("pendingAssets.length === 3")

        def deliver(index, run, host):
            row = {"host": host, "first_seq": 1, "count": 100, "status": 404}
            data = {
                "run_id": run,
                "job_id": "pub-job",
                "inspected": 100,
                "matched_total": 101,
                "eligible": 100,
                "storage": "available",
                "as_of_seq": 101,
                "excluded_copies": 0,
                "omitted": 0,
                "coverage": "partial",
                "hosts": [row],
                "services": [dict(row, scheme="https", port=443)],
            }
            page.evaluate("([i, body]) => pendingAssets[i](body)", [index, data])

        deliver(2, "run-a", "current.invalid")
        expect(page.get_by_role("cell", name="current.invalid")).to_be_visible()
        deliver(0, "run-a", "stale-a.invalid")
        deliver(1, "run-b", "stale-b.invalid")
        expect(page.get_by_role("table")).to_contain_text("current.invalid")
        expect(page.get_by_role("table")).not_to_contain_text("stale")
        expect(page.get_by_text("100 / 101", exact=False)).to_be_visible()
        page.screenshot(path=evidence / "partial.png")
        retry = page.get_by_role("button", name=re.compile("다시 조회|重新读取"))
        zero = {
            "run_id": "run-a",
            "job_id": "pub-job",
            "coverage": "complete",
            "storage": "available",
            "eligible": 0,
            "inspected": 0,
            "matched_total": 0,
            "as_of_seq": 0,
            "excluded_copies": 0,
            "omitted": 0,
            "hosts": [],
            "services": [],
        }
        responses = [
            (200, zero, "이 스냅샷에 저장된 공개 트래픽 0건|此快照保存了 0 条公开流量记录"),
            (
                200,
                dict(
                    zero,
                    coverage="not_captured",
                    storage="not_configured",
                    matched_total=None,
                    as_of_seq=None,
                ),
                "공개 트래픽이 기록되지|此归档未记录公开流量",
            ),
            (
                200,
                dict(
                    zero, coverage="partial", inspected=1, matched_total=1, as_of_seq=1, omitted=1
                ),
                "확인한 범위에 표시할 관측 없음|已检查范围内无可显示的观测",
            ),
            (
                200,
                dict(zero, inspected=1, matched_total=1, as_of_seq=1, excluded_copies=1),
                "제외한 사본 1|已排除副本 1",
            ),
            (503, {"error": {"code": "run_active"}}, "실행이 끝난 후|请在运行结束后"),
            (403, {"error": {"code": "forbidden"}}, "조회 권한이 없습니다|无权查看"),
            (200, dict(zero, matched_total=1), "데이터를 확인할 수 없습니다|无法验证数据"),
        ]
        for index, (status, body, message) in enumerate(responses, 3):
            retry.click()
            page.wait_for_function("(i) => pendingAssets.length > i", arg=index)
            page.evaluate(
                "([i, body, status]) => pendingAssets[i](body, status)", [index, body, status]
            )
            expect(page.get_by_text(re.compile(message))).to_be_visible()
            expect(page.get_by_text("declared.invalid:8443")).to_be_visible()
        retry.click()
        index = 3 + len(responses)
        page.wait_for_function("(i) => pendingAssets.length > i", arg=index)
        hosts = [
            {"host": f"host-{i}.invalid", "first_seq": i, "count": 1, "status": None}
            for i in range(1, 22)
        ]
        grouped = dict(
            zero,
            inspected=21,
            matched_total=21,
            as_of_seq=21,
            eligible=21,
            hosts=hosts,
            services=[dict(row, scheme="http", port=80) for row in hosts],
        )
        page.evaluate("([i, body]) => pendingAssets[i](body)", [index, grouped])
        expect(page.get_by_role("cell", name="host-21.invalid")).to_have_count(0)
        page.get_by_role("button", name=re.compile("다음|下一页")).click()
        expect(page.get_by_role("cell", name="host-21.invalid")).to_be_visible()
        assert page.evaluate("pendingAssets.length") == index + 1
        assert not page.evaluate(
            "(m) => [localStorage, sessionStorage].some(s => JSON.stringify(s).includes(m))",
            MARKER,
        )
        # A malformed catalog must not invalidate the independent run picker.
        invalid = {"jobs": [job, job], "total": 2}
        page.route("**/api/harness/jobs", lambda route: route.fulfill(json=invalid))
        page.reload()
        expect(
            page.get_by_text(re.compile("데이터를 확인할 수 없습니다|无法验证数据"))
        ).to_be_visible()
        expect(page.get_by_role("combobox")).to_have_count(1)
        page.get_by_role("combobox").select_option("run-a")
        expect(page.get_by_role("cell", name=A, exact=True)).to_be_visible()
        assert not outside
        assert trace.count(api + "runs/run-a/asset-observations") == 2
        (evidence / "requests.json").write_text(json.dumps(requests, indent=2))


@pytest.mark.parametrize(
    "archive_service",
    [[("proxy", "http://[::ffff:192.0.2.1]/", 200), ("tool", "http://[::ffff:c000:0201]/", 404)]],
    indirect=True,
)
def test_mapped_ipv6_spellings_share_one_visible_service(gateway):
    expected = {"host": "[::ffff:c000:201]", "count": 2, "first_seq": 1, "status": 200}
    status, body = request(gateway, "GET", "/api/harness" + PATH, headers=AUTH)
    assert status == 200
    observed = json.loads(body)
    assert observed["hosts"] == [expected]
    assert observed["services"] == [dict(expected, scheme="http", port=80)]
    with sync_playwright() as playwright, playwright.chromium.launch() as browser:
        page = browser.new_page(extra_http_headers=dict(AUTH))
        page.route(
            "**/*",
            lambda route: (
                route.continue_()
                if urlsplit(route.request.url).netloc == urlsplit(gateway).netloc
                else route.abort()
            ),
        )
        page.goto(gateway + "/function/assets/")
        page.locator("select").filter(has=page.locator('option[value="run-a"]')).select_option(
            "run-a"
        )
        expect(page.get_by_role("cell", name=expected["host"], exact=True)).to_be_visible()
        page.get_by_role("button", name="HTTP", exact=False).click()
        expect(page.get_by_role("row").filter(has_text=expected["host"])).to_have_count(1)
        expect(page.get_by_role("cell", name="80", exact=True)).to_be_visible()
