"""Exercise the exported Artex screens with Orca and synthetic loopback HTTP."""

import argparse
import json
import select
import socket
import subprocess
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread

import httpx
from test_artex_run_navigation import PUBLISHED, fixed_snapshots, publish_archives
from test_read_runs import artex_service, read_service, snapshot

PAGE = "/function/archive/detail/?id="


class DelayedResponse:
    def __init__(self):
        self.entered = Event()
        self.release = Event()
        self.disconnected = Event()


@contextmanager
def relay(upstream, response_overrides=None):
    fixtures = fixed_snapshots()
    pending = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            delay = pending.pop(self.path, None)
            if delay:
                delay.entered.set()
                while not delay.release.wait(timeout=0.02):
                    if select.select([self.connection], [], [], 0)[0] and not self.connection.recv(
                        1,
                        socket.MSG_PEEK,
                    ):
                        delay.disconnected.set()
                        return
            data = fixtures.get(self.path.removeprefix("/runs/"))
            content_type = "application/json"
            disposition = None
            override = (response_overrides or {}).get(self.path)
            if override is not None:
                status, body, *headers = override
                if headers:
                    content_type = headers[0].get("content-type", content_type)
                    disposition = headers[0].get("content-disposition")
            elif self.path == "/runs/late-unavailable":
                status, body = 502, b'{"error":{"code":"fixture_unavailable"}}'
            elif data is None:
                response = httpx.get(upstream + self.path, trust_env=False, timeout=5)
                status, body = response.status_code, response.content
                content_type = response.headers["content-type"]
                disposition = response.headers.get("content-disposition")
            else:
                status = 200
                body = data if isinstance(data, bytes) else json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            if disposition:
                self.send_header("Content-Disposition", disposition)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        holds = []

        def hold(run_id):
            delayed = DelayedResponse()
            holds.append(delayed)
            pending[f"/runs/{run_id}"] = delayed
            return delayed

        try:
            yield f"http://127.0.0.1:{server.server_port}", hold
        finally:
            for delayed in holds:
                delayed.release.set()
            server.shutdown()
            thread.join(timeout=2)


class Browser:
    def __init__(self, cli):
        self.cli = cli
        self.page = self.command("tab", "create", "--worktree", "current", "--url", "about:blank")[
            "browserPageId"
        ]

    def command(self, *args):
        command = [self.cli, *args, "--json"]
        proc = subprocess.run(command, capture_output=True, text=True, timeout=15)
        if proc.returncode:
            raise AssertionError((command, proc.stdout, proc.stderr))
        return json.loads(proc.stdout)["result"]

    def on_page(self, action, *args):
        return self.command(action, "--page", self.page, *args)

    def visit(self, url):
        self.on_page("goto", "--url", url)

    def wait(self, text):
        self.on_page("wait", "--text", text)

    def evaluate(self, expression):
        return json.loads(self.on_page("eval", "--expression", expression)["result"])

    def text(self):
        return self.evaluate("[document.querySelector('main').innerText]")[0]

    def reference(self, role, name):
        refs = self.on_page("snapshot", "--interactive")["refs"]
        return next(
            "@" + key for key, row in refs.items() if (row["role"], row.get("name")) == (role, name)
        )

    def click(self, role, name):
        self.on_page("click", "--element", self.reference(role, name))

    def open_id(self, run_id):
        self.on_page(
            "fill",
            "--element",
            self.reference("textbox", "실행 ID로 직접 열기"),
            "--value",
            run_id,
        )
        self.click("button", "열기")


def check_published(browser, web, directory, mount):
    browser.visit(web + "/")
    browser.wait("등록·마운트된 실행 1건")
    assert "007" in browser.text() and "1e3" not in browser.text()
    browser.click("link", PUBLISHED["007"][0])
    browser.wait("목표 미달")
    assert browser.evaluate("[location.search]") == ["?id=007"]
    assert "정상 종료" in browser.text() and "planner_completed" in browser.text()
    browser.on_page("reload")
    browser.wait("목표 미달")
    assert browser.evaluate("[location.search]") == ["?id=007"]
    browser.open_id("1e3")
    browser.wait("목표 달성")
    status_labels = {"completed": "정상 종료", "failed": "실패", "cancelled": "취소됨"}
    outcome_labels = {
        "incomplete": "목표 미달",
        "achieved": "목표 달성",
        "failed": "실패",
        "cancelled": "취소됨",
    }
    for run_id, (target, status, reason, outcome) in PUBLISHED.items():
        browser.visit(web + PAGE + run_id)
        browser.wait(target)
        assert browser.evaluate("[location.search]") == [f"?id={run_id}"]
        fields = browser.evaluate(
            'Array.from(document.querySelectorAll(".run-fields:not(.report-fields) dt"), '
            "dt => [dt.innerText, dt.nextElementSibling.innerText])"
        )
        assert dict(fields) == {
            "현재 상태": status_labels[status],
            "종료 사유": reason,
            "현재 목표 판정": outcome_labels[outcome],
        }
    browser.visit(web + PAGE + "missing-case")
    browser.wait("해당 실행 ID의 현재 상태를 찾을 수 없습니다.")
    hidden = directory / "temporarily-hidden.db"
    mount.rename(hidden)
    try:
        browser.visit(web + "/")
        browser.wait("실행 목록 조회 중 오류가 발생했습니다.")
    finally:
        hidden.rename(mount)


def check_fixed(browser, web):
    for run_id, text, shows_outcome in (
        ("queued-case", "대기 중", False),
        ("running-case", "진행 중", False),
        ("cancelling-case", "취소 요청됨", False),
        ("future-case", "알 수 없는 상태", False),
        ("conflicting-case", "정상 종료", False),
        ("missing-outcome", "판정 확인 불가", True),
        ("future-outcome", "판정 확인 불가", True),
        ("conflicting-outcome", "판정 확인 불가", True),
        ("bad-json", "실행 상세 조회 중 오류가 발생했습니다.", False),
        ("numeric-id", "실행 상세 조회 중 오류가 발생했습니다.", False),
        ("wrong-id", "실행 상세 조회 중 오류가 발생했습니다.", False),
    ):
        browser.visit(web + PAGE + run_id)
        browser.wait(text)
        content = browser.text()
        assert ("현재 목표 판정" in content) == shows_outcome
        assert "목표 달성" not in content


def check_transitions(browser, web, hold):
    browser.visit(web + PAGE + "1e3")
    browser.wait("목표 달성")
    browser.wait("리비전 목표 판정")
    assert browser.evaluate("""(() => {
      window.testDocument = "same-detail";
      window.testRequests = [];
      window.testReplies = [];
      const originalFetch = window.fetch.bind(window);
      window.fetch = (path, options = {}) => {
        window.testRequests.push(path);
        const {signal, ...withoutSignal} = options;
        return originalFetch(path, window.holdPastSelection ? withoutSignal : options)
          .then(async reply => {
            await reply.clone().arrayBuffer();
            window.testReplies.push([path, reply.status]);
            return reply;
          });
      };
      return [window.testDocument];
    })()""") == ["same-detail"]

    browser.open_id("007/../missing-case")
    browser.wait("실행 ID는 영숫자로")
    assert browser.evaluate("window.testRequests") == []

    slow = hold("007")
    browser.open_id("007")
    assert slow.entered.wait(3)
    browser.open_id("1e3")
    browser.wait("목표 달성")
    assert slow.disconnected.wait(3)

    browser.evaluate("[window.holdPastSelection = true]")
    for old_run, fixture_status in (("007", 200), ("late-missing", 404), ("late-unavailable", 502)):
        slow = hold(old_run)
        browser.open_id(old_run)
        assert slow.entered.wait(3)
        browser.open_id("1e3")
        browser.wait("목표 달성")
        slow.release.set()
        needle = json.dumps([f"/api/harness-read/runs/{old_run}", fixture_status])
        assert browser.evaluate(f"""(async () => {{
          const expected = JSON.stringify({needle});
          for (let attempt = 0; attempt < 100; attempt += 1) {{
            if (window.testReplies.some(item => JSON.stringify(item) === expected)) {{
              await new Promise(resolve => requestAnimationFrame(() =>
                requestAnimationFrame(resolve)));
              return [window.testDocument, location.search];
            }}
            await new Promise(resolve => setTimeout(resolve, 20));
          }}
          return [];
        }})()""")[:2] == ["same-detail", "?id=1e3"]
        content = browser.text()
        assert "목표 달성" in content and "찾을 수 없습니다" not in content
        assert "조회 서버에 연결할 수 없습니다" not in content
    browser.on_page("back")
    browser.wait("조회 서버에 연결할 수 없습니다.")
    assert browser.evaluate("[window.testDocument, location.search]") == [
        "same-detail",
        "?id=late-unavailable",
    ]
    browser.evaluate("[history.forward()]")
    browser.wait("목표 달성")
    assert browser.evaluate("[window.testDocument, location.search]") == ["same-detail", "?id=1e3"]
    paths = browser.evaluate("window.testRequests.filter(path => path.split('/').length === 4)")
    assert paths == [
        "/api/harness-read/runs/007",
        "/api/harness-read/runs/1e3",
        "/api/harness-read/runs/007",
        "/api/harness-read/runs/1e3",
        "/api/harness-read/runs/late-missing",
        "/api/harness-read/runs/1e3",
        "/api/harness-read/runs/late-unavailable",
        "/api/harness-read/runs/1e3",
        "/api/harness-read/runs/late-unavailable",
        "/api/harness-read/runs/1e3",
    ]
    assert (
        browser.evaluate("""performance.getEntriesByType("resource").filter(({name}) => {
      const url = new URL(name);
      return url.searchParams.has("_rsc") || url.pathname.endsWith(".txt");
    }).map(({name}) => name)""")
        == []
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--orca", required=True, help="path to this workspace's Orca executable")
    args = parser.parse_args()
    browser = Browser(args.orca)
    try:
        with TemporaryDirectory(prefix="artex-stage2-browser-") as tmp:
            directory = Path(tmp)
            root, mount = publish_archives(directory)
            before = snapshot(directory)
            with (
                read_service(root, "--mount", str(mount)) as (api, _),
                relay(api) as (delayed_api, hold),
                artex_service(delayed_api) as web,
            ):
                check_published(browser, web, directory, mount)
                check_fixed(browser, web)
                check_transitions(browser, web, hold)
            with read_service(root) as (api, _), artex_service(api) as web:
                browser.visit(web + "/")
                browser.wait("등록·마운트된 실행 0건")
            assert snapshot(directory) == before
        print("Artex browser: published, fixed snapshots, navigation, race, and file checks passed")
    finally:
        browser.command("tab", "close", "--page", browser.page)


if __name__ == "__main__":
    main()
