"""Check archived activity and the intent graph in the Orca browser."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
from urllib.parse import parse_qs, urlsplit

import httpx
from artex_stage2_browser import PAGE, Browser
from test_artex_activity import (
    EMPTY,
    FOREIGN,
    LEGACY,
    PENDING,
    PRIVATE,
    RUN,
    activity_relay,
    archive_activity,
    begin_stream,
    graph_state,
    wait_for_stream_disconnect,
    write_frame,
)
from test_read_runs import artex_service, read_service, snapshot


def tab(browser, name):
    browser.click("tab", name)


def details(browser, web, run_id, name):
    browser.visit(web + PAGE + run_id)
    browser.wait(run_id)
    tab(browser, name)


def check_archives(browser, web):
    details(browser, web, RUN, "활동")
    browser.wait("worker-public-event")
    assert PRIVATE not in browser.text()

    tab(browser, "트래픽")
    browser.wait("fixture-0")
    assert PRIVATE not in browser.text()
    assert browser.evaluate(
        '[Array.from(document.querySelectorAll("main a")).some(a => a.href.includes("fixture-"))]'
    ) == [False]
    browser.click("button", "http://127.0.0.1:1/fixture-0?token=[masked]")
    browser.wait("Authorization: [masked]")
    browser.click("button", "응답")
    browser.wait('"password": "[masked]"')
    browser.click("button", "다음 페이지")
    browser.wait("이전 페이지")
    assert browser.evaluate("""[performance.getEntriesByType("resource").some(({name}) => {
      const url = new URL(name);
      return url.pathname.endsWith("/traffic") && url.searchParams.has("offset") &&
        url.searchParams.get("as_of_seq") === "5001";
    })]""") == [True]
    browser.on_page(
        "fill",
        "--element",
        browser.reference("textbox", "마스킹 기록 검색"),
        "--value",
        "never-found",
    )
    browser.click("button", "검색")
    browser.wait("다음 페이지가 있는지 확인할 수 없습니다.")

    tab(browser, "인텐트 그래프")
    browser.wait("intent-planned")
    browser.wait("worker-summary")
    browser.wait("worker-public-event")
    assert "intent-nolink" in browser.text() and PRIVATE not in browser.text()
    assert "asset:public-url" not in browser.text()

    details(browser, web, LEGACY, "인텐트 그래프")
    browser.wait("보관된 게시 상태에 공개 그래프 기록이 없습니다.")
    browser.wait("intent-pair")
    browser.wait("worker-pair")
    assert "intent-unlinked" in browser.text() and "worker-unlinked" in browser.text()
    assert browser.evaluate("""[Array.from(
      document.querySelectorAll(".intent-graph-relations li"), element => element.innerText
    ).every(record => !/intent-unlinked|worker-unlinked/.test(record))]""") == [True]
    tab(browser, "트래픽")
    browser.wait("이 실행은 트래픽 저장소가 설정되지 않았습니다.")

    details(browser, web, EMPTY, "인텐트 그래프")
    browser.wait("표시할 공개 그래프 노드가 없습니다.")
    assert "intent-pair" not in browser.text()
    tab(browser, "트래픽")
    browser.wait("저장된 트래픽이 없습니다.")
    details(browser, web, PENDING, "활동")
    browser.wait("worker-pair")
    browser.wait("게시 전 보관본의 이벤트 페이지를 표시합니다.")
    tab(browser, "인텐트 그래프")
    browser.wait("아직 게시된 상태가 없습니다.")
    browser.wait("worker-pair")


def event_row(seq, worker):
    return {
        "run_id": RUN,
        "seq": seq,
        "event": "worker_event",
        "ts": "2026-11-26T00:02:00Z",
        "round_index": 1,
        "intent_id": "intent-planned",
        "worker_run_id": worker,
    }


class ControlledActivity:
    def __init__(self, upstream):
        self.upstream = upstream
        self.stream_cursors = []
        self.disconnected = Event()
        self.foreign_state = False
        self.delay_state = False
        self.state_requested = Event()
        self.release_state = Event()
        self.traffic_busy = False

    def json_response(self, handler, status, body):
        self.response(handler, status, json.dumps(body).encode(), "application/json")

    @staticmethod
    def response(handler, status, body, content_type, disposition=None):
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        if disposition:
            handler.send_header("Content-Disposition", disposition)
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.wfile.write(body)

    def __call__(self, handler):
        url = urlsplit(handler.path)
        if url.path == f"/runs/{RUN}/events/stream":
            cursor = int(parse_qs(url.query).get("after_seq", [0])[0])
            self.stream_cursors.append(cursor)
            begin_stream(handler)
            if len(self.stream_cursors) == 1:
                latest = cursor + 1
                row = event_row(latest, "worker-timeout-first")
                write_frame(handler, "worker_event", latest, row)
                write_frame(handler, "worker_event", latest, row)
                write_frame(
                    handler,
                    "stream_timeout",
                    latest,
                    {
                        "run_id": RUN,
                        "next_cursor": latest,
                        "reason": "max_stream_duration_reached",
                    },
                )
            else:
                write_frame(
                    handler, "worker_event", cursor + 1, event_row(cursor + 1, "worker-reconciled")
                )
                wait_for_stream_disconnect(handler, self.disconnected)
            return
        if self.foreign_state and url.path == f"/runs/{RUN}/state":
            value = graph_state(FOREIGN)
            value["nodes"][1]["node_id"] = "intent:foreign-response-node"
            self.json_response(handler, 200, value)
            return
        if self.traffic_busy and url.path == f"/runs/{RUN}/traffic":
            self.json_response(handler, 503, {"error": {"code": "traffic_store_busy"}})
            return
        if self.delay_state and url.path == f"/runs/{RUN}/state":
            self.state_requested.set()
            self.release_state.wait(10)
        received = httpx.get(self.upstream + handler.path, trust_env=False, timeout=5)
        self.response(
            handler,
            received.status_code,
            received.content,
            received.headers["content-type"],
            received.headers.get("content-disposition"),
        )


def check_controlled(browser, web, controls):
    details(browser, web, RUN, "활동")
    browser.wait("worker-timeout-first")
    browser.wait("worker-reconciled")
    assert len(controls.stream_cursors) == 2
    assert controls.stream_cursors[1] == controls.stream_cursors[0] + 1
    assert browser.text().count("worker-timeout-first") == 1
    controls.traffic_busy = True
    tab(browser, "트래픽")
    assert controls.disconnected.wait(4)
    browser.wait("트래픽 저장소를 지금 읽을 수 없습니다 (503).")

    controls.foreign_state = True
    tab(browser, "인텐트 그래프")
    browser.wait("worker-public-event")
    assert "foreign-response-node" not in browser.text()
    assert "worker-summary" not in browser.text()

    controls.foreign_state = False
    controls.delay_state = True
    tab(browser, "보고서")
    target = json.dumps(f"/api/harness-read/runs/{RUN}/state")
    browser.evaluate(f"""(() => {{
      const original = window.fetch.bind(window);
      window.lateGraphReply = false;
      window.fetch = async (path, options = {{}}) => {{
        if (path !== {target}) return original(path, options);
        const {{signal, ...withoutSignal}} = options;
        const response = await original(path, withoutSignal);
        const readJson = response.json.bind(response);
        response.json = async () => {{
          const result = await readJson();
          setTimeout(() => {{ window.lateGraphReply = response.status === 200; }}, 0);
          return result;
        }};
        return response;
      }};
      return [true];
    }})()""")
    try:
        tab(browser, "인텐트 그래프")
        assert controls.state_requested.wait(3)
        browser.open_id(FOREIGN)
        tab(browser, "인텐트 그래프")
        browser.wait("foreign-intent")
    finally:
        controls.release_state.set()
    deadline = monotonic() + 6
    while monotonic() < deadline:
        if browser.evaluate("[window.lateGraphReply]") == [True]:
            break
        sleep(0.05)
    else:
        raise AssertionError("The browser did not receive the delayed state response")
    assert "foreign-intent" in browser.text()
    assert "intent-planned" not in browser.text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--orca", required=True, help="path to the Orca CLI")
    args = parser.parse_args()
    browser = Browser(args.orca)
    try:
        with TemporaryDirectory(prefix="artex-stage4-browser-") as directory:
            root_path = Path(directory)
            root, mount, _ = archive_activity(root_path, many=True)
            before = snapshot(root_path)
            with read_service(root, "--mount", str(mount)) as (api, _):
                with artex_service(api) as web:
                    check_archives(browser, web)
                controls = ControlledActivity(api)
                with activity_relay(controls) as upstream, artex_service(upstream) as web:
                    check_controlled(browser, web, controls)
            assert snapshot(root_path) == before
        print(
            "Artex browser: activity, masked traffic, intent graph, SSE recovery and abort passed"
        )
    finally:
        browser.command("tab", "close", "--page", browser.page)


if __name__ == "__main__":
    main()
