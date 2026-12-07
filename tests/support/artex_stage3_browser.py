"""Check report selection, archived fallbacks and Markdown with the Orca browser."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from artex_stage2_browser import PAGE, Browser, relay
from test_artex_published_report import BASE, LEGACY, OTHER, RUN, archive_reports
from test_read_runs import artex_service, read_service, snapshot, synthetic_upstream

OLD_MD = BASE + "/0/published/markdown"


def select_revision(browser, number):
    browser.on_page(
        "select", "--element", browser.reference("combobox", "게시 리비전"), "--value", str(number)
    )


def fields(browser, report=True):
    selector = ".report-fields" if report else ".run-fields:not(.report-fields)"
    return dict(
        browser.evaluate(
            f'Array.from(document.querySelectorAll("{selector} dt"), '
            "dt => [dt.innerText, dt.nextElementSibling.innerText])"
        )
    )


def no_publication(browser):
    assert browser.evaluate(
        '[document.querySelectorAll(".report-fields,.report-markdown").length]'
    ) == [0]


def check_archived(browser, web, expected):
    browser.visit(web + PAGE + RUN)
    browser.wait("리비전 목표 판정")
    assert browser.evaluate("[document.querySelector('.revision-picker select').value]") == ["1"]
    assert fields(browser)["리비전 목표 판정"] == "목표 달성"
    assert fields(browser)["정산 ID"] == json.loads(expected[1]["json"])["settlement"]["id"]
    select_revision(browser, 0)
    browser.wait("목표 미달")
    assert fields(browser)["리비전 목표 판정"] == "목표 미달"
    assert fields(browser)["정산 ID"] == json.loads(expected[0]["json"])["settlement"]["id"]
    assert fields(browser, report=False)["현재 목표 판정"] == "목표 달성"
    assert browser.evaluate("""(() => {
      const report = document.querySelector(".report-markdown");
      const unsafe = 'a,img,iframe,object,embed,script,input,[href],[src],[srcset],[style],[id]';
      return [!!report.querySelector('table'), !!report.querySelector('ul'),
        report.querySelector('pre code')?.textContent.trim(),
        report.querySelectorAll(unsafe).length,
        report.textContent.includes('이미지 대체 텍스트'),
        report.textContent.includes('외부 링크 텍스트')];
    })()""") == [True, True, "코드 표본", 0, True, True]
    received = browser.evaluate(
        'performance.getEntriesByType("resource").map(({name}) => new URL(name).pathname)'
    )
    for revision in (0, 1):
        for fmt in ("json", "markdown"):
            assert "/api/harness-read" + BASE + f"/{revision}/published/{fmt}" in received


def check_declared_states(browser, web):
    browser.visit(web + PAGE + LEGACY)
    browser.wait("옛 구조화 기록입니다. 게시된 Markdown이 없습니다.")
    assert "현재 상태를 찾을 수 없습니다" in browser.text()
    assert "legacy-item" in browser.text()
    no_publication(browser)
    for run_id, marker in (
        ("missing-case", "해당 실행의 보고서 기록을 찾을 수 없습니다."),
        ("pending-case", "아직 보고서가 게시되지 않았습니다."),
    ):
        browser.visit(web + PAGE + run_id)
        browser.wait(marker)
        no_publication(browser)
    for run_id, expected in (("reporter-case", "목표 미달"), ("fallback-case", "실패")):
        browser.visit(web + PAGE + run_id)
        browser.wait("리비전 목표 판정")
        assert fields(browser)["리비전 목표 판정"] == expected
    browser.visit(web + PAGE + "reporter-case")
    browser.wait("리비전 목표 판정")
    select_revision(browser, 0)
    browser.wait("리비전 목표 판정")
    assert fields(browser)["리비전 목표 판정"] == "목표 미달"


def status_override(status, code):
    return status, json.dumps({"error": {"code": code}}).encode()


def check_partial_failures(browser, web, overrides, expected):
    browser.visit(web + PAGE + RUN)
    browser.wait("리비전 목표 판정")
    for response, marker in (
        (status_override(404, "revision_not_found"), "선택한 리비전의 보고서를 찾을 수 없습니다."),
        (status_override(500, "invalid_export"), "공개 보고서를 검증할 수 없습니다."),
        (
            status_override(422, "original_reference_unverifiable"),
            "원본 보존 영수증을 검증할 수 없습니다.",
        ),
        (
            status_override(400, "validation_error"),
            "보고서 요청을 검증할 수 없거나 조회 한도를 초과했습니다.",
        ),
        (
            (
                200,
                expected[0]["markdown"],
                {
                    "content-type": "text/markdown",
                    "content-disposition": f'attachment; filename="{RUN}.rev-0001.md"',
                },
            ),
            "공개 보고서를 검증할 수 없습니다.",
        ),
    ):
        overrides[OLD_MD] = response
        select_revision(browser, 0)
        browser.wait(marker)
        no_publication(browser)
        assert fields(browser, report=False)["현재 목표 판정"] == "목표 달성"
        select_revision(browser, 1)
        browser.wait("리비전 목표 판정")
    overrides.clear()


def await_late_reply(browser, url, status):
    needle = json.dumps((url, status))
    deadline = monotonic() + 10
    while monotonic() < deadline:
        document, delivered = browser.evaluate(f"""[
          window.reportDocument,
          window.reportReplies.some(item => JSON.stringify(item) === JSON.stringify({needle}))
        ]""")
        assert document == "same-report-document"
        if delivered:
            return
        sleep(0.05)
    raise AssertionError(f"The browser did not receive HTTP {status} for {url}")


def check_transitions(browser, web, hold, overrides):
    browser.visit(web + PAGE + RUN)
    browser.wait("리비전 목표 판정")
    slow_path = OLD_MD.removeprefix("/runs/")
    slow = hold(slow_path)
    select_revision(browser, 0)
    assert slow.entered.wait(3)
    no_publication(browser)
    select_revision(browser, 1)
    browser.wait("리비전 목표 판정")
    assert slow.disconnected.wait(3)

    browser.evaluate("""(() => {
      window.reportDocument = "same-report-document";
      window.reportReplies = [];
      const original = window.fetch.bind(window);
      window.fetch = (path, options = {}) => {
        const {signal, ...withoutSignal} = options;
        return original(path, withoutSignal).then(async reply => {
          await reply.clone().arrayBuffer();
          const completed = () => window.reportReplies.push([path, reply.status]);
          const readText = reply.text.bind(reply);
          const readJson = reply.json.bind(reply);
          const track = read => async () => {
            const body = await read();
            setTimeout(completed, 0);
            return body;
          };
          reply.text = track(readText);
          reply.json = track(readJson);
          return reply;
        });
      };
      return [true];
    })()""")
    for status in (200, 503):
        browser.evaluate("[window.reportReplies = []]")
        if status == 503:
            overrides[OLD_MD] = status_override(503, "traffic_store_busy")
        slow = hold(slow_path)
        select_revision(browser, 0)
        assert slow.entered.wait(3)
        no_publication(browser)
        select_revision(browser, 1)
        browser.wait("리비전 목표 판정")
        slow.release.set()
        await_late_reply(browser, "/api/harness-read" + OLD_MD, status)
        assert fields(browser)["리비전 목표 판정"] == "목표 달성"
        assert "잠시 후 다시 시도하세요" not in browser.text()
    overrides.clear()

    browser.evaluate("[window.reportReplies = []]")
    slow = hold(slow_path)
    select_revision(browser, 0)
    assert slow.entered.wait(3)
    browser.open_id(OTHER)
    browser.wait("리비전 목표 판정")
    slow.release.set()
    await_late_reply(browser, "/api/harness-read" + OLD_MD, 200)
    report = browser.evaluate("[document.querySelector('.report-markdown').innerText]")[0]
    assert "다른 실행 보고서" in report and "과거 보고서 표본" not in report
    assert browser.evaluate("[location.search]") == [f"?id={OTHER}"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--orca", required=True, help="path to the Orca CLI")
    args = parser.parse_args()
    browser = Browser(args.orca)
    try:
        with TemporaryDirectory(prefix="artex-stage3-browser-") as tmp:
            directory = Path(tmp)
            overrides = {}
            with synthetic_upstream() as (canary, calls):
                root, mount, expected = archive_reports(directory, canary)
                before = snapshot(directory)
                with (
                    read_service(root, "--mount", str(mount)) as (api, _),
                    relay(api, overrides) as (upstream, hold),
                    artex_service(upstream) as web,
                ):
                    check_archived(browser, web, expected[RUN])
                    check_declared_states(browser, web)
                    check_partial_failures(browser, web, overrides, expected[RUN])
                    check_transitions(browser, web, hold, overrides)
                assert calls == [], calls
            assert snapshot(directory) == before
        print("Artex browser: archived reports, legacy, partial failures, race and Markdown passed")
    finally:
        browser.command("tab", "close", "--page", browser.page)


if __name__ == "__main__":
    main()
