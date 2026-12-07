"""Check approval revision selection against detached SQLite in the Orca browser."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from artex_stage2_browser import PAGE, Browser
from artex_stage3_browser import fields, select_revision
from test_approval_publication_roundtrip import _build_public_copies
from test_read_runs import artex_service, read_service, snapshot


def check_approval(browser, web, initial, correction):
    browser.visit(web + PAGE + initial.run)
    browser.wait("현재 목표 판정")
    selections = (
        (correction, "목표 미달", "incomplete"),
        (initial, "목표 달성", "achieved"),
        (correction, "목표 미달", "incomplete"),
    )
    for index, (candidate, label, markdown_outcome) in enumerate(selections):
        if index:
            select_revision(browser, candidate.revision)
        browser.wait(candidate.decision_id)
        assert browser.evaluate("[document.querySelector('.revision-picker select').value]") == [
            str(candidate.revision)
        ]
        assert fields(browser)["리비전 목표 판정"] == label
        assert fields(browser)["정산 ID"] == candidate.decision_id
        assert fields(browser, report=False)["현재 목표 판정"] == "목표 미달"
        header, verdict, rendered = browser.evaluate("""(() => {
            const report = document.querySelector('.report-markdown');
            return [report.querySelector('h1').textContent,
                    report.querySelector('li code').textContent, report.textContent];
        })()""")
        assert (header, verdict) == ("고정 보고서", markdown_outcome)
        assert candidate.decision_id in rendered
        assert ("운영자 정정 · 1" in rendered) == (candidate.revision == 1)

    received = browser.evaluate(
        'performance.getEntriesByType("resource").map(({name}) => new URL(name).pathname)'
    )
    for revision in (0, 1):
        path = f"/api/harness-read/runs/{initial.run}/report/revisions/{revision}/published"
        for fmt in ("json", "markdown"):
            assert f"{path}/{fmt}" in received


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--orca", required=True, help="path to the Orca CLI")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="artex-approval-browser-") as tmp:
        directory = Path(tmp)
        copies, initial, correction, _ = _build_public_copies(directory)
        root = directory / "read"
        root.mkdir()
        before = snapshot(directory)
        browser = Browser(args.orca)
        try:
            with (
                read_service(root, "--mount", str(copies[1])) as (api, _),
                artex_service(api) as web,
            ):
                check_approval(browser, web, initial, correction)
        finally:
            browser.command("tab", "close", "--page", browser.page)
        assert snapshot(directory) == before
    print("Artex browser: approval revision 1 → 0 → 1, Markdown and source preservation passed")


if __name__ == "__main__":
    main()
