"""Published reflected POST findings require two approved browser navigations."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.parse import urlencode

import pytest

from base_harness.redaction import public_record_digest, public_transaction
from base_harness.report.scan import evidence_links, write_scan_report
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.types import (
    EvidenceRef,
    Finding,
    RunResult,
    ScanRequest,
    StopReason,
    Verdict,
    to_jsonable,
)

RUN = "post-run"
URL = "https://site.test/form"
MARKER = "__xss_probe_abcdef012345"
SOURCE_MARKER = "__xss_marker_abcdef012345"
VALUE = f"<img src=x onerror=window.{MARKER}=1>"
CSRF = "private-csrf-token-for-post-form"


def _record(cid: str, body: str, html: str, sent: int) -> dict:
    return {
        "run_id": RUN,
        "transaction_id": cid,
        "request": {
            "method": "POST", "url": URL,
            "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "text": html, "truncated": False},
        },
        "execution": {
            "sent_at": f"2026-11-21T00:00:{sent:02d}+00:00",
            "error": None, "timeout": False, "redirects": [],
        },
    }


def _case(
    tmp_path: Path, *, corrupt: str = "", planned: bool = False,
    script_kind: str = "", marker_baseline: bool = False,
) -> tuple[RunResult, Path]:
    assert not marker_baseline or planned
    base_value = (
        SOURCE_MARKER if marker_baseline else
        "seed_" + SOURCE_MARKER if planned else "17" if script_kind else "old"
    )
    probe_value = (
        f"17';}}window.{MARKER}=1;function __harness_resume_{MARKER}(){{var _='"
        if script_kind == "string" else
        f"17;}}window.{MARKER}=1;{{"
        if script_kind == "numeric" else VALUE
    )
    if script_kind == "string":
        base_html = (
            "<html><script>function fnEdit(x){location.href='next?id='"
            f"+'{base_value}';" + "}</script></html>"
        )
        probe_html = base_html.replace(f"'{base_value}'", f"'{probe_value}'")
    elif script_kind == "numeric":
        base_html = f"<html><script>function fnEdit(x){{result={base_value};}}</script></html>"
        probe_html = base_html.replace(f"result={base_value};", f"result={probe_value};")
    else:
        base_html = f"<html>{base_value}</html>"
        probe_html = f"<html>{probe_value}</html>"
    if corrupt == "script_source":
        base_html = "<html><script>function safe(){return 17;}</script></html>"
    base_body = urlencode({"q": base_value, "csrf_token": CSRF})
    probe_body = urlencode({"q": probe_value, "csrf_token": CSRF})
    raw_records = [
        _record("baseline", base_body, base_html, 0),
        _record("probe", probe_body, probe_html, 1),
    ]
    public_records = [public_transaction(record, RUN) for record in raw_records]
    assert CSRF not in json.dumps(public_records)
    source_url = "https://site.test/page"
    if marker_baseline:
        source = {
            "run_id": RUN, "transaction_id": "form_page",
            "request": {
                "method": "GET", "url": source_url, "headers": [],
                "body": {"state": "not_applicable", "text": "", "truncated": False},
            },
            "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "text/html"}],
                "body": {
                    "state": "captured", "truncated": False,
                    "text": "<form method='POST' action='/form'><input name='q' "
                            f"value='old'><input type='hidden' name='csrf_token' "
                            f"value='{CSRF}'></form>",
                },
            },
            "execution": {
                "sent_at": "2026-11-20T23:59:59+00:00",
                "error": None, "timeout": False, "redirects": [],
            },
        }
        transaction_rows = [public_transaction(source, RUN), *public_records]
    else:
        transaction_rows = public_records
    transactions = tmp_path / f"{RUN}.transactions.jsonl"
    transactions.write_text("".join(json.dumps(row) + "\n" for row in transaction_rows))
    observations = XssObservationStore()
    events: list[dict] = []

    def event(kind: str, cid: str, name: str, **extra) -> None:
        events.append({
            "run_id": RUN, "event": kind,
            "data": {"call_id": cid, "name": name, **extra},
        })

    if marker_baseline:
        event("tool_call", "form_page", "http_request", arguments={"url": source_url})
        event("tool_result", "form_page", "http_request", status="ok",
              synthetic=False, truncated=False, content="captured")

    for record, body in zip(raw_records, (base_body, probe_body), strict=True):
        cid = record["transaction_id"]
        name = (
            "xss_send_planned_post" if planned and cid == "probe" else
            "xss_send_marker_post" if marker_baseline and cid == "baseline" else
            "http_send"
        )
        args = (
            {
                "url": URL, "method": "POST", "source_call_id": "baseline",
                "replacement_marker": SOURCE_MARKER,
                "marker_prefix": "" if marker_baseline else "seed_",
                "input_location": "form_body", "parameter": "q",
                "probe_id": MARKER, "value": probe_value,
            }
            if name == "xss_send_planned_post"
            else {
                "url": URL, "method": "POST", "source_call_id": "form_page",
                "parameter": "q", "marker": SOURCE_MARKER,
            }
            if name == "xss_send_marker_post"
            else {
                "url": URL, "method": "POST", "body": body,
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            }
        )
        event("tool_call", cid, name, arguments=args)
        event("tool_result", cid, name, status="ok", synthetic=False,
              truncated=False, content="captured")
        event("approval_used", cid, name, arguments=args,
              approval_ref=f"approved-{cid}")

    for role, source, body, observed_at, active in (
        ("baseline", "baseline", base_body, 2, False),
        ("probe", "probe", probe_body, 3, True),
    ):
        cid = "control" if role == "baseline" else "browser"
        args = {
            "baseline_call_id": "baseline", "probe_call_id": "probe",
            "probe_id": MARKER, "parameter": "q", "input_location": "form_body",
            "observation_role": role, "method": "POST", "url": URL,
        }
        response_hash = hashlib.sha256(b"<html>observed response</html>").hexdigest()
        body_hash = hashlib.sha256(body.encode()).hexdigest()
        observations._record_runtime(RUN, cid, {
            "observation_kind": "reflected", "request_method": "POST",
            "input_location": "form_body", "observation_role": role,
            "source_transaction_id": source, "baseline_transaction_id": "baseline",
            "probe_transaction_id": "probe", "baseline_url": URL,
            "display_url": URL, "observed_value": probe_value, "probe_id": MARKER,
            "observed_at": f"2026-11-21T00:00:{observed_at:02d}+00:00",
            "render_mode": (
                "undetermined" if active and script_kind
                else "html" if active else "text"
            ),
            "literal_value_visible": False, "dom_element_created": active and not script_kind,
            "probe_executed": active, "reproduced_after_reload": False,
            "observation_complete": True, "observation_window_ms": 1500,
            "requests_seen": 1, "blocked_requests": 0,
            "navigation_method": "POST", "navigation_post_count": 1,
            "navigation_post_body_sha256": body_hash,
            "navigation_response_body_sha256": response_hash,
            "response_modified": False, "devtools_injected": False,
        })
        source_record = public_records[0 if role == "baseline" else 1]
        content = {
            "observation_call_id": cid, "source_kind": "browser_runtime",
            "observation_kind": "reflected", "request_method": "POST",
            "input_location": "form_body", "observation_role": role,
            "baseline_transaction_id": "baseline", "source_transaction_id": source,
            "display_url": URL, "http_record_sha256": public_record_digest(source_record),
            "observed_value_sha256": hashlib.sha256(probe_value.encode()).hexdigest(),
            "navigation_post_body_sha256": body_hash,
            "navigation_response_body_sha256": response_hash,
            "navigation_post_count": 1, "observation_complete": True,
            "probe_executed": active, "blocked_requests": 0,
        }
        event("tool_call", cid, "xss_browser_probe_post", arguments=args)
        event("tool_result", cid, "xss_browser_probe_post", status="ok",
              synthetic=False, truncated=False, content=json.dumps(content))
        event("approval_used", cid, "xss_browser_probe_post", arguments=args,
              approval_ref=f"approved-{cid}")
    observations.export(RUN, tmp_path / f"{RUN}.browser-observations.jsonl")
    finding = Finding(
        check="xss", verdict=Verdict.FAIL, title="반사형 XSS POST 점검",
        target=URL, rationale="실제 브라우저에서 실행",
        evidence=tuple(EvidenceRef(cid) for cid in (
            "baseline", "probe", "control", "browser"
        )), reason_code="XSS_BROWSER_EXECUTION",
    )
    verify_args = {
        "baseline_call_id": "baseline", "probe_call_id": "probe",
        "baseline_observation_call_id": "control", "observation_call_id": "browser",
        "probe_id": MARKER, "parameter": "q", "input_location": "form_body",
    }
    event("tool_call", "verify", "xss_verify_reflected", arguments=verify_args)
    event("tool_result", "verify", "xss_verify_reflected", status="ok",
          synthetic=False, truncated=False, content=json.dumps(to_jsonable(finding)))
    event("finding", "verify", "xss_verify_reflected", finding=to_jsonable(finding))
    if corrupt:
        if corrupt == "browser_result_hash":
            row = next(row for row in events if row["event"] == "tool_result"
                       and row["data"]["call_id"] == "browser")
            content = json.loads(row["data"]["content"])
            content["navigation_post_body_sha256"] = "0" * 64
            row["data"]["content"] = json.dumps(content)
        elif corrupt == "browser_approval":
            events = [row for row in events if not (
                row["event"] == "approval_used" and row["data"]["call_id"] == "browser"
            )]
        elif corrupt == "source_approval":
            events = [row for row in events if not (
                row["event"] == "approval_used" and row["data"]["call_id"] == "probe"
            )]
        elif corrupt == "response_digest":
            artifact = tmp_path / f"{RUN}.browser-observations.jsonl"
            rows = [json.loads(line) for line in artifact.read_text().splitlines()]
            rows[1]["navigation_response_body_sha256"] = "0" * 64
            artifact.write_text("".join(json.dumps(row) + "\n" for row in rows))
        elif corrupt == "planned_source":
            for row in events:
                if row["event"] in {"tool_call", "approval_used"} and (
                    row["data"]["call_id"] == "probe"
                ):
                    row["data"]["arguments"]["source_call_id"] = "probe"
    log = tmp_path / f"{RUN}.events.jsonl"
    log.write_text("".join(json.dumps(row) + "\n" for row in events))
    result = RunResult(
        run_id=RUN, task="POST XSS", stop_reason=StopReason.COMPLETED,
        final_text="done", findings=(finding,), steps=6, tool_calls=6,
        started_at="2026-11-21T00:00:00+00:00",
        ended_at="2026-11-21T00:00:04+00:00", log_path=str(log),
    )
    return result, transactions


@pytest.mark.parametrize("planned", [False, True])
def test_post_report_links_four_evidence_calls_with_redacted_csrf(
    tmp_path: Path, planned: bool
) -> None:
    result, transactions = _case(tmp_path, planned=planned)
    links, issues = evidence_links(result, transactions)
    assert issues == []
    assert len(links) == 6
    assert all(link["status"] == "linked" for link in links)
    _, report = write_scan_report(
        "post-scan", [(ScanRequest("x", "xss", URL, "POST XSS"), result, transactions)],
        tmp_path / "report",
    )
    assert report["summary"]["verdict"] == "FAIL"
    assert CSRF not in json.dumps(report)


def test_post_report_links_observed_form_marker_and_planned_probe(tmp_path: Path) -> None:
    result, transactions = _case(tmp_path, planned=True, marker_baseline=True)
    _, report = write_scan_report(
        "post-scan", [(ScanRequest("x", "xss", URL, "POST XSS"), result, transactions)],
        tmp_path / "report",
    )
    assert report["summary"]["verdict"] == "FAIL"
    assert all(link["status"] == "linked" for link in report["runs"][0]["evidence_links"])


@pytest.mark.parametrize("corrupt", [
    "browser_result_hash", "browser_approval", "source_approval", "response_digest",
])
def test_post_report_downgrades_broken_provenance(tmp_path: Path, corrupt: str) -> None:
    result, transactions = _case(tmp_path, corrupt=corrupt)
    _, report = write_scan_report(
        "post-scan", [(ScanRequest("x", "xss", URL, "POST XSS"), result, transactions)],
        tmp_path / "report",
    )
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_REPORT_LINK_UNAVAILABLE"


def test_planned_post_report_rejects_broken_source_link(tmp_path: Path) -> None:
    result, transactions = _case(tmp_path, planned=True, corrupt="planned_source")
    _, report = write_scan_report(
        "post-scan", [(ScanRequest("x", "xss", URL, "POST XSS"), result, transactions)],
        tmp_path / "report",
    )
    assert report["summary"]["verdict"] == "REVIEW"


@pytest.mark.parametrize("script_kind", ["string", "numeric"])
def test_post_script_execution_requires_source_context(
    tmp_path: Path, script_kind: str
) -> None:
    result, transactions = _case(tmp_path, script_kind=script_kind)
    _, report = write_scan_report(
        "post-scan", [(ScanRequest("x", "xss", URL, "POST XSS"), result, transactions)],
        tmp_path / "report",
    )
    assert report["summary"]["verdict"] == "FAIL"


@pytest.mark.parametrize("script_kind", ["string", "numeric"])
def test_post_script_execution_downgrades_when_source_sink_is_missing(
    tmp_path: Path, script_kind: str
) -> None:
    result, transactions = _case(
        tmp_path, script_kind=script_kind, corrupt="script_source"
    )
    _, report = write_scan_report(
        "post-scan", [(ScanRequest("x", "xss", URL, "POST XSS"), result, transactions)],
        tmp_path / "report",
    )
    assert report["summary"]["verdict"] == "REVIEW"
    assert report["findings"][0]["reason_code"] == "XSS_BROWSER_REPORT_LINK_UNAVAILABLE"
