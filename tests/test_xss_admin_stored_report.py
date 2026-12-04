"""Administrator stored-XSS proof survives only a linked, approved public export."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from base_harness.redaction import projected_arguments, public_transaction
from base_harness.report.scan import evidence_links
from base_harness.settlement import verified_xss_rows
from base_harness.tools.builtin.xss.png_attachment import _multipart_body
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.types import (
    EvidenceRef, Finding, RunResult, StopReason, ToolActivitySummary, ToolStatus,
    VerifiedXssExecution, Verdict, to_jsonable,
)


RUN = "admin-worker"
ADMIN = "https://bank.example:8443"
CUSTOMER = "https://bank.example"
PROBE = "__admin_probe"
DISPLAY = ADMIN + "/console/inquiries"
READ = ADMIN + "/admin/inquiries"
WRITE = CUSTOMER + "/api/support/inquiries"


def _transaction(
    call_id: str, method: str, url: str, auth: str, response: str,
    *, body: str = "", second: int = 0, content_type: str = "application/json",
    text_lossy: bool = False,
) -> dict:
    raw = {
        "run_id": RUN,
        "transaction_id": call_id,
        "request": {
            "method": method, "url": url, "auth_context_id": auth,
            "headers": [{"name": "Content-Type", "value": content_type}],
            "body": {
                "state": "captured" if method == "POST" else "not_applicable",
                "text": body, "truncated": False,
                **({"text_lossy": True} if text_lossy else {}),
            },
        },
        "response": {
            "status": 201 if method == "POST" else 200,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "body": {"state": "captured", "text": response, "truncated": False},
        },
        "execution": {
            "sent_at": f"2026-12-04T04:00:{second:02d}+00:00",
            "error": None, "timeout": False, "redirects": [],
        },
    }
    return public_transaction(raw, RUN)


def _case(tmp_path: Path, *, action: str = "click_payload"):
    value = (
        f'XSS-{PROBE}<span onclick="window.{PROBE}=1">확인</span>'
        if action == "click_payload"
        else f'XSS-{PROBE}<img src=x onerror="window.{PROBE}=1">'
        if action == "ctrl_z"
        else f"XSS-{PROBE}' onload='window.{PROBE}=1' x='.png"
    )
    if action == "attachment_preview":
        boundary = "xss" + "a" * 24
        write_body = _multipart_body(boundary, "file", value, {}).decode(
            "utf-8", errors="replace",
        )
        media = f"multipart/form-data; boundary={boundary}"
        sender = "xss_send_png_attachment"
    else:
        write_body = json.dumps({"title": value}, ensure_ascii=False)
        media = "application/json"
        sender = "http_send"
    records = [
        _transaction("baseline", "GET", READ, "admin", '{"items":[]}', second=0),
        _transaction(
            "write", "POST", WRITE, "customer",
            '{"id":"a1111111-1111-4111-8111-111111111111"}',
            body=write_body, second=1, content_type=media,
            text_lossy=action == "attachment_preview",
        ),
        _transaction(
            "read", "GET", READ, "admin",
            json.dumps({"items": [{"id": "a1111111-1111-4111-8111-111111111111", "title": value}]}, ensure_ascii=False),
            second=2,
        ),
    ]
    transactions = tmp_path / f"{RUN}.transactions.jsonl"
    transactions.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in records), encoding="utf-8")

    obs_store = XssObservationStore()
    obs_store._record_runtime(RUN, "browser", {
        "source_kind": "browser_runtime", "observation_kind": "admin_stored",
        "baseline_transaction_id": "baseline", "write_transaction_id": "write",
        "source_transaction_id": "read", "observed_value": value,
        "display_url": DISPLAY, "observed_at": datetime.now(UTC).isoformat(),
        "action": action, "admin_action_completed": True,
        "admin_probe_before_action": False,
        "render_mode": "html", "literal_value_visible": False,
        "dom_element_created": True, "probe_executed": True,
        "reproduced_after_reload": True,
        "probe_before_render": None, "probe_after_render": 1,
        "probe_after_reload": 1, "observation_complete": True,
        "observation_window_ms": 1500, "blocked_requests": 0,
        "response_modified": False, "devtools_injected": False,
    })
    observation_path = transactions.with_name(f"{RUN}.browser-observations.jsonl")
    obs_store.export(RUN, observation_path)
    observation = json.loads(observation_path.read_text(encoding="utf-8"))

    finding = Finding(
        check="xss", verdict=Verdict.FAIL, title="admin stored",
        target=DISPLAY, rationale="browser execution",
        evidence=tuple(EvidenceRef(cid, cid) for cid in (
            "baseline", "write", "read", "browser",
        )),
        reason_code="XSS_BROWSER_EXECUTION",
    )
    expected = to_jsonable(finding)
    browser_args = {
        "baseline_call_id": "baseline", "write_call_id": "write",
        "read_call_id": "read", "probe_id": PROBE,
        "display_url": DISPLAY, "auth_context_id": "admin",
        "action": action,
    }
    if action != "click_payload":
        browser_args["action_selector"] = (
            "button.preview" if action == "attachment_preview" else "[data-preview]"
        )
    browser_content = {
        "observation_call_id": "browser", "source_kind": "browser_runtime",
        "observation_kind": "admin_stored",
        "baseline_transaction_id": "baseline", "write_transaction_id": "write",
        "source_transaction_id": "read", "action": action,
        "probe_executed": True, "reproduced_after_reload": True,
    }
    calls = [
        ("baseline", "http_request", {"url": READ, "auth_context_id": "admin"}, "{}"),
        ("write", sender, {
            "url": WRITE, "method": "POST", "auth_context_id": "customer",
            **({"probe_id": PROBE, "file_field": "file"} if sender != "http_send" else {}),
        }, "{}"),
        ("read", "http_request", {"url": READ, "auth_context_id": "admin"}, "{}"),
        ("browser", "xss_browser_observe_admin_stored", browser_args,
         json.dumps(browser_content, ensure_ascii=False)),
        ("verify", "xss_verify_admin_stored", {
            "baseline_call_id": "baseline", "write_call_id": "write",
            "read_call_id": "read", "probe_id": PROBE,
            "observation_call_id": "browser",
        }, json.dumps(expected, ensure_ascii=False)),
    ]
    events = []
    for call_id, name, args, content in calls:
        public_args = projected_arguments(args, RUN)
        events.append({"run_id": RUN, "event": "tool_call", "data": {
            "call_id": call_id, "name": name, "arguments": public_args,
        }})
        events.append({"run_id": RUN, "event": "tool_result", "data": {
            "call_id": call_id, "name": name, "status": "ok",
            "synthetic": False, "truncated": False, "content": content,
        }})
        if call_id == "write":
            events.append({"run_id": RUN, "event": "approval_used", "data": {
                "call_id": call_id, "name": name,
                "arguments": public_args, "approval_ref": "approved-once",
            }})
    events.append({"run_id": RUN, "event": "finding", "data": {
        "call_id": "verify", "finding": expected,
    }})
    log = tmp_path / f"{RUN}.events.jsonl"
    log.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in events), encoding="utf-8")
    result = RunResult(
        run_id=RUN, task="admin stored", stop_reason=StopReason.COMPLETED,
        final_text="", findings=(finding,), steps=5, tool_calls=5,
        started_at="2026-12-04T04:00:00+00:00",
        ended_at="2026-12-04T04:00:03+00:00",
        log_path=str(log),
        verified_xss_executions=(VerifiedXssExecution(
            "verify", "xss_verify_admin_stored", 0,
            ("baseline", "write", "read", "browser"),
        ),),
    )
    return result, transactions, records, observation_path, log


@pytest.mark.parametrize("action", ["click_payload", "ctrl_z", "attachment_preview"])
def test_admin_report_and_settlement_accept_ordered_cross_origin_proof(
    tmp_path: Path, action: str,
) -> None:
    result, transactions, records, _, _ = _case(tmp_path, action=action)
    links, issues = evidence_links(result, transactions)
    assert not issues
    assert all(link["status"] == "linked" for link in links)
    assert any(link["transactions_path"].endswith("browser-observations.jsonl") for link in links)
    summary = SimpleNamespace(
        worker_run_id=RUN, intent_id="admin-intent",
        tool_activities=tuple(ToolActivitySummary(cid, name, ToolStatus.OK) for cid, name in (
            ("baseline", "http_request"),
            ("write", "xss_send_png_attachment" if action == "attachment_preview" else "http_send"),
            ("read", "http_request"),
            ("browser", "xss_browser_observe_admin_stored"),
            ("verify", "xss_verify_admin_stored"),
        )),
        evidence_ids=("baseline", "write", "read", "browser"),
    )
    artifact = SimpleNamespace(
        result=result, summary=summary, worker_run_id=RUN,
        intent_id="admin-intent",
        masked_transactions={row["transaction_id"]: row for row in records},
    )
    snapshots = [SimpleNamespace(
        run_id="scan", worker_run_id=RUN, intent_id="admin-intent",
        call_id=cid, finding_check="xss", finding_target=DISPLAY,
    ) for cid in summary.evidence_ids]
    assert verified_xss_rows("scan", {RUN: artifact}, snapshots) == [(RUN, "verify")]
    artifact.masked_transactions["write"]["request"]["method"] = "GET"
    assert verified_xss_rows("scan", {RUN: artifact}, snapshots) == []
    artifact.masked_transactions["write"]["request"]["method"] = "POST"
    summary.tool_activities = (
        summary.tool_activities[0], summary.tool_activities[2],
        summary.tool_activities[1], *summary.tool_activities[3:],
    )
    assert verified_xss_rows("scan", {RUN: artifact}, snapshots) == []


@pytest.mark.parametrize("fault", ["approval", "context", "action", "hash"])
def test_admin_report_rejects_broken_provenance(tmp_path: Path, fault: str) -> None:
    result, transactions, records, observation_path, log = _case(tmp_path)
    if fault in {"approval", "action"}:
        events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        if fault == "approval":
            events = [event for event in events if event["event"] != "approval_used"]
        else:
            next(event for event in events if event["event"] == "tool_call" and event["data"]["call_id"] == "browser")["data"]["arguments"]["action"] = "ctrl_z"
        log.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in events), encoding="utf-8")
    elif fault == "context":
        records[2]["request"]["context_ref"] = records[1]["request"]["context_ref"]
        transactions.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in records), encoding="utf-8")
    else:
        observation = json.loads(observation_path.read_text(encoding="utf-8"))
        observation["observed_value_sha256"] = "0" * 64
        observation_path.write_text(json.dumps(observation, ensure_ascii=False) + "\n", encoding="utf-8")
    links, issues = evidence_links(result, transactions)
    assert issues
    assert any(link["status"] == "unresolved" for link in links)


def test_admin_report_does_not_accept_a_fake_png_body(tmp_path: Path) -> None:
    result, transactions, records, _, _ = _case(tmp_path, action="attachment_preview")
    records[1]["request"]["body"]["text"] = records[1]["request"]["body"]["text"].replace(
        "�PNG", "�NOT_PNG", 1,
    )
    transactions.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in records),
        encoding="utf-8",
    )
    links, issues = evidence_links(result, transactions)
    assert issues
    assert any(link["status"] == "unresolved" for link in links)
