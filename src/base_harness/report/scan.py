"""여러 실행을 하나의 보고서로 통합하며 증거의 실제 파일 위치를 확인한다."""

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from base_harness.types import Finding, RunResult, ScanRequest, Verdict, to_jsonable

from .json_reporter import JsonReporter
from .markdown_reporter import MarkdownReporter, _cell
from .writer import _stored_transactions


def _complete_original_get(record: dict) -> bool:
    request = record.get("request") or {}
    response = record.get("response") or {}
    execution = record.get("execution") or {}
    if not all(isinstance(value, dict) for value in (request, response, execution)):
        return False
    request_body = request.get("body") or {}
    body = response.get("body") or {}
    headers = response.get("headers") or []
    if (
        not isinstance(request_body, dict)
        or not isinstance(body, dict)
        or not isinstance(headers, list)
    ):
        return False
    media = [
        header.get("value", "").split(";", 1)[0].strip().lower()
        for header in headers
        if isinstance(header, dict)
        and isinstance(header.get("name"), str)
        and isinstance(header.get("value"), str)
        and header["name"].lower() == "content-type"
    ]
    return (
        "reference" not in record
        and request.get("method") == "GET"
        and request_body.get("state") == "not_applicable"
        and request_body.get("text") == ""
        and request_body.get("truncated") is False
        and type(response.get("status")) is int
        and 200 <= response["status"] < 300
        and response["status"] != 206
        and body.get("state") == "captured"
        and body.get("truncated") is False
        and isinstance(body.get("text"), str)
        and media == ["text/html"]
        and not any(
            isinstance(header, dict)
            and isinstance(header.get("name"), str)
            and header["name"].lower() == "content-range"
            for header in headers
        )
        and execution.get("error") is None
        and execution.get("timeout") is False
        and execution.get("redirects") == []
    )


def _records(path: Path) -> list[dict]:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    if not all(isinstance(row, dict) for row in rows):
        raise ValueError("Expected JSONL object records")
    return rows


def _probe_result_matches(result_data: dict, observation: dict, call_id: str) -> bool:
    """Bind exported probe facts to the successful tool result recorded in the event log."""
    if result_data.get("truncated") is not False:
        return False
    try:
        content = json.loads(result_data.get("content", ""))
    except (TypeError, ValueError):
        return False
    if not isinstance(content, dict):
        return False
    expected = {
        "observation_call_id": call_id,
        "source_kind": "browser_runtime",
        "observation_kind": observation.get("observation_kind"),
        "baseline_transaction_id": observation.get("baseline_transaction_id"),
        "source_transaction_id": observation.get("source_transaction_id"),
        "display_url": observation.get("display_url"),
        "observed_at": observation.get("observed_at"),
        "observed_value_sha256": observation.get("observed_value_sha256"),
        "baseline_url_sha256": observation.get("baseline_url_sha256"),
        "probe_url_sha256": observation.get("probe_url_sha256"),
        "render_mode": observation.get("render_mode"),
        "baseline_probe_executed": observation.get("baseline_probe_executed"),
        "baseline_dom_element_created": observation.get("baseline_dom_element_created"),
        "baseline_literal_value_visible": observation.get("baseline_literal_value_visible"),
        "baseline_reproduced_after_reload": observation.get("baseline_reproduced_after_reload"),
        "baseline_observation_complete": observation.get("baseline_observation_complete"),
        "baseline_observation_window_ms": observation.get("baseline_observation_window_ms"),
        "probe_executed": observation.get("probe_executed"),
        "dom_element_created": observation.get("dom_element_created"),
        "literal_value_visible": observation.get("literal_value_visible"),
        "reproduced_after_reload": observation.get("reproduced_after_reload"),
        "observation_complete": observation.get("observation_complete"),
        "observation_window_ms": observation.get("observation_window_ms"),
        "response_modified": observation.get("response_modified"),
        "devtools_injected": observation.get("devtools_injected"),
    }
    return (
        content.get("baseline_probe_executed") is False
        and type(content.get("blocked_requests")) is int
        and content["blocked_requests"] == 0
        and all(
            type(content.get(key)) is type(value) and content.get(key) == value
            for key, value in expected.items()
        )
    )


def evidence_links(result: RunResult, transactions: Path) -> tuple[list[dict], list[str]]:
    """run_id + call_id로 이벤트, HTTP 원본, 실제 브라우저 관찰의 줄을 연결한다."""
    links, issues = [], []
    try:
        events, records = _records(Path(result.log_path)), _records(transactions)
    except (OSError, ValueError) as exc:
        return [], [f"증거 파일 읽기 실패: {type(exc).__name__}"]
    observations_path = transactions.with_name(f"{result.run_id}.browser-observations.jsonl")
    try:
        observations = _records(observations_path)
    except (OSError, ValueError):
        observations = []

    def event_lines(cid: str, kind: str) -> list[int]:
        return [
            i
            for i, e in enumerate(events, 1)
            if e.get("run_id") == result.run_id
            and e.get("event") == kind
            and isinstance(e.get("data"), dict)
            and e["data"].get("call_id") == cid
        ]

    def browser_links(finding_index: int, cid: str, calls: list[int], outcomes: list[int]) -> bool:
        matches = [
            (i, record)
            for i, record in enumerate(observations, 1)
            if record.get("run_id") == result.run_id and record.get("call_id") == cid
        ]
        if not matches:
            return False
        observation_line, observation = matches[0]
        source_id = observation.get("source_transaction_id")
        source_calls = event_lines(source_id, "tool_call") if isinstance(source_id, str) else []
        source_results = event_lines(source_id, "tool_result") if isinstance(source_id, str) else []
        http = [
            i
            for i, record in enumerate(records, 1)
            if record.get("run_id") == result.run_id and record.get("transaction_id") == source_id
        ]
        valid = (
            len(matches)
            == len(calls)
            == len(outcomes)
            == len(source_calls)
            == len(source_results)
            == len(http)
            == 1
            and records[http[0] - 1].get("response") is not None
            and isinstance(source_id, str)
            and bool(source_id)
            and source_id != cid
            and observation.get("source_kind") == "browser_runtime"
            and not any(
                r.get("run_id") == result.run_id and r.get("transaction_id") == cid for r in records
            )
        )
        browser_name = events[calls[0] - 1]["data"].get("name") if len(calls) == 1 else ""
        probe_observation = (
            browser_name == "xss_browser_probe"
            or observation.get("observation_kind") in ("reflected", "dom")
            or "baseline_transaction_id" in observation
        )
        if probe_observation:
            baseline_id = observation.get("baseline_transaction_id")
            baseline_calls = (
                event_lines(baseline_id, "tool_call") if isinstance(baseline_id, str) else []
            )
            baseline_results = (
                event_lines(baseline_id, "tool_result") if isinstance(baseline_id, str) else []
            )
            baseline_http = [
                i
                for i, record in enumerate(records, 1)
                if record.get("run_id") == result.run_id
                and record.get("transaction_id") == baseline_id
            ]
            valid = (
                valid
                and len(baseline_calls) == len(baseline_results) == len(baseline_http) == 1
                and isinstance(baseline_id, str)
                and bool(baseline_id)
                and baseline_id not in {source_id, cid}
                and browser_name == "xss_browser_probe"
                and observation.get("observation_kind") in ("reflected", "dom")
            )
            if valid:
                browser_call = events[calls[0] - 1]["data"]
                browser_result = events[outcomes[0] - 1]["data"]
                args = browser_call.get("arguments")
                baseline_call = events[baseline_calls[0] - 1]["data"]
                baseline_result = events[baseline_results[0] - 1]["data"]
                probe_call = events[source_calls[0] - 1]["data"]
                probe_result = events[source_results[0] - 1]["data"]
                baseline_record = records[baseline_http[0] - 1]
                probe_record = records[http[0] - 1]
                probe_request = probe_record.get("request")
                baseline_request = baseline_record.get("request")
                probe_url = probe_request.get("url", "") if isinstance(probe_request, dict) else ""
                baseline_url = (
                    baseline_request.get("url", "") if isinstance(baseline_request, dict) else ""
                )
                if not isinstance(probe_url, str):
                    probe_url = ""
                if not isinstance(baseline_url, str):
                    baseline_url = ""
                try:
                    parts = urlsplit(probe_url)
                    baseline_parts = urlsplit(baseline_url)
                except ValueError:
                    parts = baseline_parts = urlsplit("")
                display_target = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
                valid = (
                    isinstance(args, dict)
                    and args.get("baseline_call_id") == baseline_id
                    and args.get("probe_call_id") == source_id
                    and args.get("mode") == observation["observation_kind"]
                    and browser_result.get("name") == browser_name
                    and browser_result.get("status") == "ok"
                    and browser_result.get("synthetic") is False
                    and _probe_result_matches(browser_result, observation, cid)
                    and all(
                        call.get("name") == result_data.get("name") == "http_request"
                        and result_data.get("status") == "ok"
                        and result_data.get("synthetic") is False
                        and isinstance(call.get("arguments"), dict)
                        and isinstance(request, dict)
                        and call["arguments"].get("method", "GET") == request.get("method")
                        and call["arguments"].get("url") == request.get("url")
                        and call["arguments"].get("auth_context_id")
                        == request.get("auth_context_id")
                        for call, result_data, request in (
                            (baseline_call, baseline_result, baseline_request),
                            (probe_call, probe_result, probe_request),
                        )
                    )
                    and all(
                        _complete_original_get(record) for record in (baseline_record, probe_record)
                    )
                    and (baseline_parts.scheme, baseline_parts.netloc, baseline_parts.path)
                    == (parts.scheme, parts.netloc, parts.path)
                    and observation.get("display_url") == display_target
                    and observation.get("baseline_url_sha256")
                    == hashlib.sha256(baseline_url.encode("utf-8")).hexdigest()
                    and observation.get("probe_url_sha256")
                    == hashlib.sha256(probe_url.encode("utf-8")).hexdigest()
                    and observation.get("baseline_observation_complete") is True
                    and observation.get("baseline_probe_executed") is False
                    and observation.get("baseline_dom_element_created") is False
                    and observation.get("baseline_literal_value_visible") is False
                    and observation.get("baseline_reproduced_after_reload") is True
                    and type(observation.get("baseline_observation_window_ms")) is int
                    and 1000 <= observation["baseline_observation_window_ms"] <= 10000
                    and observation.get("observation_complete") is True
                    and observation.get("response_modified") is False
                    and observation.get("devtools_injected") is False
                    and type(observation.get("observation_window_ms")) is int
                    and 1000 <= observation["observation_window_ms"] <= 10000
                    and baseline_calls[0]
                    < baseline_results[0]
                    < source_calls[0]
                    < source_results[0]
                    < calls[0]
                    < outcomes[0]
                )
            for path, line, linked_id, linked_calls, linked_results in (
                (
                    observations_path,
                    observation_line if len(matches) == 1 else None,
                    source_id,
                    source_calls,
                    source_results,
                ),
                (
                    transactions,
                    baseline_http[0] if len(baseline_http) == 1 else None,
                    baseline_id,
                    baseline_calls,
                    baseline_results,
                ),
                (
                    transactions,
                    http[0] if len(http) == 1 else None,
                    source_id,
                    source_calls,
                    source_results,
                ),
            ):
                links.append(
                    {
                        "finding_index": finding_index,
                        "run_id": result.run_id,
                        "call_id": cid,
                        "source_call_id": linked_id if isinstance(linked_id, str) else "",
                        "source_tool_call_line": linked_calls[0]
                        if len(linked_calls) == 1
                        else None,
                        "source_tool_result_line": linked_results[0]
                        if len(linked_results) == 1
                        else None,
                        "status": "linked" if valid else "unresolved",
                        "events_path": str(Path(result.log_path).resolve()),
                        "tool_call_line": calls[0] if len(calls) == 1 else None,
                        "tool_result_line": outcomes[0] if len(outcomes) == 1 else None,
                        "transactions_path": str(path.resolve()),
                        "transaction_line": line,
                    }
                )
            if not valid:
                issues.append(f"브라우저 기준·프로브/HTTP/성공 Tool 로그 연결 불충분: {cid}")
            return True
        if valid:
            browser_call = events[calls[0] - 1]["data"]
            browser_args = browser_call.get("arguments")
            browser_result = events[outcomes[0] - 1]["data"]
            source_call = events[source_calls[0] - 1]["data"]
            source_result = events[source_results[0] - 1]["data"]
            valid = (
                source_call.get("name") in {"http_request", "http_send"}
                and source_result.get("name") == source_call.get("name")
                and browser_result.get("name") == browser_call.get("name")
                and browser_call.get("name") in {"browser_runtime", "xss_browser_observe"}
                and isinstance(browser_args, dict)
                and browser_args.get("read_call_id") == source_id
                and (
                    browser_call.get("name") != "xss_browser_observe"
                    or (
                        isinstance(browser_args.get("write_call_id"), str)
                        and browser_args["write_call_id"] == observation.get("write_transaction_id")
                    )
                )
                and source_result.get("status") == browser_result.get("status") == "ok"
                and browser_result.get("synthetic") is False
                and source_result.get("synthetic") is not True
                and source_calls[0] < source_results[0] < calls[0] < outcomes[0]
            )
        base = {
            "finding_index": finding_index,
            "run_id": result.run_id,
            "call_id": cid,
            "source_call_id": source_id if isinstance(source_id, str) else "",
            "source_tool_call_line": source_calls[0] if len(source_calls) == 1 else None,
            "source_tool_result_line": source_results[0] if len(source_results) == 1 else None,
            "status": "linked" if valid else "unresolved",
            "events_path": str(Path(result.log_path).resolve()),
            "tool_call_line": calls[0] if len(calls) == 1 else None,
            "tool_result_line": outcomes[0] if len(outcomes) == 1 else None,
        }
        for path, line in (
            (observations_path, observation_line if len(matches) == 1 else None),
            (transactions, http[0] if len(http) == 1 else None),
        ):
            links.append(
                {**base, "transactions_path": str(path.resolve()), "transaction_line": line}
            )
        if not valid:
            issues.append(f"브라우저 관찰/HTTP/성공 Tool 로그 연결 불충분: {cid}")
        return True

    def verified_xss_event(finding: Finding, entries: list[dict]) -> bool:
        expected = to_jsonable(finding)
        emitted = [
            (line, event["data"].get("call_id"))
            for line, event in enumerate(events, 1)
            if event.get("run_id") == result.run_id
            and event.get("event") == "finding"
            and isinstance(event.get("data"), dict)
            and event["data"].get("finding") == expected
        ]
        if len(emitted) != 1:
            return False
        finding_line, verifier_id = emitted[0]
        calls = event_lines(verifier_id, "tool_call")
        results = event_lines(verifier_id, "tool_result")
        if len(calls) != 1 or len(results) != 1 or not calls[0] < results[0] < finding_line:
            return False
        call = events[calls[0] - 1]["data"]
        result_data = events[results[0] - 1]["data"]
        args = call.get("arguments")
        if not isinstance(call.get("name"), str):
            return False
        variant = {
            "xss_verify_reflected": "reflected",
            "xss_verify_dom": "dom",
        }.get(call.get("name"))
        if variant is not None:
            if (
                finding.check not in {"xss", f"{variant}_xss"}
                or result_data.get("name") != call["name"]
                or result_data.get("status") != "ok"
                or result_data.get("synthetic") is not False
                or result_data.get("truncated") is not False
                or not isinstance(args, dict)
                or any(
                    not isinstance(args.get(key), str) or not args[key]
                    for key in (
                        "baseline_call_id",
                        "probe_call_id",
                        "observation_call_id",
                        "parameter",
                        "probe_id",
                    )
                )
            ):
                return False
            default_location = "query" if variant == "reflected" else "fragment_query"
            input_location = args.get("input_location", default_location)
            if (
                not isinstance(input_location, str)
                or input_location not in {"query", "fragment_query"}
                or (variant == "reflected" and input_location != "query")
            ):
                return False
            try:
                content = json.loads(result_data.get("content", ""))
            except (TypeError, ValueError):
                return False
            ids = {
                args["baseline_call_id"],
                args["probe_call_id"],
                args["observation_call_id"],
            }
            matches = [
                row
                for row in observations
                if row.get("run_id") == result.run_id
                and row.get("call_id") == args["observation_call_id"]
            ]
            if (
                len(ids) != 3
                or ids != {ref.call_id for ref in finding.evidence}
                or len(matches) != 1
            ):
                return False
            ob = matches[0]
            executed = finding.verdict == Verdict.FAIL
            browser_calls = event_lines(args["observation_call_id"], "tool_call")
            if len(browser_calls) != 1:
                return False
            browser_args = events[browser_calls[0] - 1]["data"].get("arguments")
            browser_results = event_lines(args["observation_call_id"], "tool_result")
            if len(browser_results) != 1:
                return False
            try:
                browser_content = json.loads(events[browser_results[0] - 1]["data"].get("content"))
            except (TypeError, ValueError):
                return False
            hashes = []
            for source in (args["baseline_call_id"], args["probe_call_id"]):
                rows = [
                    row
                    for row in records
                    if row.get("run_id") == result.run_id and row.get("transaction_id") == source
                ]
                if len(rows) != 1:
                    return False
                hashes.append(
                    hashlib.sha256(json.dumps(rows[0], sort_keys=True).encode()).hexdigest()
                )

            return (
                content == expected
                and isinstance(browser_content, dict)
                and browser_content.get("http_record_sha256") == hashes
                and isinstance(browser_args, dict)
                and browser_args.get("mode") == variant
                and browser_args.get("input_location", default_location) == input_location
                and browser_content.get("input_location", default_location) == input_location
                and browser_args.get("parameter") == args["parameter"]
                and browser_args.get("probe_id") == args["probe_id"]
                and browser_args.get("baseline_call_id") == args["baseline_call_id"]
                and browser_args.get("probe_call_id") == args["probe_call_id"]
                and ob.get("source_kind") == "browser_runtime"
                and ob.get("observation_kind") == variant
                and ob.get("input_location", default_location) == input_location
                and ob.get("baseline_transaction_id") == args["baseline_call_id"]
                and ob.get("source_transaction_id") == args["probe_call_id"]
                and ob.get("display_url") == finding.target
                and ob.get("baseline_observation_complete") is True
                and ob.get("baseline_probe_executed") is False
                and ob.get("baseline_dom_element_created") is False
                and ob.get("baseline_literal_value_visible") is False
                and ob.get("baseline_reproduced_after_reload") is True
                and ob.get("observation_complete") is True
                and ob.get("reproduced_after_reload") is True
                and ob.get("probe_executed") is executed
                and ob.get("dom_element_created") is executed
                and ob.get("render_mode") == ("html" if executed else "text")
                and (executed or ob.get("literal_value_visible") is True)
                and ob.get("response_modified") is False
                and ob.get("devtools_injected") is False
                and type(ob.get("observation_window_ms")) is int
                and 1000 <= ob["observation_window_ms"] <= 10000
                and bool(entries)
                and all(
                    link["status"] == "linked" and link["tool_result_line"] < calls[0]
                    for link in entries
                )
            )
        if (
            finding.check not in {"xss", "stored_xss"}
            or call.get("name") != "xss_verify_stored"
            or result_data.get("name") != call["name"]
            or result_data.get("status") != "ok"
            or result_data.get("synthetic") is not False
            or not isinstance(args, dict)
        ):
            return False
        keys = ("baseline_call_id", "write_call_id", "read_call_id", "observation_call_id")
        if not all(isinstance(args.get(key), str) and args[key] for key in keys):
            return False
        ids = {args[key] for key in keys}
        if len(ids) != 4 or ids != {ref.call_id for ref in finding.evidence}:
            return False
        matches = [
            row
            for row in observations
            if row.get("run_id") == result.run_id
            and row.get("call_id") == args["observation_call_id"]
        ]
        if len(matches) != 1:
            return False
        ob = matches[0]
        executed = finding.verdict == Verdict.FAIL
        return (
            ob.get("source_kind") == "browser_runtime"
            and ob.get("write_transaction_id") == args["write_call_id"]
            and ob.get("source_transaction_id") == args["read_call_id"]
            and ob.get("display_url") == finding.target
            and ob.get("observation_complete") is True
            and ob.get("reproduced_after_reload") is True
            and ob.get("probe_executed") is executed
            and ob.get("dom_element_created") is executed
            and ob.get("render_mode") == ("html" if executed else "text")
            and (executed or ob.get("literal_value_visible") is True)
            and ob.get("response_modified") is False
            and ob.get("devtools_injected") is False
            and type(ob.get("observation_window_ms")) is int
            and 1000 <= ob["observation_window_ms"] <= 10000
            and bool(entries)
            and all(
                link["status"] == "linked" and link["tool_result_line"] < calls[0]
                for link in entries
            )
        )

    for finding_index, finding in enumerate(result.findings):
        for ref in finding.evidence:
            calls = event_lines(ref.call_id, "tool_call")
            outcomes = event_lines(ref.call_id, "tool_result")
            if browser_links(finding_index, ref.call_id, calls, outcomes):
                continue
            source_ids = [ref.call_id]
            if len(calls) == 1:
                call = events[calls[0] - 1]["data"]
                arguments = call.get("arguments") or {}
                if call.get("name") == "http_extract":
                    source_ids = [arguments.get("transaction_id", "")]
                elif call.get("name") == "http_compare":
                    source_ids = [arguments.get("baseline_id", ""), arguments.get("test_id", "")]
            for source_id in source_ids:
                source_calls = event_lines(source_id, "tool_call")
                source_results = event_lines(source_id, "tool_result")
                http = [
                    i
                    for i, r in enumerate(records, 1)
                    if r.get("run_id") == result.run_id
                    and r.get("transaction_id") == source_id
                    and r.get("response") is not None
                ]
                valid = (
                    len(calls)
                    == len(outcomes)
                    == len(http)
                    == len(source_calls)
                    == len(source_results)
                    == 1
                )
                if valid:
                    valid = (
                        calls[0] < outcomes[0]
                        and source_calls[0] < source_results[0]
                        and (source_id == ref.call_id or source_results[0] < calls[0])
                        and events[source_calls[0] - 1]["data"].get("name")
                        in {"http_request", "http_send"}
                        and events[source_results[0] - 1]["data"].get("name")
                        == events[source_calls[0] - 1]["data"].get("name")
                        and events[outcomes[0] - 1]["data"].get("name")
                        == events[calls[0] - 1]["data"].get("name")
                        and events[outcomes[0] - 1]["data"].get("status") == "ok"
                        and events[source_results[0] - 1]["data"].get("status") == "ok"
                        and events[outcomes[0] - 1]["data"].get("synthetic") is not True
                        and events[source_results[0] - 1]["data"].get("synthetic") is not True
                    )
                links.append(
                    {
                        "finding_index": finding_index,
                        "run_id": result.run_id,
                        "call_id": ref.call_id,
                        "source_call_id": source_id,
                        "source_tool_call_line": source_calls[0]
                        if len(source_calls) == 1
                        else None,
                        "source_tool_result_line": source_results[0]
                        if len(source_results) == 1
                        else None,
                        "status": "linked" if valid else "unresolved",
                        "events_path": str(Path(result.log_path).resolve()),
                        "tool_call_line": calls[0] if len(calls) == 1 else None,
                        "tool_result_line": outcomes[0] if len(outcomes) == 1 else None,
                        "transactions_path": str(transactions.resolve()),
                        "transaction_line": http[0] if len(http) == 1 else None,
                    }
                )
                if not valid:
                    issues.append(f"HTTP/성공 Tool 로그 연결 불충분: {ref.call_id} → {source_id}")
        if finding.check in {
            "xss",
            "stored_xss",
            "reflected_xss",
            "dom_xss",
        } and finding.verdict in {Verdict.PASS, Verdict.FAIL}:
            entries = [link for link in links if link["finding_index"] == finding_index]
            if not verified_xss_event(finding, entries):
                issues.append("XSS 판정 이벤트와 완료된 verifier 호출의 증거가 일치하지 않음")
                for link in entries:
                    link["status"] = "unresolved"
    return links, issues


def _xss_runtime_evidence_linked(finding: Finding, links: list[dict]) -> bool:
    if not finding.evidence:
        return False
    if any(
        not (matched := [link for link in links if link["call_id"] == ref.call_id])
        or any(link["status"] != "linked" for link in matched)
        for ref in finding.evidence
    ):
        return False
    return any(
        link["call_id"] in {ref.call_id for ref in finding.evidence}
        and link["status"] == "linked"
        and link["transactions_path"].endswith(".browser-observations.jsonl")
        for link in links
    )


def write_scan_report(
    scan_id: str,
    entries: list[tuple[ScanRequest, RunResult, Path]],
    out_dir: Path,
) -> tuple[dict[str, Path], dict[str, Any]]:
    runs, findings, coverage, rendered_results = [], [], [], []
    markdown = ["# 통합 웹·API 점검 보고서", "", f"점검 ID: {scan_id}", ""]
    for request, result, transactions in entries:
        links, issues = evidence_links(result, transactions)
        report_findings = []
        for idx, finding in enumerate(result.findings):
            if (
                finding.check in {"xss", "stored_xss", "reflected_xss", "dom_xss"}
                and finding.verdict in {Verdict.PASS, Verdict.FAIL}
                and not _xss_runtime_evidence_linked(
                    finding, [link for link in links if link["finding_index"] == idx]
                )
            ):
                issues.append("XSS 브라우저 런타임 관찰·HTTP 원본 링크 불충분")
                finding = replace(
                    finding,
                    verdict=Verdict.REVIEW,
                    reason_code="XSS_BROWSER_REPORT_LINK_UNAVAILABLE",
                    rationale="브라우저 런타임 관찰과 HTTP 원본의 보고서 연결이 불충분합니다.",
                    remediation="",
                    missing_evidence=(
                        *finding.missing_evidence,
                        "같은 실행의 브라우저 관찰·원본 HTTP 이벤트와 저장 줄 연결",
                    ),
                )
            report_findings.append(finding)
        report_result = replace(result, findings=tuple(report_findings))
        rendered_results.append(report_result)
        matching = [
            f
            for f in report_result.findings
            if f.check == request.check and f.target == request.target
        ]
        if result.stop_reason != "completed":
            issues.append(f"실행 미완료: {result.stop_reason}")
        if len(matching) != len(report_result.findings):
            issues.append("계획한 check/target 외 판정 포함")
        if not matching:
            issues.append("계획한 check/target과 일치하는 판정 없음")
        if any(f.verdict != "REVIEW" and not f.evidence for f in report_result.findings):
            issues.append("PASS/FAIL 판정의 증거 없음")
        verdicts = [f.verdict.value for f in matching]
        verdict = (
            "FAIL"
            if "FAIL" in verdicts
            else "REVIEW"
            if issues or not verdicts or "REVIEW" in verdicts
            else "PASS"
        )
        coverage.append(
            {
                "request_id": request.id,
                "check": request.check,
                "target": request.target,
                "run_id": result.run_id,
                "verdict": verdict,
                "complete": not issues,
                "issues": issues,
            }
        )
        report = json.loads(JsonReporter().render(report_result))
        runs.append(
            {
                "request_id": request.id,
                "report": report,
                "transactions_path": str(transactions.resolve()),
                "evidence_links": links,
            }
        )
        findings.extend(
            {"request_id": request.id, "run_id": result.run_id, **f} for f in report["findings"]
        )
    overall = (
        "FAIL"
        if any(f["verdict"] == "FAIL" for f in findings)
        else "REVIEW"
        if not coverage or any(c["verdict"] == "REVIEW" for c in coverage)
        else "PASS"
    )
    payload = {
        "schema_version": "scan-1",
        "scan_id": scan_id,
        "summary": {
            "verdict": overall,
            "requests": len(entries),
            "incomplete": sum(not c["complete"] for c in coverage),
            "total": len(findings),
            **{v: sum(f["verdict"] == v for f in findings) for v in ("PASS", "FAIL", "REVIEW")},
        },
        "coverage": coverage,
        "findings": findings,
        "runs": runs,
    }
    markdown.extend(
        [
            f"전체 판정: **{overall}**",
            "",
            "## 계획 대비 수행 결과",
            "",
            "| 요청 | 항목 | 대상 | 판정 | 완료 | 확인 사항 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for c in coverage:
        values = [
            c["request_id"],
            c["check"],
            c["target"],
            c["verdict"],
            c["complete"],
            "; ".join(c["issues"]),
        ]
        markdown.append("| " + " | ".join(_cell(v) for v in values) + " |")
    for (request, _, transactions), result, run in zip(
        entries, rendered_results, runs, strict=True
    ):
        worker_markdown = MarkdownReporter().render(
            result, _stored_transactions(transactions, result.run_id)
        )
        markdown.extend(
            [
                "",
                f"## 요청 {_cell(request.id)}",
                "",
                "\n".join(
                    "##" + line if line.startswith("#") else line
                    for line in worker_markdown.splitlines()
                ),
                "### 증거 위치 (줄 번호는 1부터 시작)",
                "",
            ]
        )
        for link in run["evidence_links"]:
            artifact = (
                f"브라우저 관찰 `{_cell(link['call_id'])}` (원본 HTTP "
                f"`{_cell(link['source_call_id'])}`)"
                if link["transactions_path"].endswith(".browser-observations.jsonl")
                else f"원본 `{_cell(link['source_call_id'])}`"
            )
            markdown.append(
                f"- `{_cell(link['call_id'])}` ({link['status']}): "
                f"{_cell(link['events_path'])} "
                f"호출 L{link['tool_call_line']} / 결과 L{link['tool_result_line']}; "
                f"{artifact} "
                f"호출 L{link['source_tool_call_line']} / 결과 L{link['source_tool_result_line']}; "
                f"{_cell(link['transactions_path'])} L{link['transaction_line']}"
            )
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"json": out_dir / f"{scan_id}.scan.json", "markdown": out_dir / f"{scan_id}.scan.md"}
    paths["json"].write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    paths["markdown"].write_text("\n".join(markdown) + "\n", encoding="utf-8")
    return paths, payload
