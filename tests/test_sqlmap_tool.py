"""범용 sqlmap Tool의 판정, 증거 보존, 비밀 마스킹과 실행 예산을 검증한다."""

import hashlib
import json
from pathlib import Path

import pytest

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.sqli.sqlmap import _finding, _ScanResult, sqlmap_scan_tool
from base_harness.tools.transactions import TransactionStore, resolve_pointer
from base_harness.types import ToolCall, ToolContext, ToolStatus, Verdict, to_jsonable

ARGS = {
    "url": "http://127.0.0.1:9/login",
    "method": "POST",
    "headers": {
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": "Bearer top-secret",
    },
    "body": "user=foo&password=bar",
    "parameter": "password",
    "technique": "boolean",
    "level": 1,
    "max_requests": 10,
}


def fake_scanner(path: Path, *, budget_loop: bool = False) -> Path:
    script = path / "fake_sqlmap.py"
    body = r"""
import json, socket, sys, time
from urllib.parse import urlsplit
def option(prefix):
    return next(value.split("=", 1)[1] for value in sys.argv if value.startswith(prefix))
def probe():
    request_path = sys.argv[sys.argv.index("-r") + 1]
    request = open(request_path).read()
    authority = next(line.split(":", 1)[1].strip()
                     for line in request.splitlines() if line.lower().startswith("host:"))
    gateway = urlsplit("//" + authority)
    with socket.create_connection((gateway.hostname, gateway.port)) as connection:
        connection.sendall(b"POST /login HTTP/1.1\r\n"
                           + f"Host: {authority}\r\n".encode()
                           + b"Connection: close\r\n"
                           b"Content-Length: 0\r\n\r\n")
        connection.recv(1024)
traffic = sys.argv[sys.argv.index("-t") + 1]
with open(traffic, "w") as output:
    if __BUDGET__:
        for index in range(20):
            probe()
            output.write(f"HTTP request [#{index}]:\n")
            output.flush()
            time.sleep(0.05)
        raise SystemExit
    for index in range(3):
        probe()
        output.write(f"HTTP request [#{index + 1}]:\nAuthorization: Bearer top-secret\n\n")
entries = []
for index, (data, response) in enumerate([
    ("user=foo&password=bar", "welcome"),
    ("user=foo&password=bar%27+AND+1%3D2", "denied"),
    ("user=foo&password=bar%27+AND+1%3D1", "welcome"),
]):
    entries.append({
        "startedDateTime": f"2026-01-01T00:00:0{index}Z", "time": 2,
        "request": {"method": "POST", "url": "http://127.0.0.1:9/login",
                    "httpVersion": "HTTP/1.1",
                    "headers": [{"name": "Authorization", "value": "Bearer top-secret"}],
                    "postData": {"text": data}},
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                     "headers": [{"name": "Set-Cookie", "value": "session=top-secret; Secure"}],
                     "content": {"text": response}},
    })
with open(option("--har="), "w") as output:
    json.dump({"log": {"entries": entries}}, output)
report = {"success": True, "error": [], "meta": {"sqlmap_version": "fake/1"},
          "data": [{"type_name": "TECHNIQUES", "value": [{"place": "POST",
          "parameter": "password", "data": [{"technique": "boolean-based blind",
          "title": "AND boolean test", "payload": "password=bar' AND 1=1"}]}]}]}
with open(option("--report-json="), "w") as output:
    json.dump(report, output)
print("scan complete")
""".replace("__BUDGET__", repr(budget_loop))
    script.write_text(body)
    return script


def test_tool_is_generic_active_scan_with_no_time_technique(tmp_path):
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=tmp_path / "sqlmap.py", artifact_root=tmp_path / "runs"
    )
    assert tool.name == "sqlmap_sqli_scan"
    assert tool.mutating
    assert tool.url_params == ("url",)
    assert tool.path_params == ("ca_bundle",)
    assert tool.parameters["properties"]["technique"]["enum"] == ["boolean", "error"]


def test_auth_context_is_injected_without_model_supplied_secret(tmp_path, monkeypatch):
    import base_harness.tools.builtin.sqli.sqlmap as module

    auth = AuthContextStore()
    auth.register("ctx", origin="http://127.0.0.1:9",
                  headers={"Authorization": "Bearer private-token"})
    seen = {}

    class Captured(Exception):
        pass

    def capture(arguments, *_args, **_kwargs):
        seen.update(arguments)
        raise Captured

    monkeypatch.setattr(module, "_run_scan", capture)
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=tmp_path / "sqlmap.py",
        artifact_root=tmp_path / "artifacts", auth_store=auth,
    )
    args = {**ARGS, "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "auth_context_id": "ctx"}
    with pytest.raises(Captured):
        tool.handler(args, ToolContext("run", "scan"))
    assert seen["headers"]["Authorization"] == "Bearer private-token"
    assert "auth_context_id" not in seen


def test_missing_sqlmap_har_cannot_attest_parent_run_secrets(tmp_path, monkeypatch):
    import base_harness.tools.builtin.sqli.sqlmap as module

    def no_har(_arguments, _context, **_kwargs):
        return _ScanResult(
            report={}, console="", har=None, request_count=1, return_code=1,
            timed_out=False, budget_exceeded=False, scope_violation="",
            transport_mismatch=False, techniques=[], version="fake/1", directory=tmp_path,
        )

    monkeypatch.setattr(module, "_run_scan", no_har)
    store = TransactionStore()
    store.bind_worker("sqlmap-worker", "main", "sqlmap")
    output = sqlmap_scan_tool(
        store, executable=tmp_path / "sqlmap.py", artifact_root=tmp_path / "artifacts"
    ).handler(ARGS, ToolContext("sqlmap-worker", "scan"))
    assert output.findings[0].verdict is Verdict.REVIEW
    assert store.run_secret_index_state("sqlmap-worker") == (False, 0)


def test_policy_requires_exact_approval_even_for_get(tmp_path):
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=tmp_path / "sqlmap.py", artifact_root=tmp_path / "runs"
    )
    registry = ToolRegistry()
    registry.register(tool)
    executor = DefaultToolExecutor(
        registry,
        DefaultPolicyGuard(PolicyConfig(allowed_hosts=("example.test",))),
        ToolLimits(timeout_s=1),
    )
    args = dict(ARGS, method="GET", body="", url="https://example.test/?id=1")
    result = executor.execute(ToolCall("scan", tool.name, args), ToolContext("run", "scan"))
    assert result.status is ToolStatus.BLOCKED
    assert "no approval record" in result.content


def test_confirmed_scan_imports_http_and_masks_secrets(tmp_path):
    store = TransactionStore()
    tool = sqlmap_scan_tool(
        store, executable=fake_scanner(tmp_path), artifact_root=tmp_path / "artifacts"
    )
    output = tool.handler(ARGS, ToolContext("run", "scan", timeout_s=3))
    assert not output.is_error
    finding = output.findings[0]
    assert finding.verdict is Verdict.FAIL
    assert finding.reason_code == "SQLMAP_CONFIRMED_SQLI"
    assert store.ids("run") == ["scan.http.0001", "scan.http.0002", "scan"]
    for evidence in finding.evidence:
        record = store.get("run", evidence.call_id)
        assert evidence.quote in resolve_pointer(record, evidence.field)
    directory = tmp_path / "artifacts/run/scan"
    assert "top-secret" not in (directory / "request.json").read_text()
    assert "top-secret" not in (directory / "traffic.txt").read_text()
    assert "top-secret" not in (directory / "traffic.har").read_text()
    assert json.loads((directory / "manifest.json").read_text())["request_count"] == 3
    # The per-call artifact digest the loop attests is the digest of the manifest as written.
    assert output.verifier_artifact_sha256 == hashlib.sha256(
        (directory / "manifest.json").read_bytes()
    ).hexdigest()
    # It reaches the loop on the executor's result, and is not part of the serialized result.
    registry = ToolRegistry()
    registry.register(tool)
    guard = DefaultPolicyGuard(PolicyConfig(approvals=(
        Approval("A-1", tool.name, "POST", "http://127.0.0.1:9/login"),)))
    executed = DefaultToolExecutor(registry, guard, ToolLimits(timeout_s=5)).execute(
        ToolCall("scan2", tool.name, ARGS), ToolContext("run", "scan2", timeout_s=3))
    assert executed.status is ToolStatus.OK
    assert executed.verifier_artifact_sha256 == hashlib.sha256(
        (tmp_path / "artifacts/run/scan2/manifest.json").read_bytes()
    ).hexdigest()
    assert "verifier_artifact_sha256" not in to_jsonable(executed)


def test_negative_and_heuristic_outcomes_are_not_confused(tmp_path):
    report = {
        "success": True,
        "error": ["all tested parameters do not appear to be injectable"],
        "meta": {"sqlmap_version": "fake/1"},
    }

    records = [
        {
            "transaction_id": "scan",
            "producer_call_id": "scan",
            "response": {"status": 200, "body": {"text": "ok", "truncated": False}},
            "execution": {"error": None},
        }
    ]

    def result(console: str, return_code: int = 0) -> _ScanResult:
        return _ScanResult(
            report=report,
            console=console,
            har=None,
            request_count=3,
            return_code=return_code,
            timed_out=False,
            budget_exceeded=False,
            scope_violation="",
            transport_mismatch=False,
            techniques=[],
            version="fake/1",
            directory=tmp_path,
        )

    assert _finding(ARGS, result("clean negative"), records).verdict is Verdict.PASS
    review = _finding(ARGS, result("parameter might be SQL injectable"), records)
    assert review.verdict is Verdict.REVIEW
    assert review.reason_code == "SQLMAP_INCONCLUSIVE"
    failed = _finding(ARGS, result("clean negative", return_code=7), records)
    assert failed.verdict is Verdict.REVIEW
    assert failed.reason_code == "SQLMAP_EXECUTION_FAILED"


def test_backend_dbms_from_report_or_console_is_recorded(tmp_path):
    records = [
        {
            "transaction_id": "scan",
            "producer_call_id": "scan",
            "response": {"status": 200, "body": {"text": "ok", "truncated": False}},
            "execution": {"error": None},
        }
    ]
    negative = ["all tested parameters do not appear to be injectable"]

    def result(report: dict, console: str) -> _ScanResult:
        return _ScanResult(
            report=report,
            console=console,
            har=None,
            request_count=3,
            return_code=0,
            timed_out=False,
            budget_exceeded=False,
            scope_violation="",
            transport_mismatch=False,
            techniques=[],
            version="fake/1",
            directory=tmp_path,
        )

    report = {
        "success": True,
        "error": negative,
        "meta": {"sqlmap_version": "fake/1"},
        "data": [{"type_name": "DBMS", "value": [{"dbms": "Oracle"}]}],
    }
    finding = _finding(ARGS, result(report, "back-end DBMS: Oracle\n"), records)
    assert finding.verdict is Verdict.PASS
    assert "back-end DBMS: Oracle" in finding.limitations[0]

    console_only = _finding(
        ARGS,
        result(
            {"success": True, "error": negative, "meta": {}, "data": []},
            "back-end DBMS: MySQL 5.7\n",
        ),
        records,
    )
    assert "back-end DBMS: MySQL 5.7" in console_only.limitations[0]

    unknown = _finding(
        ARGS,
        result({"success": True, "error": negative, "meta": {}, "data": []}, "no dbms line"),
        records,
    )
    assert "back-end DBMS: unknown" in unknown.limitations[0]


def test_request_budget_terminates_scanner_and_records_review(tmp_path):
    store = TransactionStore()
    tool = sqlmap_scan_tool(
        store,
        executable=fake_scanner(tmp_path, budget_loop=True),
        artifact_root=tmp_path / "artifacts",
        max_request_cap=2,
    )
    output = tool.handler(dict(ARGS, max_requests=2), ToolContext("run", "budget", timeout_s=3))
    finding = output.findings[0]
    assert finding.verdict is Verdict.REVIEW
    assert finding.reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    assert json.loads((tmp_path / "artifacts/run/budget/manifest.json").read_text())[
        "budget_exceeded"
    ]
    assert (
        json.loads((tmp_path / "artifacts/run/budget/manifest.json").read_text())["request_count"]
        == 2
    )


def test_header_injection_and_multi_parameter_scope_are_rejected(tmp_path):
    tool = sqlmap_scan_tool(
        TransactionStore(),
        executable=fake_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts",
    )
    with pytest.raises(ValueError, match="header value"):
        tool.handler(
            dict(ARGS, headers={"X-Test": "ok\r\nHost: unapproved.example"}),
            ToolContext("run", "header"),
        )
    with pytest.raises(ValueError, match="exactly one parameter"):
        tool.handler(dict(ARGS, parameter="user,password"), ToolContext("run", "parameter"))


def test_artifact_ids_cannot_escape_root(tmp_path):
    tool = sqlmap_scan_tool(
        TransactionStore(),
        executable=fake_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts",
    )
    output = tool.handler(ARGS, ToolContext("../../outside", "../scan", timeout_s=3))
    assert output.findings[0].verdict is Verdict.FAIL
    assert not (tmp_path / "outside").exists()
