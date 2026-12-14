"""범용 sqlmap Tool의 판정, 증거 보존, 비밀 마스킹과 실행 예산을 검증한다."""

import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.sqli.sqlmap import (
    _TECHNIQUES,
    _artifact_secrets,
    _finding,
    _GatewayState,
    _redact_text,
    _resolve_request,
    _ScanResult,
    _sensitive_values,
    _validate_arguments,
    sqlmap_scan_tool,
)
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
    assert tool.parameters["properties"]["technique"]["enum"] == [
        "auto", "boolean", "error", "union",
    ]
    # Only error, boolean and UNION letters reach sqlmap; time-based (T) and stacked (S) never.
    assert _TECHNIQUES == {"error": "E", "boolean": "B", "union": "U", "auto": "EBU"}
    assert not set("".join(_TECHNIQUES.values())) & set("TSQ")


def test_auth_context_is_injected_without_model_supplied_secret(tmp_path, monkeypatch):
    import base_harness.tools.builtin.sqli.sqlmap as module

    auth = AuthContextStore()
    auth.register("ctx", operator_static=True, origin="http://127.0.0.1:9",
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
    args = dict(ARGS, method="GET", body="", url="https://example.test/?id=1", parameter="id")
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
    # The model sees the remedy the finding records, and the budget it may still ask for.
    summary = json.loads(output.content)
    assert summary["next_checks"] == list(finding.next_checks) != []
    assert summary["missing_evidence"] == list(finding.missing_evidence)
    assert (summary["max_requests_allowed"], summary["max_requests_cap"]) == (2, 2)
    # At the job's cap no larger budget exists: the remedy narrows the scan instead.
    (step,) = summary["next_checks"]
    assert "full request cap (2)" in step and "Repeat with a larger" not in step
    assert json.loads((tmp_path / "artifacts/run/budget/manifest.json").read_text())[
        "budget_exceeded"
    ]
    assert (
        json.loads((tmp_path / "artifacts/run/budget/manifest.json").read_text())["request_count"]
        == 2
    )


@pytest.mark.parametrize("cap", [1, 40, 200, 600, 2000, 5000])
def test_job_request_cap_is_the_schema_maximum_without_global_ceiling(tmp_path, cap):
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=tmp_path / "sqlmap.py",
        artifact_root=tmp_path / "artifacts", max_request_cap=cap,
    )
    schema = tool.parameters["properties"]["max_requests"]
    assert {k: v for k, v in schema.items() if k != "description"} == {
        "type": "integer", "minimum": 1, "maximum": cap,
    }
    # Optional: an omitted budget is the job's cap, which the schema text names.
    assert f"full cap ({cap})" in schema["description"]
    assert tool.parameters["required"] == ["technique"]


@pytest.mark.parametrize("cap", [0, -1, True, 600.0, "600", None])
def test_non_positive_or_non_integer_request_cap_is_refused(tmp_path, cap):
    with pytest.raises(ValueError, match="max_request_cap must be a positive integer"):
        sqlmap_scan_tool(
            TransactionStore(), executable=tmp_path / "sqlmap.py",
            artifact_root=tmp_path / "artifacts", max_request_cap=cap,
        )


@pytest.mark.parametrize(
    ("cap", "asked", "allowed"),
    # Over the job cap (a call that bypassed the schema) is clamped to the cap; under it, the
    # call's own value is the budget. Both are recorded in the summary and the manifest.
    [(3, 50, 3), (5, 2, 2)],
)
def test_runtime_clamps_and_records_the_job_request_cap(tmp_path, cap, asked, allowed):
    tool = sqlmap_scan_tool(
        TransactionStore(),
        executable=fake_scanner(tmp_path, budget_loop=True),
        artifact_root=tmp_path / "artifacts",
        max_request_cap=cap,
    )
    output = tool.handler(dict(ARGS, max_requests=asked), ToolContext("run", "clamp", timeout_s=3))
    assert output.findings[0].reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    summary = json.loads(output.content)
    assert (summary["max_requests_allowed"], summary["max_requests_cap"]) == (allowed, cap)
    manifest = json.loads((tmp_path / "artifacts/run/clamp/manifest.json").read_text())
    assert (manifest["request_limit"], manifest["request_count"]) == (allowed, allowed)
    assert (manifest["max_requests_allowed"], manifest["max_requests_cap"]) == (allowed, cap)
    assert manifest["budget_exceeded"] is True
    # Clamped to the cap: narrow the scan. Under it: ask for more, up to the cap, or omit it.
    (step,) = summary["next_checks"]
    if allowed == cap:
        assert f"full request cap ({cap})" in step and "Repeat with a larger" not in step
    else:
        assert f"up to the job's cap of {cap} (this scan allowed {allowed})" in step
        assert "omit max_requests" in step


@pytest.mark.parametrize("cap", [3, 7])
def test_omitted_max_requests_defaults_to_the_job_cap(tmp_path, cap):
    # Workers that guessed a small budget stopped early (BUG-19): an omitted budget is the
    # job's whole cap, recorded like an explicit one in the summary, manifest and request.
    tool = sqlmap_scan_tool(
        TransactionStore(),
        executable=fake_scanner(tmp_path, budget_loop=True),
        artifact_root=tmp_path / "artifacts",
        max_request_cap=cap,
    )
    arguments = {k: v for k, v in ARGS.items() if k != "max_requests"}
    output = tool.handler(arguments, ToolContext("run", "omit", timeout_s=3))
    assert output.findings[0].reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    summary = json.loads(output.content)
    directory = tmp_path / "artifacts/run/omit"
    manifest = json.loads((directory / "manifest.json").read_text())
    assert _budget(summary, manifest) == (cap, cap, cap, cap, cap, cap, cap)
    request = json.loads((directory / "request.json").read_text())
    assert request["request_limit"] == cap and "max_requests" not in request
    (step,) = summary["next_checks"]
    assert f"full request cap ({cap})" in step


def test_omitted_max_requests_passes_the_schema_and_an_explicit_malformed_one_does_not(
    tmp_path,
):
    executable = fake_scanner(tmp_path)
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=executable,
        artifact_root=tmp_path / "artifacts", max_request_cap=50,
    )
    registry = ToolRegistry()
    registry.register(tool)
    guard = DefaultPolicyGuard(PolicyConfig(approvals=(
        Approval("A-1", tool.name, "POST", "http://127.0.0.1:9/login"),)))
    executor = DefaultToolExecutor(registry, guard, ToolLimits(timeout_s=5))
    omitted = {k: v for k, v in ARGS.items() if k != "max_requests"}
    for value in (None, 0, -5, True, 1.5, "100", 51):
        refused = executor.execute(
            ToolCall("bad", tool.name, dict(omitted, max_requests=value)),
            ToolContext("run", "bad", timeout_s=3),
        )
        # Refused by the schema before the guard spends the approval or anything runs.
        assert refused.status is ToolStatus.INVALID_ARGS, value
        assert not refused.approval_ref, value
    assert not (tmp_path / "artifacts").exists()
    executed = executor.execute(
        ToolCall("scan", tool.name, omitted), ToolContext("run", "scan", timeout_s=3)
    )
    assert executed.status is ToolStatus.OK and executed.approval_ref == "A-1"
    summary = json.loads(executed.content)
    assert summary["verdict"] == "FAIL"
    assert (summary["max_requests_allowed"], summary["max_requests_cap"]) == (50, 50)
    assert summary["request_count"] == 3


@pytest.mark.parametrize("value", [0, -5, True, 1.5, "100", None])
def test_direct_handler_refuses_a_malformed_max_requests_before_any_side_effect(
    tmp_path, monkeypatch, value
):
    # The handler is callable without the executor's schema check: a malformed budget is
    # refused before the store is read, a credential injected, a directory made or sqlmap run.
    store = TransactionStore()
    auth = AuthContextStore()
    injected: list[str] = []
    monkeypatch.setattr(auth, "inject", lambda *args: injected.append("inject") or {})
    executable = fake_scanner(tmp_path)
    tool = sqlmap_scan_tool(
        store, executable=executable, artifact_root=tmp_path / "artifacts", auth_store=auth,
    )
    for arguments in (
        dict(ARGS, max_requests=value),
        dict(ARGS, max_requests=value, auth_context_id="ctx"),
        {**{k: v for k, v in ARGS.items() if k not in {"url", "method"}},
         "baseline_call_id": "missing", "max_requests": value},
    ):
        with pytest.raises(ValueError, match="max_requests must be a positive integer"):
            tool.handler(arguments, ToolContext("run", "scan", timeout_s=3))
    assert not (tmp_path / "artifacts").exists()
    assert store.ids("run") == []
    assert injected == []
    # The paired accepted call: the smallest valid budget runs the same scan to a verdict.
    output = tool.handler(dict(ARGS, max_requests=1), ToolContext("run", "scan", timeout_s=3))
    assert output.findings[0].reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    assert (tmp_path / "artifacts/run/scan/manifest.json").is_file()


def _budget(summary: dict, manifest: dict) -> tuple:
    return (
        summary["max_requests_allowed"], summary["max_requests_cap"], summary["request_count"],
        manifest["request_limit"], manifest["max_requests_cap"], manifest["request_count"],
        manifest["max_requests_allowed"],
    )


def test_every_outcome_records_its_request_budget(tmp_path):
    # FAIL: a confirmed injection, under both the call's budget and the job's cap.
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=fake_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts", max_request_cap=50,
    )
    output = tool.handler(dict(ARGS, max_requests=20), ToolContext("run", "fail", timeout_s=3))
    assert output.findings[0].verdict is Verdict.FAIL
    summary = json.loads(output.content)
    manifest = json.loads((tmp_path / "artifacts/run/fail/manifest.json").read_text())
    assert _budget(summary, manifest) == (20, 50, 3, 20, 50, 3, 20)
    assert summary["requests"] == 3
    assert "missing_evidence" not in summary

    # REVIEW: the budget is spent; the call asked for more than the cap and was clamped.
    (tmp_path / "review").mkdir()
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=fake_scanner(tmp_path / "review", budget_loop=True),
        artifact_root=tmp_path / "artifacts", max_request_cap=4,
    )
    output = tool.handler(dict(ARGS, max_requests=9), ToolContext("run", "review", timeout_s=3))
    assert output.findings[0].verdict is Verdict.REVIEW
    summary = json.loads(output.content)
    manifest = json.loads((tmp_path / "artifacts/run/review/manifest.json").read_text())
    assert _budget(summary, manifest) == (4, 4, 4, 4, 4, 4, 4)

    # PASS: a clean negative against a loopback target.
    upstream = _Upstream(lambda value: (200, b'{"items":[1]}'))
    try:
        (tmp_path / "pass").mkdir()
        tool = sqlmap_scan_tool(
            TransactionStore(), executable=refusing_scanner(tmp_path / "pass", PAYLOADS),
            artifact_root=tmp_path / "artifacts", max_request_cap=30,
        )
        output = tool.handler(
            {"url": upstream.url + "/items?id=1", "method": "GET", "parameter": "id",
             "technique": "boolean", "max_requests": 10},
            ToolContext("run", "pass", timeout_s=10),
        )
    finally:
        upstream.close()
    assert output.findings[0].verdict is Verdict.PASS
    summary = json.loads(output.content)
    manifest = json.loads((tmp_path / "artifacts/run/pass/manifest.json").read_text())
    requests = len(PAYLOADS) + 1
    assert _budget(summary, manifest) == (10, 30, requests, 10, 30, requests, 10)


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


# --------------------------------------------------------------------------- techniques


def recording_scanner(path: Path, *, targets: tuple[str, ...] = ()) -> Path:
    """A scanner that records its command line and request file, then sends `targets`."""
    script = path / "recording_sqlmap.py"
    script.write_text(r"""
import json, socket, sys, time
from urllib.parse import urlsplit
request = open(sys.argv[sys.argv.index("-r") + 1], newline="").read()
with open(__SEEN__, "w") as output:
    json.dump({"argv": sys.argv[1:], "request": request}, output)
authority = next(line.split(":", 1)[1].strip()
                 for line in request.splitlines() if line.lower().startswith("host:"))
gateway = urlsplit("//" + authority)
method = request.split(" ", 1)[0]
for target in __TARGETS__:
    with socket.create_connection((gateway.hostname, gateway.port)) as connection:
        connection.sendall(f"{method} {target} HTTP/1.1\r\nHost: {authority}\r\n"
                           "Connection: close\r\nContent-Length: 0\r\n\r\n".encode())
        connection.recv(1024)
if __TARGETS__:
    time.sleep(5)
""".replace("__SEEN__", repr(str(path / "seen.json"))).replace("__TARGETS__", repr(targets)))
    return script


def seen(path: Path) -> dict:
    return json.loads((path / "seen.json").read_text())


@pytest.mark.parametrize(("technique", "letters"), [
    ("auto", "EBU"), ("union", "U"), ("error", "E"), ("boolean", "B"),
])
def test_each_offered_technique_reaches_sqlmap_with_the_fixed_safety_options(
    tmp_path, technique, letters
):
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=recording_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts",
    )
    output = tool.handler(dict(ARGS, technique=technique), ToolContext("run", "scan", timeout_s=3))
    argv = seen(tmp_path)["argv"]
    assert f"--technique={letters}" in argv
    assert argv[argv.index("-p") + 1] == "password"
    for option in ("--risk=1", "--batch", "--threads=1", "--fresh-queries", "--skip-waf",
                   "--ignore-redirects"):
        assert option in argv
    # No HTTP exchange was captured, so the call cannot be a verdict.
    assert output.findings[0].verdict is Verdict.REVIEW
    assert output.findings[0].title == f"SQL Injection {technique} scan"


@pytest.mark.parametrize("technique", ["time", "stacked", "T", "S", "BEUST", "inline"])
def test_time_based_and_stacked_techniques_are_rejected_before_anything_runs(tmp_path, technique):
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=recording_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts",
    )
    args = dict(ARGS, technique=technique)
    with pytest.raises(ValueError, match="technique must be one of auto, boolean, error, union"):
        _validate_arguments(args, urlsplit(args["url"]))
    with pytest.raises(ValueError, match="technique must be one of"):
        tool.handler(args, ToolContext("run", "scan", timeout_s=3))
    registry = ToolRegistry()
    registry.register(tool)
    guard = DefaultPolicyGuard(PolicyConfig(approvals=(
        Approval("A-1", tool.name, "POST", "http://127.0.0.1:9/login"),)))
    executor = DefaultToolExecutor(registry, guard, ToolLimits(timeout_s=5))
    refused = executor.execute(ToolCall("bad", tool.name, args), ToolContext("run", "bad"))
    assert refused.status is ToolStatus.INVALID_ARGS
    assert not (tmp_path / "seen.json").exists()
    # The single approved call is still there for a permitted technique.
    allowed = executor.execute(
        ToolCall("ok", tool.name, dict(ARGS, technique="auto")),
        ToolContext("run", "ok", timeout_s=3),
    )
    assert allowed.status is ToolStatus.OK and allowed.approval_ref == "A-1"
    assert "--technique=EBU" in seen(tmp_path)["argv"]


# --------------------------------------------------------------------------- path segments

PATH_ARGS = {
    "url": "http://127.0.0.1:9/api/users/5/orders?sort=asc",
    "method": "GET",
    "path_segment_index": 2,
    "technique": "auto",
    "max_requests": 10,
}


def test_path_segment_scan_marks_only_that_segment_and_omits_the_parameter_option(tmp_path):
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=recording_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts",
    )
    output = tool.handler(PATH_ARGS, ToolContext("run", "scan", timeout_s=3))
    recorded = seen(tmp_path)
    request_line = recorded["request"].split("\r\n", 1)[0]
    assert request_line == "GET /api/users/5*/orders?sort=asc HTTP/1.1"
    assert recorded["request"].count("*") == 1
    assert "-p" not in recorded["argv"]
    assert "--technique=EBU" in recorded["argv"]
    manifest = json.loads((tmp_path / "artifacts/run/scan/manifest.json").read_text())
    assert manifest["path_segment_index"] == 2
    assert "URL path segment 2" in output.findings[0].limitations[1]


def test_parameter_scan_request_and_manifest_are_unchanged_by_the_new_call_forms(tmp_path):
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=recording_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts",
    )
    tool.handler(ARGS, ToolContext("run", "scan", timeout_s=3))
    recorded = seen(tmp_path)
    assert recorded["request"].split("\r\n", 1)[0] == "POST /login HTTP/1.1"
    assert "*" not in recorded["request"]
    manifest = json.loads((tmp_path / "artifacts/run/scan/manifest.json").read_text())
    assert "path_segment_index" not in manifest and "baseline_call_id" not in manifest


def path_gateway(method: str = "GET") -> _GatewayState:
    return _GatewayState(
        urlsplit(PATH_ARGS["url"]), method, 100, "", path_segment_index=2
    )


@pytest.mark.parametrize("target", [
    "/api/users/5/orders?sort=asc",
    "/api/users/5%27%20AND%201%3D1--%20-/orders?sort=asc",
    "/api/users/5'%20UNION%20ALL%20SELECT%20NULL,NULL/orders?sort=asc",
    "/api/users/-7431/orders?sort=asc",
    "/api/users/5%25/orders?sort=asc",
    "/api/users/5/orders?sort=%61sc",  # the same decoded query
])
def test_path_segment_gateway_admits_a_mutated_target_segment(target):
    state = path_gateway()
    assert state.admit("GET", target)
    assert state.scope_violation == "" and state.request_count == 1


@pytest.mark.parametrize("target", [
    "/api/admin/5/orders",            # another prefix segment
    "/internal/users/5/orders",
    "/api/users/5/profile",           # another suffix segment
    "/api/users/5/orders/export",     # an extra segment
    "/api/users/5",                   # a missing segment
    "/api/users/5/orders/",
    "/api/users//orders",             # the tested segment removed
    "/api/users/../orders",           # raw traversal
    "/api/users/./orders",
    "/api/users/%2e%2e/orders",       # encoded traversal
    "/api/users/%2E%2e/orders",
    "/api/users/%252e%252e/orders",   # double-encoded traversal
    "/api/users/..;/orders",          # dot segment with a path parameter
    "/api/users/5%2f..%2fadmin/orders",  # encoded separator
    "/api/users/5%5c..%5cadmin/orders",
    "/api/users/5%252fadmin/orders",
    "/api/users/%c0%ae%c0%ae/orders",  # overlong dots
    "/api/users/5%00/orders",
    "/api/users/%e0%80%ae%e0%80%ae/orders",  # 3-byte overlong dots
    "/api/users/5%e0%80%afadmin/orders",     # 3-byte overlong slash
    "/api/users/5%ef%bc%8fadmin/orders",     # fullwidth slash
    "/api/users/%ef%bc%8e%ef%bc%8e/orders",  # fullwidth dots
    "/api/users/%u002e%u002e/orders",        # IIS %u escapes
    "/api/users/5%u2215admin%u002fx/orders",
    "/api/../api/users/5/orders",
    "http://127.0.0.1:9/api/users/5/orders",
    "//other.example/api/users/5/orders",
])
def test_path_segment_gateway_blocks_everything_outside_the_tested_segment(target):
    # The approved query is kept, so only the path decides here.
    if "?" not in target:
        target += "?sort=asc"
    state = path_gateway()
    assert not state.admit("GET", target)
    assert state.scope_violation and state.request_count == 0
    # The gateway is not simply closed: the baseline request is still admitted.
    assert state.admit("GET", "/api/users/5/orders?sort=asc")


def test_path_segment_gateway_requires_the_same_method():
    state = path_gateway("GET")
    assert not state.admit("POST", "/api/users/5/orders?sort=asc")
    assert state.scope_violation == "blocked gateway request POST /api/users/5/orders"
    assert path_gateway("POST").admit("POST", "/api/users/5/orders?sort=asc")


@pytest.mark.parametrize("target", [
    "/api/users/5/orders",                       # query dropped
    "/api/users/5/orders?sort=desc",             # query value changed
    "/api/users/5/orders?sort=asc&admin=1",      # parameter smuggled in
    "/api/users/5/orders?sort=asc%27",           # the scanner moved into the query
    "/api/users/5%27/orders?sort=asc#frag",      # fragment forwarded upstream
    "/api/users/5?x=/orders?sort=asc",           # a literal '?' cut the tested segment
])
def test_path_segment_gateway_keeps_the_approved_query(target):
    state = path_gateway()
    assert not state.admit("GET", target)
    assert state.scope_violation.startswith("blocked gateway request GET ")
    assert state.request_count == 0
    # A parameter scan still varies the query: only its path is fixed.
    parameter_scan = _GatewayState(
        urlsplit(PATH_ARGS["url"]), "GET", 100, ""
    )
    assert parameter_scan.admit("GET", "/api/users/5/orders?sort=desc&admin=1")


def test_parameter_scan_gateway_keeps_exact_path_equality():
    state = _GatewayState(urlsplit("http://127.0.0.1:9/api/users/5/orders"), "GET", 100, "")
    assert state.admit("GET", "/api/users/5/orders?id=1%27")
    for target in ("/api/users/6/orders", "/api/users/5%27/orders", "/api/users/5/orders/"):
        assert not state.admit("GET", target)
    assert state.request_count == 1


def test_path_segment_scan_is_stopped_when_the_scanner_leaves_the_segment(tmp_path):
    store = TransactionStore()
    tool = sqlmap_scan_tool(
        store,
        executable=recording_scanner(
            tmp_path,
            targets=("/api/users/5%27/orders?sort=asc", "/api/users/../orders?sort=asc"),
        ),
        artifact_root=tmp_path / "artifacts",
    )
    output = tool.handler(PATH_ARGS, ToolContext("run", "scan", timeout_s=3))
    finding = output.findings[0]
    assert finding.verdict is Verdict.REVIEW
    assert finding.reason_code == "SCAN_SCOPE_VIOLATION_BLOCKED"
    manifest = json.loads((tmp_path / "artifacts/run/scan/manifest.json").read_text())
    assert manifest["request_count"] == 1
    assert manifest["scope_violation"] == "blocked gateway request GET /api/users/../orders"


@pytest.mark.parametrize(("change", "message"), [
    ({"path_segment_index": 4}, "outside the URL path"),
    ({"path_segment_index": -1}, "non-negative integer"),
    ({"path_segment_index": True}, "non-negative integer"),
    ({"url": "http://127.0.0.1:9/api/*/5/orders"}, "must not contain"),
    ({"url": "http://127.0.0.1:9/api/users/5/orders?q=*"}, "must not contain"),
    ({"headers": {"X-Probe": "1*"}}, "must not contain"),
    ({"url": "http://127.0.0.1:9/api/../users/5"}, "dot segments"),
    ({"url": "http://127.0.0.1:9/api/a%2fb/5"}, "dot segments"),
    ({"parameter": "sort"}, "exactly one of parameter or path_segment_index"),
])
def test_path_segment_arguments_are_validated(tmp_path, change, message):
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=recording_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts",
    )
    with pytest.raises(ValueError, match=message):
        tool.handler({**PATH_ARGS, **change}, ToolContext("run", "scan", timeout_s=3))
    assert not (tmp_path / "seen.json").exists()
    # `*/*` in an Accept header is not an injection marker and stays allowed.
    accepted = {**PATH_ARGS, "headers": {"Accept": "*/*"}}
    _validate_arguments(accepted, urlsplit(accepted["url"]))


def test_a_call_needs_exactly_one_injection_point_and_a_request(tmp_path):
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=recording_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts",
    )
    neither = {k: v for k, v in ARGS.items() if k != "parameter"}
    no_url = {k: v for k, v in ARGS.items() if k != "url"}
    for args, message in (
        (neither, "exactly one of parameter or path_segment_index"),
        (no_url, "url and method are required unless baseline_call_id is given"),
        (dict(ARGS, source_worker_run_id="w0"), "only valid with baseline_call_id"),
    ):
        with pytest.raises(ValueError, match=message):
            tool.handler(args, ToolContext("run", "scan"))


def test_header_names_are_parameters_but_credentials_and_ambiguous_names_are_not():
    args = dict(ARGS, method="GET", body="", url="http://127.0.0.1:9/items?id=1",
                headers={"X-Forwarded-For": "10.0.0.1", "Authorization": "Bearer t"})
    parts = urlsplit(args["url"])
    _validate_arguments(dict(args, parameter="id"), parts)
    _validate_arguments(dict(args, parameter="x-forwarded-for"), parts)
    for name in ("Authorization", "Host"):
        with pytest.raises(ValueError, match="credential or gateway-owned header"):
            _validate_arguments(dict(args, parameter=name), parts)
    with pytest.raises(ValueError, match="exactly once"):
        _validate_arguments(dict(args, parameter="X-Absent"), parts)
    with pytest.raises(ValueError, match="exactly once"):
        _validate_arguments(dict(args, parameter="id", headers={"ID": "7"}), parts)


def test_negative_result_on_a_blocked_or_failing_baseline_is_review(tmp_path):
    report = {
        "success": True,
        "error": ["all tested parameters do not appear to be injectable"],
        "meta": {"sqlmap_version": "fake/1"},
    }

    def verdict(status: int) -> tuple[Verdict, str]:
        records = [{
            "transaction_id": "scan", "producer_call_id": "scan",
            "response": {"status": status, "body": {"text": "x", "truncated": False}},
            "execution": {"error": None},
        }]
        finding = _finding(ARGS, _ScanResult(
            report=report, console="clean", har=None, request_count=1, return_code=0,
            timed_out=False, budget_exceeded=False, scope_violation="",
            transport_mismatch=False, techniques=[], version="fake/1", directory=tmp_path,
        ), records)
        return finding.verdict, finding.reason_code

    assert verdict(200) == (Verdict.PASS, "NO_SQLI_OBSERVED_IN_SCOPE")
    assert verdict(404) == (Verdict.PASS, "NO_SQLI_OBSERVED_IN_SCOPE")
    for status in (401, 403, 500, 503):
        assert verdict(status) == (Verdict.REVIEW, "SQLMAP_INCONCLUSIVE")


def test_probe_sql_error_4xx_and_empty_collection_baseline_never_pass(tmp_path):
    report = {
        "success": True,
        "error": ["all tested parameters do not appear to be injectable"],
        "meta": {"sqlmap_version": "fake/1"},
    }

    def run_finding(records: list[dict], technique: str = "auto") -> tuple[Verdict, str]:
        args = {**ARGS, "technique": technique}
        finding = _finding(args, _ScanResult(
            report=report, console="clean", har=None, request_count=len(records), return_code=0,
            timed_out=False, budget_exceeded=False, scope_violation="",
            transport_mismatch=False, techniques=[], version="fake/1", directory=tmp_path,
        ), records)
        return finding.verdict, finding.reason_code

    non_empty = {
        "transaction_id": "base", "producer_call_id": "scan",
        "response": {"status": 200, "body": {"text": '{"items":[{"id":1}]}', "truncated": False}},
        "execution": {"error": None},
    }
    clean_probe = {
        "transaction_id": "p1", "producer_call_id": "scan",
        "response": {"status": 200, "body": {"text": '{"items":[]}', "truncated": False}},
        "execution": {"error": None},
    }
    sql_error_400 = {
        "transaction_id": "p2", "producer_call_id": "scan",
        "response": {
            "status": 400,
            "body": {"text": '{"code":"SQL_QUERY_FAILED","message":"fail"}', "truncated": False},
        },
        "execution": {"error": None},
    }
    empty_base = {
        "transaction_id": "base", "producer_call_id": "scan",
        "response": {
            "status": 200,
            "body": {"text": '{"items":[],"keyword":"test"}', "truncated": False},
        },
        "execution": {"error": None},
    }

    assert run_finding([non_empty, clean_probe]) == (Verdict.PASS, "NO_SQLI_OBSERVED_IN_SCOPE")
    assert run_finding([non_empty, sql_error_400]) == (Verdict.REVIEW, "SQLMAP_INCONCLUSIVE")
    review = (Verdict.REVIEW, "SQLMAP_INCONCLUSIVE")
    assert run_finding([empty_base, clean_probe], technique="auto") == review
    assert run_finding([empty_base, clean_probe], technique="boolean") == review
    assert run_finding([empty_base, clean_probe], technique="error") == (
        Verdict.PASS, "NO_SQLI_OBSERVED_IN_SCOPE")


# --------------------------------------------------------------------------- baseline_call_id

BASELINE_URL = "http://127.0.0.1:9/api/items?id=7&view=full"


def baseline_record(call_id: str = "base", *, method: str = "POST", url: str = BASELINE_URL,
                    body: str = '{"name": "kim", "note": "n"}', credentials: bool = False,
                    auth_context_id: str = "") -> dict:
    credential_headers = [
        {"name": "Authorization", "value": "Bearer recorded-secret"},
        {"name": "Cookie", "value": "sid=recorded-cookie"},
    ] if credentials else []
    record = {
        "schema_version": "1",
        "transaction_id": call_id,
        "run_id": "run",
        "request": {
            "method": method,
            "url": url,
            "headers": [
                {"name": "Content-Type", "value": "application/json"},
                {"name": "Accept", "value": "application/json"},
                *credential_headers,
                {"name": "X-Trace", "value": "not-carried"},
            ],
            "query": [],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "response": {"status": 200, "reason": "OK", "headers": [],
                     "body": {"state": "captured", "text": "ok", "bytes": 2, "truncated": False}},
        "timing": {"duration_ms": 1},
        "execution": {"sent_at": "", "redirects": [], "error": None, "timeout": False},
    }
    if auth_context_id:
        record["request"]["auth_context_id"] = auth_context_id
    return record


BASELINE_CALL = {
    "baseline_call_id": "base", "parameter": "name", "technique": "auto", "max_requests": 10,
}


def baseline_kit(
    tmp_path, monkeypatch, *approvals: Approval, auth: AuthContextStore | None = None,
    record: dict | None = None,
):
    import base_harness.tools.builtin.sqli.sqlmap as module

    scans: list[dict] = []

    class Captured(Exception):
        pass

    def capture(arguments, *_args, **_kwargs):
        scans.append(dict(arguments))
        raise Captured

    monkeypatch.setattr(module, "_run_scan", capture)
    store = TransactionStore()
    store.add("run", record or baseline_record())
    tool = sqlmap_scan_tool(
        store, executable=tmp_path / "sqlmap.py", artifact_root=tmp_path / "artifacts",
        auth_store=auth,
    )
    registry = ToolRegistry()
    registry.register(tool)
    guard = DefaultPolicyGuard(PolicyConfig(approvals=approvals))
    executor = DefaultToolExecutor(registry, guard, ToolLimits(timeout_s=5))

    def call(call_id: str, arguments: dict):
        return executor.execute(
            ToolCall(call_id, tool.name, arguments), ToolContext("run", call_id, timeout_s=3)
        )

    return call, scans


def test_baseline_call_resolves_the_recorded_request_before_the_approval_check(
    tmp_path, monkeypatch
):
    auth = AuthContextStore()
    auth.register("ctx", operator_static=True, origin="http://127.0.0.1:9",
                  headers={"Authorization": "Bearer injected-token"})
    call, scans = baseline_kit(
        tmp_path, monkeypatch,
        Approval("A-1", "sqlmap_sqli_scan", "POST", "http://127.0.0.1:9/api/items"),
        auth=auth, record=baseline_record(credentials=True),
    )
    result = call("scan", dict(BASELINE_CALL, auth_context_id="ctx"))
    # The scan itself is replaced by a capture, so the handler ends in that error: what
    # matters is that the guard allowed the resolved request and the approval was spent.
    assert result.status is ToolStatus.ERROR and "Captured" in result.content
    assert result.approval_ref == "A-1"
    (scan,) = scans
    assert scan["url"] == BASELINE_URL
    assert scan["method"] == "POST"
    assert scan["body"] == '{"name": "kim", "note": "n"}'
    assert scan["headers"] == {
        "Content-Type": "application/json", "Accept": "application/json",
        "Authorization": "Bearer injected-token",
    }
    assert "recorded-secret" not in json.dumps(scan) and "recorded-cookie" not in json.dumps(scan)
    assert scan["baseline_call_id"] == "base" and "auth_context_id" not in scan


def test_baseline_call_outside_the_approval_is_blocked_and_nothing_is_scanned(
    tmp_path, monkeypatch
):
    call, scans = baseline_kit(
        tmp_path, monkeypatch,
        Approval("A-GET", "sqlmap_sqli_scan", "GET", "http://127.0.0.1:9/api/items"),
        Approval("A-OTHER", "sqlmap_sqli_scan", "POST", "http://127.0.0.1:9/api/other"),
    )
    result = call("scan", BASELINE_CALL)
    assert result.status is ToolStatus.BLOCKED
    assert "no approval record" in result.content and result.approval_ref == ""
    assert scans == []
    assert not (tmp_path / "artifacts").exists()


def test_unresolvable_or_contradicted_baseline_spends_no_approval(tmp_path, monkeypatch):
    call, scans = baseline_kit(
        tmp_path, monkeypatch,
        Approval("A-1", "sqlmap_sqli_scan", "POST", "http://127.0.0.1:9/api/items", 1),
    )
    for call_id, arguments, message in (
        ("unknown", dict(BASELINE_CALL, baseline_call_id="nope"), "could not be resolved"),
        ("other-url", dict(BASELINE_CALL, url="http://127.0.0.1:9/api/other"),
         "url differs from the baseline transaction"),
        ("other-method", dict(BASELINE_CALL, method="GET"),
         "method differs from the baseline transaction"),
        ("both", dict(BASELINE_CALL, path_segment_index=1), "exactly one of parameter"),
    ):
        refused = call(call_id, arguments)
        assert refused.status is ToolStatus.INVALID_ARGS, call_id
        assert message in refused.content and refused.approval_ref == ""
    assert scans == []
    # The one approved call is intact, and stating the recorded URL and method is accepted.
    accepted = call("scan", dict(BASELINE_CALL, url=BASELINE_URL, method="POST"))
    assert accepted.approval_ref == "A-1" and len(scans) == 1
    assert call("again", BASELINE_CALL).status is ToolStatus.BLOCKED


def test_baseline_call_keeps_explicit_body_and_headers_over_the_record(tmp_path):
    store = TransactionStore()
    store.add("run", baseline_record())
    resolved = _resolve_request(
        store,
        dict(BASELINE_CALL, body='{"name": "lee"}', headers={"accept": "text/plain"}),
        ToolContext("run", "scan"),
    )
    assert resolved["body"] == '{"name": "lee"}'
    assert resolved["headers"] == {"Content-Type": "application/json", "accept": "text/plain"}
    # Resolving the resolved call again changes nothing (the handler does exactly that).
    assert _resolve_request(store, resolved, ToolContext("run", "scan")) == resolved


def test_baseline_that_is_not_a_complete_real_exchange_is_refused():
    def resolve(record: dict) -> dict:
        store = TransactionStore()
        store.add("run", record)
        return _resolve_request(store, dict(BASELINE_CALL), ToolContext("run", "scan"))

    no_response = baseline_record()
    no_response["response"] = None
    failed = baseline_record()
    failed["execution"]["error"] = "connect failed"
    truncated = baseline_record()
    truncated["request"]["body"]["truncated"] = True
    masked_body = baseline_record(body='{"name": "kim", "pin": "[masked]"}')
    masked_url = baseline_record(url="http://127.0.0.1:9/api/items?token=[masked]")
    for record, message in (
        (no_response, "real HTTP response"), (failed, "real HTTP response"),
        (truncated, "truncated or masked"), (masked_body, "truncated or masked"),
        (masked_url, "masked or missing"),
    ):
        with pytest.raises(ValueError, match=message):
            resolve(record)
    assert resolve(baseline_record())["url"] == BASELINE_URL


def test_baseline_of_an_earlier_worker_is_read_through_the_scope_checked_reference():
    asked: list[tuple] = []

    class ReferenceOnlyStore:
        def get(self, run_id, transaction_id):
            return None

        def resolve_reference(self, worker_run_id, transaction_id, source_worker_run_id=None):
            asked.append((worker_run_id, transaction_id, source_worker_run_id))
            if source_worker_run_id != "w-earlier":
                return None, f"unknown transaction_id {transaction_id!r}"
            return baseline_record(), ""

    arguments = dict(BASELINE_CALL, source_worker_run_id="w-earlier")
    resolved = _resolve_request(ReferenceOnlyStore(), arguments, ToolContext("run", "scan"))
    assert resolved["url"] == BASELINE_URL and resolved["method"] == "POST"
    assert asked == [("run", "base", "w-earlier")]
    with pytest.raises(ValueError, match="could not be resolved: unknown transaction_id"):
        _resolve_request(ReferenceOnlyStore(), dict(BASELINE_CALL), ToolContext("run", "scan"))


def test_baseline_call_can_name_a_path_segment(tmp_path):
    store = TransactionStore()
    store.add("run", baseline_record(method="GET", url="http://127.0.0.1:9/api/users/5", body=""))
    tool = sqlmap_scan_tool(
        store, executable=recording_scanner(tmp_path), artifact_root=tmp_path / "artifacts",
    )
    tool.handler(
        {"baseline_call_id": "base", "path_segment_index": 2, "technique": "union",
         "max_requests": 5},
        ToolContext("run", "scan", timeout_s=3),
    )
    recorded = seen(tmp_path)
    assert recorded["request"].split("\r\n", 1)[0] == "GET /api/users/5* HTTP/1.1"
    assert "-p" not in recorded["argv"] and "--technique=U" in recorded["argv"]
    manifest = json.loads((tmp_path / "artifacts/run/scan/manifest.json").read_text())
    assert manifest["baseline_call_id"] == "base" and manifest["path_segment_index"] == 2


# --------------------------------------------------------------------------- review fixes


def test_credentialed_baseline_is_never_scanned_without_credentials(tmp_path, monkeypatch):
    auth = AuthContextStore()
    auth.register("ctx", operator_static=True, origin="http://127.0.0.1:9",
                  headers={"Authorization": "Bearer injected-token"})
    approval = Approval("A-1", "sqlmap_sqli_scan", "POST", "http://127.0.0.1:9/api/items", 5)
    # The baseline was sent with explicit credential headers the record does not hand over.
    call, scans = baseline_kit(
        tmp_path, monkeypatch, approval, auth=auth, record=baseline_record(credentials=True),
    )
    refused = call("bare", BASELINE_CALL)
    assert refused.status is ToolStatus.INVALID_ARGS and refused.approval_ref == ""
    assert "credential headers (authorization, cookie)" in refused.content
    partial = call("partial", dict(BASELINE_CALL, headers={"Authorization": "Bearer x"}))
    assert partial.status is ToolStatus.INVALID_ARGS and "(cookie)" in partial.content
    assert scans == []
    # Naming an auth context, or restating every credential header, is accepted.
    assert call("ctx", dict(BASELINE_CALL, auth_context_id="ctx")).approval_ref == "A-1"
    restated = dict(BASELINE_CALL, headers={"Authorization": "Bearer x", "Cookie": "sid=y"})
    assert call("restated", restated).approval_ref == "A-1"
    assert len(scans) == 2


def test_baseline_sent_with_an_auth_context_needs_the_same_context(tmp_path, monkeypatch):
    auth = AuthContextStore()
    for context_id in ("ctx", "other"):
        auth.register(context_id, operator_static=True, origin="http://127.0.0.1:9",
                      headers={"Authorization": f"Bearer {context_id}-token"})
    call, scans = baseline_kit(
        tmp_path, monkeypatch,
        Approval("A-1", "sqlmap_sqli_scan", "POST", "http://127.0.0.1:9/api/items", 5),
        auth=auth, record=baseline_record(auth_context_id="ctx"),
    )
    for call_id, arguments in (
        ("dropped", BASELINE_CALL),
        ("other", dict(BASELINE_CALL, auth_context_id="other")),
        ("header", dict(BASELINE_CALL, headers={"Authorization": "Bearer typed"})),
    ):
        refused = call(call_id, arguments)
        assert refused.status is ToolStatus.INVALID_ARGS, call_id
        assert "sent with an auth context" in refused.content and refused.approval_ref == ""
        # B1: the recorded context id is never echoed (a free-form name can be a credential).
        assert "'ctx'" not in refused.content
    assert scans == []
    assert call("same", dict(BASELINE_CALL, auth_context_id="ctx")).approval_ref == "A-1"
    (scan,) = scans
    assert scan["headers"]["Authorization"] == "Bearer ctx-token"


def test_a_call_the_handler_would_refuse_spends_no_approval(tmp_path, monkeypatch):
    # A recorded PUT resolves to a method the scan cannot send; before the fix the guard
    # spent the PUT approval and only then did the handler refuse the method.
    call, scans = baseline_kit(
        tmp_path, monkeypatch,
        Approval("A-PUT", "sqlmap_sqli_scan", "PUT", "http://127.0.0.1:9/api/items", 1),
        Approval("A-POST", "sqlmap_sqli_scan", "POST", "http://127.0.0.1:9/api/items", 1),
        record=baseline_record(method="PUT"),
    )
    refused = call("put", BASELINE_CALL)
    assert refused.status is ToolStatus.INVALID_ARGS and refused.approval_ref == ""
    assert "method must be GET or POST" in refused.content
    # A direct call naming a parameter the request does not carry is refused the same way.
    direct = dict(BASELINE_CALL, url="http://127.0.0.1:9/api/items", method="POST",
                  body='{"name": "kim"}', headers={"Content-Type": "application/json"},
                  parameter="absent")
    del direct["baseline_call_id"]
    absent = call("absent", direct)
    assert absent.status is ToolStatus.INVALID_ARGS and "exactly once" in absent.content
    assert absent.approval_ref == "" and scans == []
    # The POST approval was not touched by either refusal.
    assert call("ok", dict(direct, parameter="name")).approval_ref == "A-POST"


def _negative(tmp_path, statuses, *, arguments=None, techniques=()):
    report = {
        "success": True,
        "error": [] if techniques else ["all tested parameters do not appear to be injectable"],
        "meta": {"sqlmap_version": "fake/1"},
    }
    records = [
        {
            "transaction_id": "scan" if index == 0 else f"scan.http.{index:04d}",
            "producer_call_id": "scan",
            "response": {"status": status, "body": {"text": "x", "truncated": False}},
            "execution": {"error": None},
        }
        for index, status in enumerate(statuses)
    ]
    return _finding(arguments or ARGS, _ScanResult(
        report=report, console="clean", har=None, request_count=len(statuses), return_code=0,
        timed_out=False, budget_exceeded=False, scope_violation="", transport_mismatch=False,
        techniques=list(techniques), version="fake/1", directory=tmp_path,
    ), records)


def test_blocked_or_failing_probe_responses_never_make_a_pass(tmp_path):
    for statuses in ((200, 200, 200), (200, 404, 400, 302)):
        assert _negative(tmp_path, statuses).verdict is Verdict.PASS, statuses
    for statuses in ((200, 500), (200, 200, 403), (200, 429), (200, 502), (200, 401), (200, 407)):
        finding = _negative(tmp_path, statuses)
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "SQLMAP_INCONCLUSIVE"), statuses
        assert "scanner probes received HTTP" in finding.rationale
    for status in (407, 429):
        finding = _negative(tmp_path, (status,))
        assert finding.verdict is Verdict.REVIEW
        assert "baseline request returned" in finding.rationale
    # An error-based confirmation that comes with a 500 stays a FAIL.
    confirmed = _negative(tmp_path, (500, 500), techniques=[{
        "place": "POST", "parameter": "password", "technique": "error-based",
        "title": "MySQL error-based", "payload": "password=bar' AND EXTRACTVALUE(1,1)",
    }])
    assert (confirmed.verdict, confirmed.reason_code) == (Verdict.FAIL, "SQLMAP_CONFIRMED_SQLI")


def test_a_confirmation_counts_only_on_the_requested_injection_point(tmp_path):
    def technique(place, parameter):
        return {"place": place, "parameter": parameter, "technique": "boolean-based blind",
                "title": "AND boolean", "payload": "x"}

    other = _negative(tmp_path, (200, 200), techniques=[technique("GET", "user")])
    assert (other.verdict, other.reason_code) == (Verdict.REVIEW, "SQLMAP_INCONCLUSIVE")
    assert "GET user" in other.rationale
    for reported in ("password", "PASSWORD", "JSON password"):
        found = _negative(tmp_path, (200, 200), techniques=[technique("POST", reported)])
        assert found.verdict is Verdict.FAIL, reported
    mixed = _negative(tmp_path, (200,), techniques=[
        technique("GET", "user"), technique("POST", "password"),
    ])
    assert mixed.verdict is Verdict.FAIL and "user" not in mixed.rationale
    path_scan = dict(PATH_ARGS)
    assert _negative(tmp_path, (200,), arguments=path_scan,
                     techniques=[technique("URI", "#1*")]).verdict is Verdict.FAIL
    assert _negative(tmp_path, (200,), arguments=path_scan,
                     techniques=[technique("GET", "sort")]).verdict is Verdict.REVIEW


def test_parameter_cannot_reach_credentials_cookies_or_sqlmap_header_aliases():
    url = "http://127.0.0.1:9/items?id=1&authorization=a&cookie=c&host=h&ua=u&ref=r&sid=s"
    args = dict(ARGS, method="GET", body="", url=url,
                headers={"Cookie": "sid=secret; theme=dark", "Authorization": "Bearer t"})
    parts = urlsplit(url)
    _validate_arguments(dict(args, parameter="id"), parts)
    # A same-named query field does not open the credential header up to -p.
    for name in ("authorization", "Cookie", "host", "proxy-authorization", "x-api-key"):
        with pytest.raises(ValueError, match="credential or gateway-owned header"):
            _validate_arguments(dict(args, parameter=name), parts)
    for alias in ("ua", "REF"):
        with pytest.raises(ValueError, match="sqlmap header alias"):
            _validate_arguments(dict(args, parameter=alias), parts)
    for cookie in ("sid", "theme"):
        with pytest.raises(ValueError, match="must not name a cookie"):
            _validate_arguments(dict(args, parameter=cookie), parts)
    # sqlmap supplies a User-Agent when the request has none, so a query field of that name
    # plus the implicit header is two injection points; the header alone is one.
    agent = dict(args, url="http://127.0.0.1:9/items?user-agent=x", parameter="user-agent")
    with pytest.raises(ValueError, match="exactly once"):
        _validate_arguments(agent, urlsplit(agent["url"]))
    header_only = dict(args, url="http://127.0.0.1:9/items", parameter="User-Agent")
    _validate_arguments(header_only, urlsplit(header_only["url"]))


# --------------------------------------------------------------------------- final review fixes


def test_parameter_scan_refuses_a_request_carrying_an_injection_mark(tmp_path, monkeypatch):
    # sqlmap tests a '*' it finds in the request and ignores -p. Seen with sqlmap 1.10.11:
    # /items?fields=*&id=1 with a vulnerable id returned "not injectable", which became PASS.
    approval = Approval("A-1", "sqlmap_sqli_scan", "GET", "http://127.0.0.1:9/items", 1)
    call, scans = baseline_kit(tmp_path, monkeypatch, approval)
    direct = {"url": "http://127.0.0.1:9/items?id=1", "method": "GET", "parameter": "id",
              "technique": "auto", "max_requests": 10}
    for call_id, change in (
        ("query", {"url": "http://127.0.0.1:9/items?fields=*&id=1"}),
        ("path", {"url": "http://127.0.0.1:9/items*?id=1"}),
        ("header", {"headers": {"Accept": "text/html, image/*"}}),
        ("header-name", {"headers": {"X-*": "1"}}),
        ("body", {"method": "POST", "body": "id=1&q=*", "url": "http://127.0.0.1:9/items"}),
    ):
        refused = call(call_id, {**direct, **change})
        assert refused.status is ToolStatus.INVALID_ARGS, call_id
        assert "must not contain '*'" in refused.content and refused.approval_ref == ""
    assert scans == []
    # Paired allow: an Accept of */* is not a mark to sqlmap, and the one approval is intact.
    allowed = call("ok", dict(direct, headers={"Accept": "text/html, */*;q=0.8"}))
    assert allowed.approval_ref == "A-1" and len(scans) == 1


def test_baseline_header_named_like_a_credential_is_never_silently_dropped(
    tmp_path, monkeypatch
):
    # Seen with sqlmap 1.10.11: a baseline sent with X-Auth-Token was scanned without it,
    # the target answered 200 "please log in" to every probe, and a vulnerable id got PASS.
    def record(*headers):
        made = baseline_record()
        made["request"]["headers"].extend({"name": n, "value": v} for n, v in headers)
        return made

    approval = Approval("A-1", "sqlmap_sqli_scan", "POST", "http://127.0.0.1:9/api/items", 5)
    for extra, named in (
        (("X-Auth-Token", "recorded-token"), "x-auth-token"),
        (("X-CSRF-Token", "recorded-csrf"), "x-csrf-token"),
        (("X-Tenant-Pass", "[masked]"), "x-tenant-pass"),  # masked by the record's redaction
    ):
        call, scans = baseline_kit(tmp_path, monkeypatch, approval, record=record(extra))
        refused = call(f"bare-{named}", BASELINE_CALL)
        assert refused.status is ToolStatus.INVALID_ARGS and refused.approval_ref == "", named
        assert f"credential headers ({named})" in refused.content
        assert "recorded-" not in refused.content and scans == []
        # A fresh call id each round: the artifact directory of a call id is used once.
        restated = call(f"restated-{named}", dict(BASELINE_CALL, headers={extra[0]: "typed"}))
        assert restated.approval_ref == "A-1"
        assert scans[0]["headers"][extra[0]] == "typed"
    # Paired allow: an ordinary header the host does not carry (X-Trace) needs no restating,
    # and a carried header that holds a '*' mark is left out instead of refusing the call.
    made = record(("X-Tenant", "5"))
    made["request"]["headers"][1] = {"name": "Accept", "value": "text/html, image/*"}
    call, scans = baseline_kit(tmp_path, monkeypatch, approval, record=made)
    assert call("plain", BASELINE_CALL).approval_ref == "A-1"
    assert scans[0]["headers"] == {"Content-Type": "application/json"}


def test_an_unusable_auth_context_spends_no_approval(tmp_path, monkeypatch):
    approval = Approval("A-1", "sqlmap_sqli_scan", "POST", "http://127.0.0.1:9/api/items", 1)
    auth = AuthContextStore()
    auth.register("ctx", operator_static=True,
                  origin="http://127.0.0.1:9", headers={"Authorization": "Bearer t"})
    for store in (auth, None):
        call, scans = baseline_kit(tmp_path, monkeypatch, approval, auth=store)
        refused = call("unknown", dict(BASELINE_CALL, auth_context_id="secret-looking-name"))
        assert refused.status is ToolStatus.INVALID_ARGS and refused.approval_ref == ""
        assert "does not name an auth context" in refused.content
        assert "secret-looking-name" not in refused.content and scans == []
    # Paired allow: the registered context goes through and uses the one approval.
    call, scans = baseline_kit(tmp_path, monkeypatch, approval, auth=auth)
    assert call("known", dict(BASELINE_CALL, auth_context_id="ctx")).approval_ref == "A-1"
    assert scans[0]["headers"]["Authorization"] == "Bearer t"


def test_every_sqlmap_header_alias_is_refused_as_a_parameter():
    # USER_AGENT_ALIASES and REFERER_ALIASES of sqlmap: -p useragent / -p referrer also test
    # the User-Agent / Referer header, beside the query field of that name.
    url = "http://127.0.0.1:9/items?ua=1&useragent=1&ref=1&referrer=1&id=1"
    args = dict(ARGS, method="GET", body="", url=url, headers={"Referer": "http://a/"})
    for alias in ("ua", "useragent", "UserAgent", "ref", "referrer"):
        with pytest.raises(ValueError, match="sqlmap header alias"):
            _validate_arguments(dict(args, parameter=alias), urlsplit(url))
    _validate_arguments(dict(args, parameter="id"), urlsplit(url))
    _validate_arguments(dict(args, parameter="Referer"), urlsplit(url))


def test_path_segment_scan_is_confined_to_the_uri_place(tmp_path):
    # Without -p sqlmap also tests every body field (seen with sqlmap 1.10.11 on a POST with
    # a form or JSON body), so a path-segment scan is limited to the URI place.
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=recording_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts",
    )
    posted = dict(PATH_ARGS, method="POST", body="note=hello&x=2")
    tool.handler(posted, ToolContext("run", "path", timeout_s=3))
    argv = seen(tmp_path)["argv"]
    assert "--param-filter=URI" in argv and "-p" not in argv
    tool.handler(ARGS, ToolContext("run", "parameter", timeout_s=3))
    argv = seen(tmp_path)["argv"]
    assert "-p" in argv and not any(option.startswith("--param-filter") for option in argv)


def test_custom_header_scan_marks_header_and_uses_header_param_filter(tmp_path):
    tool = sqlmap_scan_tool(
        TransactionStore(), executable=recording_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts",
    )
    header_args = {
        **ARGS,
        "method": "GET",
        "url": "http://127.0.0.1:9/api/branches/featured",
        "body": "",
        "headers": {"X-Preferred-Region": "seoul"},
        "parameter": "X-Preferred-Region",
    }
    tool.handler(header_args, ToolContext("run", "hdr", timeout_s=3))
    recorded = seen(tmp_path)
    argv = recorded["argv"]
    assert "--param-filter=HEADER" in argv and "-p" not in argv
    assert "X-Preferred-Region: seoul*\r\n" in recorded["request"]
    # Existing '*' in another header or value must be refused so only the target header is marked.
    with pytest.raises(ValueError, match="must not contain '\\*'"):
        _validate_arguments(
            {**header_args, "headers": {"X-Preferred-Region": "seoul", "X-Other": "a*"}},
            urlsplit(header_args["url"]),
        )


@pytest.mark.parametrize(
    ("text", "empty"),
    [
        ("[]", True),
        ('{"items":[]}', True),
        ('{"items":[],"keyword":"test"}', True),
        ('{"data":[],"total":0}', True),
        ('{"id": 1, "name": "kim", "tags": []}', False),
        ('{"id": 1, "warnings": []}', False),
        ('{"tags": []}', False),
        ('{"items": [], "related": [{"id": 2}]}', False),
        ('{"items": [], "owner": {"id": 2, "name": "kim"}}', False),
        ('{"items":[{"id":1}]}', False),
        ('{"items": [], "page": {"size": 10, "total": 0}}', True),
        ('{"items": [], "meta": {"total": 0, "links": {"self": "/api/x"}}}', True),
        ('{"results": [], "pagination": {"page": 1, "per_page": 20}}', True),
        ('{"items": [], "meta": {"related": [1]}}', False),
        ('{"id": 1, "name": "kim", "tags": [], "meta": {"v": 1}}', False),
    ],
)
def test_empty_collection_baseline_requires_known_collection_key(text, empty):
    from base_harness.tools.builtin.sqli.sqlmap import _empty_collection_baseline

    record = {"response": {"status": 200, "body": {"text": text, "truncated": False}}}
    assert _empty_collection_baseline(record) is empty


def test_detail_object_with_empty_metadata_list_is_not_an_empty_baseline(tmp_path):
    report = {
        "success": True,
        "error": ["all tested parameters do not appear to be injectable"],
        "meta": {"sqlmap_version": "fake/1"},
    }
    detail = {
        "transaction_id": "base", "producer_call_id": "scan",
        "response": {"status": 200, "body": {
            "text": '{"id": 1, "name": "kim", "tags": []}', "truncated": False}},
        "execution": {"error": None},
    }
    probe = {
        "transaction_id": "p1", "producer_call_id": "scan",
        "response": {"status": 200, "body": {
            "text": '{"id": 1, "name": "kim", "tags": []}', "truncated": False}},
        "execution": {"error": None},
    }
    finding = _finding({**ARGS, "technique": "auto"}, _ScanResult(
        report=report, console="clean", har=None, request_count=2, return_code=0,
        timed_out=False, budget_exceeded=False, scope_violation="",
        transport_mismatch=False, techniques=[], version="fake/1", directory=tmp_path,
    ), [detail, probe])
    assert (finding.verdict, finding.reason_code) == (Verdict.PASS, "NO_SQLI_OBSERVED_IN_SCOPE")


# --------------------------------------------------------------------------- audit fixes
# Contract owner: tools/builtin/sqli/sqlmap.py. Broken, an authenticated baseline of an earlier
# worker can never be scanned (B1), a context of another run/origin or an invalidated one spends
# an approval (B2), a bare Bearer token or cookie value survives in the artifacts (B5), or a
# baseline with a Korean query value is refused (B9).


def _durable_reference_kit(tmp_path, monkeypatch, auth):
    """A real durable TrafficStore: worker w-src records an authenticated baseline, which the
    writer masks to [masked] + context_ref; the scan runs later in worker w-scan."""
    import base_harness.tools.builtin.sqli.sqlmap as module
    from base_harness.traffic import TrafficStore

    scans: list[dict] = []

    class Captured(Exception):
        pass

    def capture(arguments, *_args, **_kwargs):
        scans.append(dict(arguments))
        raise Captured

    monkeypatch.setattr(module, "_run_scan", capture)
    store = TransactionStore(durable_sink=TrafficStore(":memory:"))

    def allow(_url):
        return True, ""

    with store.worker_binding("w-src", "run-1", "intent-src", allow):
        store.add("w-src", baseline_record(auth_context_id="ctx"))
    store.discard("w-src")
    tool = sqlmap_scan_tool(
        store, executable=tmp_path / "sqlmap.py", artifact_root=tmp_path / "artifacts",
        auth_store=auth,
    )
    return store, tool, scans, allow, Captured


def test_masked_baseline_of_an_earlier_worker_binds_the_context_by_context_ref(
    tmp_path, monkeypatch
):
    auth = AuthContextStore()
    for context_id in ("ctx", "other"):
        auth.register(context_id, operator_static=True, origin="http://127.0.0.1:9",
                      headers={"Authorization": f"Bearer {context_id}-token-0123456789"})
    store, tool, scans, allow, captured = _durable_reference_kit(tmp_path, monkeypatch, auth)
    call = dict(BASELINE_CALL, source_worker_run_id="w-src")
    with store.worker_binding("w-scan", "run-1", "intent-scan", allow):
        context = ToolContext("w-scan", "scan", timeout_s=3)
        reference, _ = store.resolve_reference("w-scan", "base", "w-src")
        # The path under test: the durable copy holds the mask and the writer's reference.
        assert reference["request"]["auth_context_id"] == "[masked]"
        assert reference["request"]["context_ref"].startswith("cr1-")
        for arguments in (call, dict(call, auth_context_id="other"),
                          dict(call, auth_context_id="[masked]")):
            with pytest.raises(ValueError, match="sent with an auth context") as refused:
                tool.resolve_arguments(arguments, context)
            assert "'ctx'" not in str(refused.value)
        # Paired allow: the context the earlier worker sent the baseline with is accepted
        # (before the fix it was compared with "[masked]" and always refused).
        resolved = tool.resolve_arguments(dict(call, auth_context_id="ctx"), context)
        assert resolved["url"] == BASELINE_URL and resolved["auth_context_id"] == "ctx"
        with pytest.raises(captured):
            tool.handler(dict(call, auth_context_id="ctx"), context)
    (scan,) = scans
    assert scan["headers"]["Authorization"] == "Bearer ctx-token-0123456789"


def test_scan_auth_context_must_belong_to_this_run_and_origin_and_be_live(tmp_path, monkeypatch):
    auth = AuthContextStore()
    auth.register("ctx", operator_static=True,
                  origin="http://127.0.0.1:9", headers={"Authorization": "Bearer t"})
    auth.register("elsewhere", operator_static=True, origin="http://127.0.0.1:10",
                  headers={"Authorization": "Bearer e"})
    approval = Approval("A-1", "sqlmap_sqli_scan", "POST", "http://127.0.0.1:9/api/items", 5)
    call, scans = baseline_kit(tmp_path, monkeypatch, approval, auth=auth)

    def refused(call_id, context_id):
        result = call(call_id, dict(BASELINE_CALL, auth_context_id=context_id))
        assert result.status is ToolStatus.INVALID_ARGS and result.approval_ref == "", call_id
        assert "does not name an auth context of this run" in result.content

    refused("origin", "elsewhere")
    auth._get("ctx").run_id = "another-run"
    refused("run", "ctx")
    # Paired allow: the same context bound to this run (the worker's cookie run) is used.
    auth._get("ctx").run_id = "run"
    assert call("live", dict(BASELINE_CALL, auth_context_id="ctx")).approval_ref == "A-1"
    auth.invalidate("ctx")
    refused("invalidated", "ctx")
    assert len(scans) == 1


def test_standalone_bearer_token_and_cookie_values_are_scrubbed():
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXZhbHVl"
    cookie = "s3ss10n-c00kie-value"
    arguments = dict(ARGS, headers={
        "Authorization": f"Bearer {token}", "Cookie": f"sid={cookie}; lang=en",
    })
    secrets = _sensitive_values(arguments)
    console = f"[INFO] token {token} echoed; cookie value {cookie}; language en"
    redacted = _redact_text(console, secrets)
    assert redacted == "[INFO] token [masked] echoed; cookie value [masked]; language en"
    # Values under 8 characters are not scrubbed on their own.
    assert "en" not in secrets
    har = {"log": {"entries": [{"request": {"headers": [
        {"name": "Authorization", "value": f"Bearer {token}"},
        {"name": "Cookie", "value": f"sid={cookie}; lang=en"},
    ]}, "response": {"headers": []}}]}}
    traffic = f"GET / HTTP/1.1\nAuthorization: Bearer {token}\nCookie: sid={cookie}; lang=en\n"
    for found in (_artifact_secrets(har, ""), _artifact_secrets(None, traffic)):
        assert token in found and cookie in found and "en" not in found
        assert _redact_text(f"body {token} {cookie}", found) == "body [masked] [masked]"


def test_redaction_masks_the_longest_secret_first():
    secrets = ["abcdefgh", "Bearer abcdefgh-0123456789"]
    assert _redact_text("Authorization: Bearer abcdefgh-0123456789", secrets) == (
        "Authorization: [masked]"
    )
    assert _redact_text("raw abcdefgh", secrets) == "raw [masked]"


def test_baseline_with_a_korean_query_value_reaches_sqlmap_percent_encoded(tmp_path):
    url = "http://127.0.0.1:9/api/notices?keyword=고객&page=1"
    store = TransactionStore()
    store.add("run", baseline_record(method="GET", url=url, body=""))
    tool = sqlmap_scan_tool(
        store, executable=recording_scanner(tmp_path), artifact_root=tmp_path / "artifacts",
    )
    output = tool.handler(
        {"baseline_call_id": "base", "parameter": "keyword", "technique": "boolean",
         "max_requests": 5},
        ToolContext("run", "scan", timeout_s=3),
    )
    recorded = seen(tmp_path)
    assert recorded["request"].split("\r\n", 1)[0] == (
        "GET /api/notices?keyword=%EA%B3%A0%EA%B0%9D&page=1 HTTP/1.1"
    )
    assert recorded["argv"][recorded["argv"].index("-p") + 1] == "keyword"
    assert "serialized request target differs" not in output.content


def test_short_standalone_bearer_token_is_scrubbed_but_short_cookie_values_are_not():
    for token in ("tk5x", "abc1234"):
        arguments = dict(ARGS, headers={
            "Authorization": f"Bearer {token}", "Cookie": "remember=true; sid=s3ss10n-c00kie",
        })
        secrets = _sensitive_values(arguments)
        assert _redact_text(f"echo {token}; remember=true", secrets) == (
            "echo [masked]; remember=true"
        )
        traffic = f"Authorization: Bearer {token}\nCookie: remember=true\n"
        found = _artifact_secrets(None, traffic)
        assert token in found and "true" not in found


def test_masked_reference_without_its_source_worker_binds_no_context():
    """A cross-worker masked record must name the worker its context_ref was issued under; no
    other run (such as the scanning worker's or the parent run) is substituted."""
    from base_harness.redaction import projected_arguments
    from base_harness.tools.transactions import REFERENCE_KEY

    record = baseline_record(auth_context_id="[masked]")
    # The reference the old fallback would have accepted: issued under the scanning run.
    record["request"]["context_ref"] = projected_arguments(
        {"auth_context_id": "ctx"}, "run"
    )["context_ref"]
    record[REFERENCE_KEY] = {"kind": "read_only_reference", "source_intent_id": "i"}

    class ReferenceOnlyStore:
        def get(self, run_id, transaction_id):
            return None

        def resolve_reference(self, worker_run_id, transaction_id, source_worker_run_id=None):
            return record, ""

        def cookie_run_id(self, worker_run_id):
            return "run"

    with pytest.raises(ValueError, match="sent with an auth context"):
        _resolve_request(
            ReferenceOnlyStore(), dict(BASELINE_CALL, auth_context_id="ctx"),
            ToolContext("run", "scan"),
        )
    # Paired allow: with its source worker named, the same reference binds.
    record[REFERENCE_KEY]["source_worker_run_id"] = "w-src"
    record["request"]["context_ref"] = projected_arguments(
        {"auth_context_id": "ctx"}, "w-src"
    )["context_ref"]
    resolved = _resolve_request(
        ReferenceOnlyStore(), dict(BASELINE_CALL, auth_context_id="ctx"),
        ToolContext("run", "scan"),
    )
    assert resolved["auth_context_id"] == "ctx"



# --------------------------------------------------------------------------- unusable baselines


@pytest.mark.parametrize("status", [400, 404, 403, 500])
def test_recorded_baseline_with_an_error_status_is_refused_before_anything_is_sent(
    tmp_path, monkeypatch, status
):
    record = baseline_record()
    record["response"]["status"] = status
    store = TransactionStore()
    store.add("run", record)
    with pytest.raises(ValueError, match=f"answered with HTTP {status}.*nothing was sent"):
        _resolve_request(store, dict(BASELINE_CALL), ToolContext("run", "scan"))
    call, scans = baseline_kit(tmp_path, monkeypatch, record=record)
    result = call("scan", dict(BASELINE_CALL))
    assert result.status is not ToolStatus.OK and f"HTTP {status}" in result.content
    assert scans == []


@pytest.mark.parametrize("status", [200, 201, 302])
def test_recorded_baseline_answered_normally_still_resolves(status):
    record = baseline_record()
    record["response"]["status"] = status
    store = TransactionStore()
    store.add("run", record)
    assert _resolve_request(store, dict(BASELINE_CALL), ToolContext("run", "scan"))["url"] == (
        BASELINE_URL
    )


def _scan(tmp_path, records, *, return_code=0, report=None, arguments=None):
    if report is None:
        report = {
            "success": True,
            "error": ["all tested parameters do not appear to be injectable"],
            "meta": {"sqlmap_version": "fake/1"},
        }
    return _finding(arguments or ARGS, _ScanResult(
        report=report, console="", har=None, request_count=len(records),
        return_code=return_code, timed_out=False, budget_exceeded=False, scope_violation="",
        transport_mismatch=False, techniques=[], version="fake/1", directory=tmp_path,
    ), records)


def _rec(transaction_id, status, text="x"):
    return {
        "transaction_id": transaction_id, "producer_call_id": "scan",
        "response": {"status": status, "body": {"text": text, "truncated": False}},
        "execution": {"error": None},
    }


def test_sqlmap_stopping_on_a_failing_live_baseline_is_named_as_such(tmp_path):
    finding = _scan(tmp_path, [_rec("scan", 404, '{"code":"NOT_FOUND"}')], return_code=1,
                    report=None)
    assert (finding.verdict, finding.reason_code) == (
        Verdict.REVIEW, "SQLMAP_BASELINE_NOT_USABLE")
    assert "HTTP 404" in finding.rationale and "no injection test ran" in finding.rationale
    assert finding.missing_evidence and finding.next_checks
    # Paired: the same exit on a baseline that answered normally is an execution failure.
    failed = _scan(tmp_path, [_rec("scan", 200)], return_code=1, report=None)
    assert failed.reason_code == "SQLMAP_EXECUTION_FAILED"


# --------------------------------------------------------------------------- SQL error 4xx hint


SQL_ERROR = '{"code":"SQL_QUERY_FAILED","message":"fail"}'


@pytest.mark.parametrize(("level", "hint"), [(1, "level=3"), (2, "level=3"), (3, "by hand")])
def test_sql_error_4xx_downgrade_names_the_next_step(tmp_path, level, hint):
    arguments = {**ARGS, "level": level}
    finding = _scan(
        tmp_path, [_rec("scan", 200, '{"items":[1]}'), _rec("scan.http.0002", 400, SQL_ERROR)],
        arguments=arguments,
    )
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "SQLMAP_INCONCLUSIVE")
    (step,) = [check for check in finding.next_checks if "SQL error-coded 4xx" in check]
    assert hint in step and "identifier" in step
    assert ("max_requests of 200 or more" in step) is (level < 3)
    assert "without a true/false differential" in finding.rationale
    # Paired: a plain 400 without a SQL error indicator adds no such step.
    plain = _scan(
        tmp_path, [_rec("scan", 200, '{"items":[1]}'), _rec("scan.http.0002", 400, "bad")],
        arguments=arguments,
    )
    assert not any("SQL error-coded" in check for check in plain.next_checks)


# --------------------------------------------------------------------------- benign control


def test_probe_refusal_shared_by_the_benign_control_is_input_rejection_not_a_pass(tmp_path):
    records = [_rec("scan", 200, '{"items":[1]}'), _rec("scan.http.0002", 403, ""),
               _rec("scan.http.0003", 403, ""), _rec("scan.control", 403, "")]
    finding = _scan(tmp_path, records)
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "SQLMAP_INCONCLUSIVE")
    assert "does not tell the attack input from a benign one" in finding.rationale
    assert "ban" in finding.rationale and "not a WAF block" not in finding.rationale
    assert "attack block" not in finding.rationale
    assert any("original request again" in check for check in finding.next_checks)
    # Both sides of the comparison are cited: a refused probe and the control.
    cited = [ref.call_id for ref in finding.evidence]
    assert "scan.http.0002" in cited and "scan.control" in cited


@pytest.mark.parametrize(
    ("probe", "control"),
    [
        ((403, ""), (200, '{"items":[]}')),  # only the attack was refused
        ((403, '{"code":"WAF_BLOCKED"}'), (403, '{"code":"WAF_BLOCKED"}')),  # names a WAF
        ((403, "blocked"), (403, "")),  # another refusal page
        ((429, ""), (429, "")),  # rate limiting is never about the input
    ],
)
def test_probe_refusal_without_a_matching_benign_control_stays_blocked(tmp_path, probe, control):
    records = [_rec("scan", 200, '{"items":[1]}'), _rec("scan.http.0002", *probe),
               _rec("scan.control", *control)]
    finding = _scan(tmp_path, records)
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "SQLMAP_INCONCLUSIVE")
    assert "does not tell the attack input" not in finding.rationale
    assert f"scanner probes received HTTP {probe[0]}" in finding.rationale
    cited = [ref.call_id for ref in finding.evidence]
    if probe[0] in (403, 406):
        assert "scan.http.0002" in cited and "scan.control" in cited


def test_an_accepted_benign_control_never_turns_a_clean_scan_into_review(tmp_path):
    records = [_rec("scan", 200, '{"items":[1]}'), _rec("scan.http.0002", 200),
               _rec("scan.control", 200)]
    assert _scan(tmp_path, records).verdict is Verdict.PASS


class _Upstream:
    """A loopback target: the recorded value is answered, any other form per `answer`."""

    def __init__(self, answer):
        import http.server
        import threading
        from urllib.parse import parse_qs

        self.values: list[str] = []
        self.paths: list[str] = []
        self.headers: list[dict[str, str]] = []
        upstream = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                value = parse_qs(urlsplit(self.path).query).get("id", [""])[0]
                upstream.values.append(value)
                upstream.paths.append(urlsplit(self.path).path)
                upstream.headers.append({k.lower(): v for k, v in self.headers.items()})
                status, body = (200, b'{"items":[1]}') if value == "1" else answer(value)
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def refusing_scanner(path: Path, payloads: list[str]) -> Path:
    """A sqlmap stand-in: sends the baseline and each payload through the gateway and writes
    a HAR of what it really received, then reports a clean negative."""
    script = path / "refusing_sqlmap.py"
    script.write_text(r"""
import http.client, json, sys
from urllib.parse import quote
def option(prefix):
    return next(value.split("=", 1)[1] for value in sys.argv if value.startswith(prefix))
request = open(sys.argv[sys.argv.index("-r") + 1]).read()
authority = next(line.split(":", 1)[1].strip()
                 for line in request.splitlines() if line.lower().startswith("host:"))
host, port = authority.rsplit(":", 1)
entries = []
for value in ["1"] + __PAYLOADS__:
    target = "/items?id=" + quote(value, safe="")
    connection = http.client.HTTPConnection(host, int(port))
    connection.request("GET", target)
    response = connection.getresponse()
    body = response.read().decode()
    connection.close()
    entries.append({
        "startedDateTime": "2026-01-01T00:00:00Z", "time": 1,
        "request": {"method": "GET", "url": "http://" + authority + target,
                    "httpVersion": "HTTP/1.1", "headers": []},
        "response": {"status": response.status, "statusText": response.reason,
                     "httpVersion": "HTTP/1.1", "headers": [], "content": {"text": body}},
    })
json.dump({"log": {"entries": entries}}, open(option("--har="), "w"))
json.dump({"success": True, "meta": {"sqlmap_version": "fake/1"},
           "error": ["all tested parameters do not appear to be injectable"], "data": []},
          open(option("--report-json="), "w"))
open(sys.argv[sys.argv.index("-t") + 1], "w").close()
""".replace("__PAYLOADS__", repr(payloads)))
    return script


PAYLOADS = ["1) AND 1=1 AND (2=2", "1 AND 3=4"]


@pytest.mark.parametrize(
    ("answer", "rejected"),
    [
        (lambda value: (403, b""), True),  # every non-integer form is refused the same way
        (lambda value: (403, b'{"code":"WAF_BLOCKED"}') if " " in value
         else (200, b'{"items":[]}'), False),  # only attack-shaped input is refused
    ],
)
def test_scan_sends_one_benign_control_through_the_gateway(tmp_path, answer, rejected):
    upstream = _Upstream(answer)
    try:
        store = TransactionStore()
        tool = sqlmap_scan_tool(
            store, executable=refusing_scanner(tmp_path, PAYLOADS),
            artifact_root=tmp_path / "artifacts",
        )
        arguments = {"url": upstream.url + "/items?id=1", "method": "GET", "parameter": "id",
                     "technique": "boolean", "max_requests": 10}
        output = tool.handler(arguments, ToolContext("run", "scan", timeout_s=10))
    finally:
        upstream.close()
    finding = output.findings[0]
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "SQLMAP_INCONCLUSIVE")
    assert upstream.values == ["1", *PAYLOADS, "bhctl7319"]
    control = store.get("run", "scan.control")
    assert control["request"]["url"].endswith("/items?id=bhctl7319")
    assert control["response"]["status"] == (403 if rejected else 200)
    assert json.loads(output.content)["requests"] == len(PAYLOADS) + 2
    assert ("does not tell the attack input" in finding.rationale) is rejected
    assert ("the benign control got HTTP 200, a different status" in finding.rationale) is (
        not rejected)
    har = json.loads((tmp_path / "artifacts/run/scan/traffic.har").read_text())
    assert har["log"]["entries"][-1]["comment"] == "base-harness benign control"


def test_no_benign_control_without_budget_or_refusal(tmp_path):
    for answer, limit in (
        (lambda value: (403, b""), len(PAYLOADS) + 1),  # the budget is spent
        (lambda value: (200, b'{"items":[]}'), 10),  # nothing was refused
    ):
        upstream = _Upstream(answer)
        try:
            store = TransactionStore()
            directory = tmp_path / f"limit-{limit}"
            directory.mkdir()
            tool = sqlmap_scan_tool(
                store, executable=refusing_scanner(directory, PAYLOADS),
                artifact_root=directory / "artifacts",
            )
            output = tool.handler(
                {"url": upstream.url + "/items?id=1", "method": "GET", "parameter": "id",
                 "technique": "boolean", "max_requests": limit},
                ToolContext("run", "scan", timeout_s=10),
            )
        finally:
            upstream.close()
        assert "bhctl7319" not in upstream.values
        assert store.get("run", "scan.control") is None
        assert output.findings[0].reason_code != "SCAN_REQUEST_BUDGET_EXCEEDED"



# --------------------------------------------------------------------------- review fixes


@pytest.mark.parametrize("body", ["", '{"code":"WAF_BLOCKED"}', "Not Acceptable"])
def test_a_406_probe_never_makes_a_pass(tmp_path, body):
    base = _rec("scan", 200, '{"items":[1]}')
    for control in ((), (_rec("scan.control", 200, '{"items":[1]}'),),
                    (_rec("scan.control", 406, body),)):
        finding = _scan(tmp_path, [base, _rec("scan.http.0002", 406, body), *control])
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "SQLMAP_INCONCLUSIVE"), (body, control)
    # Paired: the same scan whose probe was answered is a scoped PASS.
    clean = _scan(tmp_path, [base, _rec("scan.http.0002", 200, '{"items":[]}')])
    assert clean.verdict is Verdict.PASS
    # A 406 baseline is a blocked baseline too.
    assert _scan(tmp_path, [_rec("scan", 406)]).verdict is Verdict.REVIEW


def test_finding_target_never_carries_a_sensitive_query_value(tmp_path):
    url = "http://127.0.0.1:9/api?id=1&access_token=abc%2Fsecret99&sessionId=s3ss10nvalue&q=books"
    finding = _scan(tmp_path, [_rec("scan", 200, '{"items":[1]}'), _rec("scan.http.0002", 200)],
                    arguments={**ARGS, "url": url, "method": "GET", "body": "", "parameter": "id",
                               "headers": {}})
    assert "abc" not in finding.target and "secret99" not in finding.target
    assert "s3ss10nvalue" not in finding.target
    assert finding.target == (
        "http://127.0.0.1:9/api?id=1&access_token=[masked]&sessionId=[masked]&q=books")


def _write_har(directory, statuses):
    har = directory / "raw.har"
    har.write_text(json.dumps({"log": {"entries": [
        {"request": {"url": "x"}, "response": {"status": status, "content": {"text": ""}}}
        for status in statuses
    ]}}))
    report = directory / "report.json"
    report.write_text(json.dumps({"success": True, "data": []}))
    return har, report


class _StubGateway:
    """The gateway attributes the control reads; requests go straight to the upstream."""

    def __init__(self, upstream, count):
        self.authority = upstream.url.split("//", 1)[1]
        self.request_count = count
        self.budget_exceeded = False
        self.scope_violation = ""


@pytest.mark.parametrize(
    ("headers", "sent"),
    [({}, True), ({"Cookie": "sid=abcdefgh123"}, False),
     ({"Authorization": "Bearer abcdefgh"}, False), ({"X-Auth-Token": "tok-1234567"}, False),
     # An opaque header may authenticate too; only the plain request headers go along.
     ({"X-Tenant": "opaque-credential-9"}, False), ({"Accept": "application/json"}, True),
     # Applications may trust these as a credential (CSRF or same-origin checks).
     ({"Origin": "http://app.invalid"}, False), ({"Referer": "http://app.invalid/a"}, False),
     ({"X-Requested-With": "XMLHttpRequest"}, False),
     ({"User-Agent": "ua/1", "Accept-Language": "en"}, True)],
)
def test_path_segment_control_never_carries_credentials_to_a_changed_path(
    tmp_path, headers, sent
):
    import time as clock

    from base_harness.tools.builtin.sqli.sqlmap import _send_benign_control

    upstream = _Upstream(lambda value: (403, b""))
    try:
        har, report = _write_har(tmp_path, [200, 403])
        arguments = {"url": upstream.url + "/items/1", "method": "GET", "path_segment_index": 1,
                     "headers": headers, "technique": "boolean", "max_requests": 10}
        _send_benign_control(arguments, _StubGateway(upstream, 2), 10, har, report,
                             deadline=clock.monotonic() + 10)
    finally:
        upstream.close()
    assert (upstream.paths == ["/items/bhctl7319"]) is sent
    assert len(json.loads(har.read_text())["log"]["entries"]) == (3 if sent else 2)


@pytest.mark.parametrize(("left", "sent"), [(0.2, False), (10.0, True)])
def test_control_respects_the_remaining_scan_deadline(tmp_path, left, sent):
    import time as clock

    from base_harness.tools.builtin.sqli.sqlmap import _send_benign_control

    upstream = _Upstream(lambda value: (403, b""))
    try:
        har, report = _write_har(tmp_path, [200, 403])
        arguments = {"url": upstream.url + "/items?id=1", "method": "GET", "parameter": "id",
                     "headers": {}, "technique": "boolean", "max_requests": 10}
        _send_benign_control(arguments, _StubGateway(upstream, 2), 10, har, report,
                             deadline=clock.monotonic() + left)
    finally:
        upstream.close()
    assert (upstream.values == ["bhctl7319"]) is sent


@pytest.mark.parametrize("invalidate", [False, True])
def test_control_uses_the_auth_context_only_while_it_is_usable_and_masks_it(
    tmp_path, invalidate
):
    token = "ctx-token-0123456789"
    auth = AuthContextStore()
    holder = {}

    def answer(value):
        if invalidate:
            auth.invalidate("ctx")  # the context ends during the scan
        return 403, b""

    upstream = _Upstream(answer)
    holder["url"] = upstream.url
    auth.register("ctx", operator_static=True, origin=upstream.url,
                  headers={"X-Auth-Token": token})
    try:
        store = TransactionStore()
        tool = sqlmap_scan_tool(
            store, executable=refusing_scanner(tmp_path, PAYLOADS),
            artifact_root=tmp_path / "artifacts", auth_store=auth,
        )
        output = tool.handler(
            {"url": upstream.url + "/items?id=1", "method": "GET", "parameter": "id",
             "technique": "boolean", "max_requests": 10, "auth_context_id": "ctx"},
            ToolContext("run", "scan", timeout_s=10),
        )
    finally:
        upstream.close()
    assert ("bhctl7319" in upstream.values) is not invalidate
    control = store.get("run", "scan.control")
    assert (control is None) is invalidate
    if not invalidate:
        # The live context went to the target, and nothing durable holds its value.
        assert upstream.headers[-1]["x-auth-token"] == token
        sent = {h["name"].lower(): h["value"] for h in control["request"]["headers"]}
        assert sent["x-auth-token"] == "[masked]"
    for path in (tmp_path / "artifacts").rglob("*"):
        if path.is_file():
            assert token not in path.read_text(errors="replace"), path
    assert token not in json.dumps(to_jsonable(output.findings[0]))


def test_budget_exceeded_names_a_larger_request_budget(tmp_path):
    finding = _finding(ARGS, _ScanResult(
        report=None, console="", har=None, request_count=10, return_code=0,
        timed_out=False, budget_exceeded=True, scope_violation="",
        transport_mismatch=False, techniques=[], version="fake/1", directory=tmp_path,
    ), [_rec("scan", 200)])
    assert finding.reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    assert any("max_requests" in step and "200" in step for step in finding.next_checks)


@pytest.mark.parametrize(
    ("overrides", "allowed", "cap", "narrowing"),
    [
        ({}, 199, 600, None),
        ({"technique": "auto", "level": 3}, 300, 600, None),
        ({}, 600, 600, ["dbms"]),
        ({"technique": "auto", "level": 3, "risk": 2, "dbms": "mysql"}, 600, 600,
         ["instead of auto", "lower level than 3", "risk 1"]),
    ],
)
def test_budget_exceeded_next_check_tells_under_cap_from_at_cap(
    tmp_path, overrides, allowed, cap, narrowing
):
    finding = _finding(dict(ARGS, **overrides), _ScanResult(
        report=None, console="", har=None, request_count=allowed, return_code=0,
        timed_out=False, budget_exceeded=True, scope_violation="",
        transport_mismatch=False, techniques=[], version="fake/1", directory=tmp_path,
    ), [_rec("scan", 200)], request_limit=allowed, request_cap=cap)
    assert finding.reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    (step,) = finding.next_checks
    if narrowing is None:
        # Under the cap a larger budget may finish the scan; omitting it gives the whole cap.
        assert f"up to the job's cap of {cap} (this scan allowed {allowed})" in step
        assert "omit max_requests" in step and "do not ask" not in step
    else:
        # At the cap a larger budget does not exist: narrow technique or level instead.
        assert f"full request cap ({cap})" in step and "do not ask for one" in step
        assert "Repeat with a larger" not in step
        assert all(hint in step for hint in narrowing), step
        assert ("instead of auto" in step) is ("instead of auto" in narrowing)


def test_baseline_not_usable_only_when_nothing_but_the_baseline_was_recorded(tmp_path):
    lone = _scan(tmp_path, [_rec("scan", 500)], return_code=1, report=None)
    assert lone.reason_code == "SQLMAP_BASELINE_NOT_USABLE"
    probed = _scan(tmp_path, [_rec("scan", 500), _rec("scan.http.0002", 500)],
                   return_code=1, report=None)
    assert probed.reason_code == "SQLMAP_EXECUTION_FAILED"
    assert "no injection test" not in probed.rationale


def test_recorded_baseline_refusal_names_what_a_scan_needs():
    record = baseline_record()
    record["response"]["status"] = 500
    store = TransactionStore()
    store.add("run", record)
    with pytest.raises(ValueError, match=r"2xx or 3xx") as caught:
        _resolve_request(store, dict(BASELINE_CALL), ToolContext("run", "scan"))
    assert "stops on a not-found" in str(caught.value)



# --------------------------------------------------------------------------- round 2 residuals


def test_finding_target_masks_values_of_the_injected_auth_context(tmp_path):
    secret = "ctx-shared-value-4242"
    auth = AuthContextStore()
    upstream = _Upstream(lambda value: (200, b'{"items":[]}'))
    auth.register("ctx", operator_static=True, origin=upstream.url,
                  headers={"X-Api-Token": secret})
    try:
        tool = sqlmap_scan_tool(
            TransactionStore(), executable=refusing_scanner(tmp_path, PAYLOADS),
            artifact_root=tmp_path / "artifacts", auth_store=auth,
        )
        output = tool.handler(
            {"url": upstream.url + f"/items?id=1&ref={secret}", "method": "GET",
             "parameter": "id", "technique": "boolean", "max_requests": 10,
             "auth_context_id": "ctx"},
            ToolContext("run", "scan", timeout_s=10),
        )
    finally:
        upstream.close()
    target = output.findings[0].target
    assert secret not in target and target.endswith("/items?id=1&ref=[masked]")


def test_control_entry_masks_every_header_but_the_plain_ones(tmp_path):
    import time as clock

    from base_harness.tools.builtin.sqli.sqlmap import _send_benign_control

    upstream = _Upstream(lambda value: (403, b""))
    try:
        har, report = _write_har(tmp_path, [200, 403])
        arguments = {"url": upstream.url + "/items?id=1", "method": "GET", "parameter": "id",
                     "headers": {"X-Tenant": "opaque-credential-9", "Accept": "text/plain"},
                     "technique": "boolean", "max_requests": 10}
        _send_benign_control(arguments, _StubGateway(upstream, 2), 10, har, report,
                             deadline=clock.monotonic() + 10)
    finally:
        upstream.close()
    # Sent as scanned (same path), persisted without the opaque value.
    assert upstream.headers[-1]["x-tenant"] == "opaque-credential-9"
    entry = json.loads(har.read_text())["log"]["entries"][-1]
    sent = {h["name"]: h["value"] for h in entry["request"]["headers"]}
    assert sent == {"X-Tenant": "[masked]", "Accept": "text/plain"}
    assert "opaque-credential-9" not in har.read_text()


@pytest.mark.parametrize("cause", ["deadline", "invalidated"])
def test_control_rechecks_deadline_and_auth_right_before_sending(tmp_path, monkeypatch, cause):
    import time as clock

    import base_harness.tools.builtin.sqli.sqlmap as module

    prepared = []
    original = module._control_arguments

    def slow_preparation(arguments):
        clock.sleep(0.4 if cause == "deadline" else 0)
        prepared.append(True)
        return original(arguments)

    def allowed():
        assert prepared, "auth must be checked after the control was prepared"
        return cause != "invalidated"

    monkeypatch.setattr(module, "_control_arguments", slow_preparation)
    upstream = _Upstream(lambda value: (403, b""))
    try:
        har, report = _write_har(tmp_path, [200, 403])
        arguments = {"url": upstream.url + "/items?id=1", "method": "GET", "parameter": "id",
                     "headers": {}, "technique": "boolean", "max_requests": 10}
        # 1.2 s left before preparing (enough), under 1 s after the slow preparation.
        module._send_benign_control(
            arguments, _StubGateway(upstream, 2), 10, har, report,
            deadline=clock.monotonic() + (1.2 if cause == "deadline" else 10),
            allowed=allowed,
        )
        assert upstream.values == []
        # Paired: time and a usable context left, the control goes out.
        module._send_benign_control(
            arguments, _StubGateway(upstream, 2), 10, har, report,
            deadline=clock.monotonic() + 10, allowed=lambda: True,
        )
    finally:
        upstream.close()
    assert upstream.values == ["bhctl7319"]


@pytest.mark.parametrize(
    ("content", "incomplete"),
    [
        ({"size": 2, "text": "ok"}, False),
        ({"text": "ok"}, False),
        ({"size": 9, "text": "ok"}, True),  # the HAR text is shorter than the body was
        ({"size": 3, "encoding": "base64", "text": "AAEC"}, False),
        ({"size": 3, "encoding": "base64", "text": "not base64!"}, True),
        ({"size": 0, "text": "", "truncated": True}, True),
    ],
)
def test_incomplete_har_bodies_stay_incomplete_through_import(tmp_path, content, incomplete):
    from base_harness.tools.builtin.sqli.sqlmap import _import_har, _mark_incomplete_bodies

    har = tmp_path / "raw.har"
    entries = [{"request": {"method": "GET", "url": "http://127.0.0.1:9/a?id=1"},
                "response": {"status": 200, "content": content}}]
    har.write_text(json.dumps({"log": {"entries": entries}}))
    _mark_incomplete_bodies(har)
    marked = json.loads(har.read_text())
    # Masking afterwards may shorten the text; the marker set before it stays.
    if content.get("encoding") != "base64":
        marked["log"]["entries"][0]["response"]["content"]["text"] = "[masked]"
    (record,) = _import_har(marked, TransactionStore(), ToolContext("run", "scan"), [])
    assert record["response"]["body"]["truncated"] is incomplete
    finding = _scan(tmp_path, [record])
    assert (finding.reason_code == "SQLMAP_HTTP_EVIDENCE_INCOMPLETE") is incomplete


def test_block_wording_states_only_what_was_observed(tmp_path):
    base = _rec("scan", 200, '{"items":[1]}')
    waf = '{"code":"WAF_BLOCKED"}'
    no_control = _scan(tmp_path, [base, _rec("scan.http.0002", 403, waf)])
    assert "names a WAF" in no_control.rationale
    assert "benign" not in no_control.rationale and "attack block" not in no_control.rationale
    plain = _scan(tmp_path, [base, _rec("scan.http.0002", 403, "")])
    assert "benign" not in plain.rationale and "WAF" not in plain.rationale
    same = _scan(tmp_path, [base, _rec("scan.http.0002", 403, waf), _rec("scan.control", 403, waf)])
    assert "the benign control got HTTP 403, the same refusal" in same.rationale
    other = _scan(tmp_path, [base, _rec("scan.http.0002", 403, ""), _rec("scan.control", 403, "x")])
    assert "the same status with a different body" in other.rationale
    accepted = _scan(tmp_path, [base, _rec("scan.http.0002", 403, ""), _rec("scan.control", 200)])
    assert "the benign control got HTTP 200, a different status" in accepted.rationale



# --------------------------------------------------------------------------- round 3 residuals


def test_finding_target_masks_an_opaque_injected_header_value(tmp_path):
    opaque = "tenant-77aa91"
    auth = AuthContextStore()
    upstream = _Upstream(lambda value: (200, b'{"items":[]}'))
    auth.register("ctx", operator_static=True, origin=upstream.url, headers={"X-Tenant": opaque})
    try:
        tool = sqlmap_scan_tool(
            TransactionStore(), executable=refusing_scanner(tmp_path, PAYLOADS),
            artifact_root=tmp_path / "artifacts", auth_store=auth,
        )
        output = tool.handler(
            {"url": upstream.url + f"/items?id=1&tenant={opaque}&q=books", "method": "GET",
             "parameter": "id", "technique": "boolean", "max_requests": 10,
             "auth_context_id": "ctx"},
            ToolContext("run", "scan", timeout_s=10),
        )
    finally:
        upstream.close()
    target = output.findings[0].target
    assert opaque not in target
    assert target.endswith("/items?id=1&tenant=[masked]&q=books")


@pytest.mark.parametrize("name", ["Origin", "Referer", "X-Requested-With"])
def test_control_har_masks_origin_referer_and_requested_with(tmp_path, name):
    import time as clock

    from base_harness.tools.builtin.sqli.sqlmap import _send_benign_control

    upstream = _Upstream(lambda value: (403, b""))
    try:
        har, report = _write_har(tmp_path, [200, 403])
        arguments = {"url": upstream.url + "/items?id=1", "method": "GET", "parameter": "id",
                     "headers": {name: "trusted-value-1", "Accept": "text/plain"},
                     "technique": "boolean", "max_requests": 10}
        _send_benign_control(arguments, _StubGateway(upstream, 2), 10, har, report,
                             deadline=clock.monotonic() + 10)
    finally:
        upstream.close()
    entry = json.loads(har.read_text())["log"]["entries"][-1]
    assert {h["name"]: h["value"] for h in entry["request"]["headers"]} == {
        name: "[masked]", "Accept": "text/plain"}


@pytest.mark.parametrize(
    ("entry_response", "incomplete"),
    [(None, True), ({}, True), ("missing", True),
     ({"status": 200, "content": {"size": 2, "text": "ok"}}, False)],
)
def test_har_entry_without_a_response_is_imported_as_incomplete(tmp_path, entry_response,
                                                                incomplete):
    from base_harness.tools.builtin.sqli.sqlmap import _import_har

    entry = {"request": {"method": "GET", "url": "http://127.0.0.1:9/a?id=1"}}
    if entry_response != "missing":
        entry["response"] = entry_response
    (record,) = _import_har({"log": {"entries": [entry]}}, TransactionStore(),
                            ToolContext("run", "scan"), [])
    assert record["response"]["body"]["truncated"] is incomplete



def test_artifact_secrets_skip_entries_without_a_response():
    from base_harness.tools.builtin.sqli.sqlmap import _artifact_secrets

    har = {"log": {"entries": [
        {"request": {"headers": [{"name": "Authorization", "value": "Bearer tok-123456"}]},
         "response": None},
        {"request": None},
        {"request": {"headers": []},
         "response": {"headers": [{"name": "Set-Cookie", "value": "sid=abc987; Path=/"}]}},
    ]}}
    found = _artifact_secrets(har, "")
    assert "tok-123456" in found and "abc987" in found
