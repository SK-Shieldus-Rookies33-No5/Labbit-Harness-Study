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
    _finding,
    _GatewayState,
    _resolve_request,
    _ScanResult,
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
    "/api/users/5'%20UNION%20ALL%20SELECT%20NULL,NULL/orders",
    "/api/users/-7431/orders?sort=asc",
    "/api/users/5%25/orders",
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
    "/api/../api/users/5/orders",
    "http://127.0.0.1:9/api/users/5/orders",
    "//other.example/api/users/5/orders",
])
def test_path_segment_gateway_blocks_everything_outside_the_tested_segment(target):
    state = path_gateway()
    assert not state.admit("GET", target)
    assert state.scope_violation and state.request_count == 0
    # The gateway is not simply closed: the baseline request is still admitted.
    assert state.admit("GET", "/api/users/5/orders")


def test_path_segment_gateway_requires_the_same_method():
    state = path_gateway("GET")
    assert not state.admit("POST", "/api/users/5/orders")
    assert state.scope_violation == "blocked gateway request POST /api/users/5/orders"
    assert path_gateway("POST").admit("POST", "/api/users/5/orders")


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
            tmp_path, targets=("/api/users/5%27/orders", "/api/users/../orders"),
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
    for name in ("Authorization", "Host", "X-Absent"):
        with pytest.raises(ValueError, match="exactly once"):
            _validate_arguments(dict(args, parameter=name), parts)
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


# --------------------------------------------------------------------------- baseline_call_id

BASELINE_URL = "http://127.0.0.1:9/api/items?id=7&view=full"


def baseline_record(call_id: str = "base", *, method: str = "POST", url: str = BASELINE_URL,
                    body: str = '{"name": "kim", "note": "n"}') -> dict:
    return {
        "schema_version": "1",
        "transaction_id": call_id,
        "run_id": "run",
        "request": {
            "method": method,
            "url": url,
            "headers": [
                {"name": "Content-Type", "value": "application/json"},
                {"name": "Accept", "value": "application/json"},
                {"name": "Authorization", "value": "Bearer recorded-secret"},
                {"name": "Cookie", "value": "sid=recorded-cookie"},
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


BASELINE_CALL = {
    "baseline_call_id": "base", "parameter": "name", "technique": "auto", "max_requests": 10,
}


def baseline_kit(tmp_path, monkeypatch, *approvals: Approval, auth: AuthContextStore | None = None):
    import base_harness.tools.builtin.sqli.sqlmap as module

    scans: list[dict] = []

    class Captured(Exception):
        pass

    def capture(arguments, *_args, **_kwargs):
        scans.append(dict(arguments))
        raise Captured

    monkeypatch.setattr(module, "_run_scan", capture)
    store = TransactionStore()
    store.add("run", baseline_record())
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
    auth.register("ctx", origin="http://127.0.0.1:9",
                  headers={"Authorization": "Bearer injected-token"})
    call, scans = baseline_kit(
        tmp_path, monkeypatch,
        Approval("A-1", "sqlmap_sqli_scan", "POST", "http://127.0.0.1:9/api/items"),
        auth=auth,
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
