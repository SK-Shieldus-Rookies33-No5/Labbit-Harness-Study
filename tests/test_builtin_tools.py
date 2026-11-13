"""기본 도구를 네트워크 없이 검증한다."""

from pathlib import Path
from typing import Any

import httpx
import pytest

from base_harness.tools import ToolRegistry
from base_harness.tools.builtin import (
    default_tools,
    http_get_tool,
    read_file_tool,
    report_finding_tool,
)
from base_harness.types import ToolContext, ToolOutput, Verdict

CONTEXT = ToolContext("run", "call", frozenset({"http1"}), timeout_s=1.5)


def test_default_tools_register() -> None:
    registry = ToolRegistry()
    registry.register_all(default_tools())
    assert registry.names() == ["http_get", "read_file", "report_finding"]


def test_http_ok() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.headers["x-test"] == "yes"
        assert request.extensions["timeout"]["read"] == CONTEXT.timeout_s
        return httpx.Response(200, text="hello", headers={"x-result": "ok"})

    tool = http_get_tool(transport=httpx.MockTransport(respond))
    output = tool.handler({"url": "https://example.test/a", "headers": {"x-test": "yes"}}, CONTEXT)
    assert isinstance(output, str)
    assert output.startswith("GET https://example.test/a\nHTTP/1.1 200 OK\n")
    assert "x-result: ok" in output
    assert output.endswith("\n\nhello")


def test_http_redirect_not_followed() -> None:
    requests = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(302, headers={"Location": "http://evil.test/"})

    tool = http_get_tool(transport=httpx.MockTransport(respond))
    output = tool.handler({"url": "http://localhost"}, CONTEXT)
    assert isinstance(output, str)
    assert "302" in output
    assert "location: http://evil.test/" in output
    assert len(requests) == 1


def test_http_connection_error() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    output = http_get_tool(transport=httpx.MockTransport(respond)).handler(
        {"url": "http://localhost"}, CONTEXT
    )
    assert isinstance(output, ToolOutput)
    assert output.is_error
    assert "ConnectError" in output.content


def test_http_body_cap() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text="a" * 8012))
    output = http_get_tool(transport=transport).handler({"url": "http://localhost"}, CONTEXT)
    assert isinstance(output, str)
    assert output.endswith("a" * 8000 + "\n[body truncated: 12 chars dropped]")


def test_http_head() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        assert request.method == "HEAD"
        return httpx.Response(200)

    output = http_get_tool(transport=httpx.MockTransport(respond)).handler(
        {"url": "http://localhost", "method": "HEAD"}, CONTEXT
    )
    assert isinstance(output, str)
    assert output.startswith("HEAD ")


def test_read_file(tmp_path: Path) -> None:
    path = tmp_path / "text"
    path.write_bytes(b"hello\xff")
    assert read_file_tool().handler({"path": str(path)}, CONTEXT) == "hello\ufffd"
    assert read_file_tool().handler({"path": str(path), "max_bytes": 3}, CONTEXT) == "hel"


@pytest.mark.parametrize("directory", [False, True])
def test_read_file_error(tmp_path: Path, directory: bool) -> None:
    path = tmp_path if directory else tmp_path / "missing"
    output = read_file_tool().handler({"path": str(path)}, CONTEXT)
    assert isinstance(output, ToolOutput)
    assert output.is_error


def finding_args(verdict: str = "FAIL") -> dict[str, Any]:
    return {
        "check": "headers",
        "verdict": verdict,
        "title": "Missing header",
        "target": "http://localhost",
        "rationale": "not present",
    }


def test_report_finding_ok() -> None:
    arguments = finding_args()
    arguments.update(evidence=[{"call_id": "http1", "note": "response"}], remediation="add header")
    output = report_finding_tool().handler(arguments, CONTEXT)
    assert isinstance(output, ToolOutput)
    assert not output.is_error
    assert len(output.findings) == 1
    finding = output.findings[0]
    assert finding.verdict is Verdict.FAIL
    assert finding.evidence[0].call_id == "http1"
    assert finding.evidence[0].note == "response"
    assert finding.remediation == "add header"
    assert "finding recorded" in output.content


def test_report_unknown_evidence() -> None:
    arguments = finding_args()
    arguments["evidence"] = [{"call_id": "unknown"}]
    output = report_finding_tool().handler(arguments, CONTEXT)
    assert isinstance(output, ToolOutput)
    assert output.is_error
    assert "unknown" in output.content
    assert not output.findings


@pytest.mark.parametrize("verdict", ["FAIL", "PASS"])
def test_report_requires_evidence(verdict: str) -> None:
    output = report_finding_tool().handler(finding_args(verdict), CONTEXT)
    assert isinstance(output, ToolOutput)
    assert output.is_error
    assert "REVIEW" in output.content


def test_report_review_without_evidence() -> None:
    output = report_finding_tool().handler(finding_args("REVIEW"), CONTEXT)
    assert isinstance(output, ToolOutput)
    assert not output.is_error
    assert output.findings[0].evidence == ()
