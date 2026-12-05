"""범용 sqlmap SQLi 검사 Tool.

OWASP Benchmark 사례, 정답 라벨, 특정 DBMS 오류 문구를 알지 않는다. 승인된 HTTP 요청 하나를
외부 sqlmap 실행기에 전달하고 JSON 판정과 HAR 원문을 공통 Finding/Transaction 계약으로 바꾼다.
시간 기반 기법은 의도적으로 인터페이스에서 제외한다.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import json
import os
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import suppress
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlsplit, urlunsplit

from base_harness.tools.auth import AuthContextStore
from base_harness.tools.transactions import SCHEMA_VERSION, TransactionStore
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict

_TECHNIQUES = {"error": "E", "boolean": "B"}
_SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "x-api-key"}
_MASK = "[masked]"
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_PARAMETER = re.compile(r"^[^,\s=\x00-\x1f\x7f]+$")
_SAFE_COMPONENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SENSITIVE_NAME = re.compile(r"(?:passw(?:or)?d|token|secret|api[_-]?key|session|auth)", re.I)
_CLEANUP_GRACE_S = 5.0


def sqlmap_scan_tool(
    store: TransactionStore,
    *,
    executable: Path,
    artifact_root: Path,
    auth_store: AuthContextStore | None = None,
    max_request_cap: int = 100,
    timeout_s: float = 600,
) -> ToolSpec:
    """승인된 단일 요청을 오류 또는 불리언 기반으로 검사하는 ToolSpec을 만든다."""

    if max_request_cap < 1:
        raise ValueError("max_request_cap must be positive")

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        # The gateway may send traffic even if the HAR is absent or unparsable.
        # Sanitized artifacts cannot attest every raw credential-bearing request.
        store.mark_run_secret_coverage_incomplete(context.run_id)
        scan_arguments = {k: v for k, v in arguments.items() if k != "auth_context_id"}
        if "auth_context_id" in arguments:
            if auth_store is None:
                return ToolOutput("auth context is unavailable", is_error=True)
            scan_arguments["headers"] = auth_store.inject(
                arguments["auth_context_id"], arguments["url"],
                dict(arguments.get("headers", {})),
            )
        _validate_arguments(scan_arguments, urlsplit(arguments["url"]))
        directory = _artifact_directory(artifact_root, context.run_id, context.call_id)
        if directory.exists():
            return ToolOutput(f"artifact directory already exists: {directory}", is_error=True)
        directory.mkdir(parents=True)
        request_limit = min(arguments["max_requests"], max_request_cap)
        result = _run_scan(
            scan_arguments,
            context,
            executable=executable,
            directory=directory,
            request_limit=request_limit,
            scan_timeout_s=timeout_s,
        )
        records = _import_har(result.har, store, context, result.techniques)
        finding = _finding(arguments, result, records)
        summary = {
            "verdict": finding.verdict,
            "reason_code": finding.reason_code,
            "requests": result.request_count,
            "return_code": result.return_code,
            "techniques": result.techniques,
            "artifacts": str(directory),
        }
        return ToolOutput(
            json.dumps(summary, ensure_ascii=False),
            findings=(finding,),
            verifier_artifact_sha256=result.manifest_sha256,
        )

    return ToolSpec(
        name="sqlmap_sqli_scan",
        description=(
            "Run one approved, bounded active SQL injection scan with sqlmap and RECORD exactly "
            "one PASS, FAIL, or REVIEW finding. Supports error-based or boolean-based testing; "
            "time-based testing is unavailable. Stores sanitized HAR/JSON/console artifacts and "
            "imports HTTP exchanges into the common transaction store. Do not call "
            "report_finding after this tool."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "minLength": 1},
                "method": {"type": "string", "enum": ["GET", "POST"]},
                "headers": {
                    "type": "object",
                    "propertyNames": {
                        "type": "string",
                        "pattern": r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$",
                    },
                    "additionalProperties": {
                        "type": "string",
                        "pattern": r"^[^\r\n\u0000]*$",
                    },
                    "default": {},
                },
                "auth_context_id": {"type": "string", "minLength": 1},
                "body": {"type": "string", "default": ""},
                "parameter": {
                    "type": "string",
                    "minLength": 1,
                    "pattern": r"^[^,\s=\u0000-\u001f\u007f]+$",
                },
                "technique": {"type": "string", "enum": sorted(_TECHNIQUES)},
                "level": {"type": "integer", "minimum": 1, "maximum": 3, "default": 1},
                "sensitive_values": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "uniqueItems": True,
                    "default": [],
                    "description": "Additional exact values to mask in durable artifacts.",
                },
                "ca_bundle": {
                    "type": "string",
                    "default": "",
                    "description": "Optional CA bundle for HTTPS targets; system trust is default.",
                },
                "max_requests": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": max_request_cap,
                },
            },
            "required": ["url", "method", "parameter", "technique", "max_requests"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        timeout_s=timeout_s + _CLEANUP_GRACE_S,
        url_params=("url",),
        path_params=("ca_bundle",),
    )


class _ScanResult:
    def __init__(
        self,
        *,
        report: dict[str, Any] | None,
        console: str,
        har: dict[str, Any] | None,
        request_count: int,
        return_code: int,
        timed_out: bool,
        budget_exceeded: bool,
        scope_violation: str,
        transport_mismatch: bool,
        techniques: list[dict[str, Any]],
        version: str,
        directory: Path,
        manifest_sha256: str = "",
    ) -> None:
        self.report = report
        self.console = console
        self.har = har
        self.request_count = request_count
        self.return_code = return_code
        self.timed_out = timed_out
        self.budget_exceeded = budget_exceeded
        self.scope_violation = scope_violation
        self.transport_mismatch = transport_mismatch
        self.techniques = techniques
        self.version = version
        self.directory = directory
        # SHA-256 of the manifest.json bytes as written: the per-call artifact digest.
        self.manifest_sha256 = manifest_sha256


def _run_scan(
    arguments: dict[str, Any],
    context: ToolContext,
    *,
    executable: Path,
    directory: Path,
    request_limit: int,
    scan_timeout_s: float,
) -> _ScanResult:
    parts = urlsplit(arguments["url"])
    _validate_arguments(arguments, parts)
    if not executable.is_file():
        raise FileNotFoundError(f"sqlmap executable not found: {executable}")

    secrets = _sensitive_values(arguments)
    safe_request = {
        **arguments,
        "headers": _mask_headers(arguments.get("headers", {})),
        "request_limit": request_limit,
    }
    _atomic_json(
        directory / "request.json",
        _redact_json(safe_request, secrets),
    )

    with tempfile.TemporaryDirectory(prefix="base-harness-sqlmap-") as temporary:
        temp = Path(temporary)
        request_path = temp / "request.txt"
        raw_report_path = temp / "report.json"
        raw_har_path = temp / "traffic.har"
        raw_traffic_path = temp / "traffic.txt"
        raw_console_path = temp / "console.log"
        started = time.monotonic()
        timed_out = False
        with _BoundedGateway(
            parts, arguments["method"], request_limit, arguments.get("ca_bundle", "")
        ) as gateway:
            raw_request = _raw_request(arguments, authority=gateway.authority)
            _validate_raw_request_scope(raw_request, parts, gateway.authority)
            request_path.write_bytes(raw_request)
            command = [
                sys.executable,
                str(executable),
                "-r",
                str(request_path),
                "-p",
                arguments["parameter"],
                f"--technique={_TECHNIQUES[arguments['technique']]}",
                f"--level={arguments.get('level', 1)}",
                "--risk=1",
                "--batch",
                "--threads=1",
                "--fresh-queries",
                "--skip-waf",
                "--ignore-redirects",
                "--disable-coloring",
                f"--output-dir={temp / 'output'}",
                "-t",
                str(raw_traffic_path),
                f"--har={raw_har_path}",
                f"--report-json={raw_report_path}",
            ]
            with raw_console_path.open("wb") as console_file:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=console_file,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
                while process.poll() is None:
                    if gateway.budget_exceeded or gateway.scope_violation:
                        _stop(process)
                        break
                    if time.monotonic() - started >= scan_timeout_s:
                        timed_out = True
                        _stop(process)
                        break
                    time.sleep(0.05)
                return_code = process.wait(timeout=_CLEANUP_GRACE_S)
            request_count = gateway.request_count
            budget_exceeded = gateway.budget_exceeded
            scope_violation = gateway.scope_violation

        raw_console = _read_text(raw_console_path)
        raw_traffic = _read_text(raw_traffic_path)
        raw_report = _read_json(raw_report_path)
        raw_har = _read_json(raw_har_path)
        secrets.extend(_artifact_secrets(raw_har, raw_traffic))
        console = _redact_text(raw_console, secrets)
        traffic = _redact_traffic(raw_traffic, secrets)
        report = _redact_json(raw_report, secrets) if raw_report is not None else None
        har = (
            _redact_json(_sanitize_har(_canonicalize_har(raw_har, parts)), secrets)
            if raw_har is not None
            else None
        )

        _atomic_text(directory / "console.log", console)
        _atomic_text(directory / "traffic.txt", traffic)
        if report is not None:
            _atomic_json(directory / "report.json", report)
        elif raw_report_path.exists():
            _atomic_text(
                directory / "report.invalid.txt", _redact_text(_read_text(raw_report_path), secrets)
            )
        if har is not None:
            _atomic_json(directory / "traffic.har", har)
        elif raw_har_path.exists():
            _atomic_text(
                directory / "traffic.har.invalid.txt",
                _redact_text(_read_text(raw_har_path), secrets),
            )

    har_entries = (har or {}).get("log", {}).get("entries", [])
    transport_mismatch = not isinstance(har_entries, list) or len(har_entries) != request_count
    techniques = _techniques(report)
    version = str((report or {}).get("meta", {}).get("sqlmap_version", "unknown"))
    manifest = {
        "schema_version": "base-harness-sqlmap-1",
        "run_id": context.run_id,
        "call_id": context.call_id,
        "technique": arguments["technique"],
        "request_limit": request_limit,
        "request_count": request_count,
        "return_code": return_code,
        "timed_out": timed_out,
        "budget_exceeded": budget_exceeded,
        "scope_violation": scope_violation,
        "transport_mismatch": transport_mismatch,
        "sqlmap_version": version,
        "techniques": techniques,
        "files": [p.name for p in directory.iterdir() if p.is_file()],
    }
    _atomic_json(directory / "manifest.json", manifest)
    manifest_sha256 = hashlib.sha256((directory / "manifest.json").read_bytes()).hexdigest()
    return _ScanResult(
        report=report,
        console=console,
        har=har,
        request_count=request_count,
        return_code=return_code,
        timed_out=timed_out,
        budget_exceeded=budget_exceeded,
        scope_violation=scope_violation,
        transport_mismatch=transport_mismatch,
        techniques=techniques,
        version=version,
        directory=directory,
        manifest_sha256=manifest_sha256,
    )


def _stop(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            process.kill()
        process.wait(timeout=2)


class _GatewayState:
    def __init__(self, parts: Any, method: str, limit: int, ca_bundle: str) -> None:
        self.parts = parts
        self.method = method
        self.limit = limit
        self.ca_bundle = ca_bundle
        self._request_count = 0
        self._lock = threading.Lock()
        self.budget_exceeded = False
        self.scope_violation = ""

    @property
    def request_count(self) -> int:
        with self._lock:
            return self._request_count

    def admit(self, method: str, target: str) -> bool:
        parsed = urlsplit(target)
        with self._lock:
            if parsed.scheme or parsed.netloc:
                self.scope_violation = self.scope_violation or "blocked absolute redirect target"
                return False
            if method != self.method or (parsed.path or "/") != (self.parts.path or "/"):
                self.scope_violation = self.scope_violation or (
                    f"blocked gateway request {method} {parsed.path or '/'}"
                )
                return False
            if self._request_count >= self.limit:
                self.budget_exceeded = True
                return False
            self._request_count += 1
            return True


class _GatewayServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, state: _GatewayState) -> None:
        self.state = state
        super().__init__(("127.0.0.1", 0), _GatewayHandler)


class _GatewayHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _GatewayServer

    def do_GET(self) -> None:
        self._forward()

    def do_POST(self) -> None:
        self._forward()

    def _forward(self) -> None:
        state = self.server.state
        if not state.admit(self.command, self.path):
            self.send_error(429 if state.budget_exceeded else 403)
            return
        if self.headers.get("Transfer-Encoding"):
            state.scope_violation = "chunked scanner requests are unsupported"
            self.send_error(400)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            state.scope_violation = "invalid scanner Content-Length"
            self.send_error(400)
            return
        if length < 0 or length > 10_000_000:
            state.scope_violation = "scanner request body exceeded gateway limit"
            self.send_error(413)
            return
        body = self.rfile.read(length)
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower()
            not in {"host", "connection", "proxy-connection", "content-length", "transfer-encoding"}
        }
        headers["Host"] = _authority(state.parts)
        headers["Connection"] = "close"
        connection: http.client.HTTPConnection
        if state.parts.scheme == "https":
            context = ssl.create_default_context(cafile=state.ca_bundle or None)
            connection = http.client.HTTPSConnection(
                state.parts.hostname,
                state.parts.port or 443,
                timeout=15,
                context=context,
            )
        else:
            connection = http.client.HTTPConnection(
                state.parts.hostname,
                state.parts.port or 80,
                timeout=15,
            )
        try:
            connection.request(self.command, self.path, body=body or None, headers=headers)
            response = connection.getresponse()
            response_body = response.read()
            self.send_response(response.status, response.reason)
            for name, value in response.getheaders():
                if name.lower() not in {
                    "connection",
                    "content-length",
                    "keep-alive",
                    "proxy-authenticate",
                    "proxy-authorization",
                    "te",
                    "trailer",
                    "transfer-encoding",
                    "upgrade",
                }:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(response_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(response_body)
        except (OSError, http.client.HTTPException):
            self.send_error(502)
        finally:
            connection.close()
            self.close_connection = True

    def log_message(self, *_: Any) -> None:
        return


class _BoundedGateway:
    def __init__(self, parts: Any, method: str, limit: int, ca_bundle: str) -> None:
        self._state = _GatewayState(parts, method, limit, ca_bundle)
        self._server = _GatewayServer(self._state)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _BoundedGateway:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)

    @property
    def authority(self) -> str:
        host, port = self._server.server_address
        return f"{host}:{port}"

    @property
    def request_count(self) -> int:
        return self._state.request_count

    @property
    def budget_exceeded(self) -> bool:
        return self._state.budget_exceeded

    @property
    def scope_violation(self) -> str:
        return self._state.scope_violation


def _artifact_directory(root: Path, run_id: str, call_id: str) -> Path:
    resolved_root = root.resolve()
    directory = resolved_root / _safe_component(run_id) / _safe_component(call_id)
    if not directory.resolve().is_relative_to(resolved_root):
        raise ValueError("artifact directory escaped artifact_root")
    return directory


def _safe_component(value: str) -> str:
    if _SAFE_COMPONENT.fullmatch(value) and value not in {".", ".."}:
        return value
    prefix = re.sub(r"[^A-Za-z0-9_.-]", "_", value)[:24].strip("._-") or "id"
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}-{digest}"


def _validate_arguments(arguments: dict[str, Any], parts: Any) -> None:
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.fragment:
        raise ValueError("url must be an absolute HTTP(S) URL without a fragment")
    if parts.username or parts.password:
        raise ValueError("credentials in URL are not supported; use a masked header")
    method = arguments.get("method")
    if method not in {"GET", "POST"}:
        raise ValueError("method must be GET or POST")
    if method == "GET" and arguments.get("body", ""):
        raise ValueError("GET scan body must be empty")
    headers = arguments.get("headers", {})
    if not isinstance(headers, dict):
        raise ValueError("headers must be an object")
    for name, value in headers.items():
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
            raise ValueError(f"invalid HTTP header name: {name!r}")
        if not isinstance(value, str) or any(char in value for char in "\r\n\x00"):
            raise ValueError(f"invalid HTTP header value for {name!r}")
    parameter = arguments.get("parameter", "")
    if not isinstance(parameter, str) or not _PARAMETER.fullmatch(parameter):
        raise ValueError("parameter must name exactly one parameter and contain no delimiters")
    if arguments.get("technique") not in _TECHNIQUES:
        raise ValueError("technique must be boolean or error")
    ca_bundle = arguments.get("ca_bundle", "")
    if not isinstance(ca_bundle, str):
        raise ValueError("ca_bundle must be a path string")
    if ca_bundle and not Path(ca_bundle).is_file():
        raise ValueError("ca_bundle must identify a readable file")
    if ca_bundle and parts.scheme != "https":
        raise ValueError("ca_bundle is only valid for HTTPS targets")
    if _parameter_occurrences(arguments, parameter) != 1:
        raise ValueError(
            "the named parameter must occur exactly once in the URL query, form body, or JSON body"
        )


def _parameter_occurrences(arguments: dict[str, Any], parameter: str) -> int:
    count = sum(
        name == parameter
        for name, _ in parse_qsl(urlsplit(arguments["url"]).query, keep_blank_values=True)
    )
    body = arguments.get("body", "")
    if not body:
        return count
    headers = {name.lower(): value for name, value in arguments.get("headers", {}).items()}
    content_type = (
        headers.get("content-type", "application/x-www-form-urlencoded")
        .split(";", 1)[0]
        .strip()
        .lower()
    )
    if content_type == "application/x-www-form-urlencoded":
        return count + sum(name == parameter for name, _ in parse_qsl(body, keep_blank_values=True))
    if content_type == "application/json" or content_type.endswith("+json"):
        try:
            document = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ValueError("JSON scan body is invalid") from exc
        return count + _json_key_count(document, parameter)
    raise ValueError("only query, form, and JSON parameters are supported")


def _json_key_count(value: Any, parameter: str) -> int:
    if isinstance(value, dict):
        return sum(name == parameter for name in value) + sum(
            _json_key_count(item, parameter) for item in value.values()
        )
    if isinstance(value, list):
        return sum(_json_key_count(item, parameter) for item in value)
    return 0


def _authority(parts: Any) -> str:
    host = str(parts.hostname)
    if ":" in host:
        host = f"[{host}]"
    default_port = 443 if parts.scheme == "https" else 80
    return f"{host}:{parts.port}" if parts.port and parts.port != default_port else host


def _validate_raw_request_scope(raw: bytes, parts: Any, authority: str) -> None:
    head, separator, _ = raw.partition(b"\r\n\r\n")
    if not separator:
        raise ValueError("serialized request has no header terminator")
    lines = head.decode("iso-8859-1").split("\r\n")
    if len(lines[0].split(" ", 2)) != 3:
        raise ValueError("serialized request line is invalid")
    _, target, _ = lines[0].split(" ", 2)
    expected_target = parts.path or "/"
    if parts.query:
        expected_target += "?" + parts.query
    if target != expected_target:
        raise ValueError("serialized request target differs from approved URL")
    hosts = [
        line.partition(":")[2].strip() for line in lines[1:] if line.lower().startswith("host:")
    ]
    if hosts != [authority]:
        raise ValueError("serialized scanner request did not target the enforcing gateway")


def _atomic_text(path: Path, content: str) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    temporary.write_text(content, encoding="utf-8")
    os.replace(temporary, path)


def _atomic_json(path: Path, value: Any) -> None:
    _atomic_text(path, json.dumps(value, ensure_ascii=False, indent=2))


def _read_text(path: Path) -> str:
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _raw_request(arguments: dict[str, Any], *, authority: str) -> bytes:
    parts = urlsplit(arguments["url"])
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    headers = {
        name: value
        for name, value in arguments.get("headers", {}).items()
        if name.lower() not in {"host", "content-length", "connection"}
    }
    if (
        arguments["method"] == "POST"
        and arguments.get("body")
        and not any(name.lower() == "content-type" for name in headers)
    ):
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    lines = [f"{arguments['method']} {path} HTTP/1.1", f"Host: {authority}"]
    lines.extend(f"{name}: {value}" for name, value in headers.items())
    lines.extend(["Connection: close", "", arguments.get("body", "")])
    return "\r\n".join(lines).encode("utf-8")


def _mask_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        name: _MASK if name.lower() in _SECRET_HEADERS else value for name, value in headers.items()
    }


def _sensitive_values(arguments: dict[str, Any]) -> list[str]:
    values = [str(value) for value in arguments.get("sensitive_values", []) if value]
    for name, value in arguments.get("headers", {}).items():
        if name.lower() in _SECRET_HEADERS and value:
            values.append(value)
    for name, value in parse_qsl(urlsplit(arguments["url"]).query, keep_blank_values=True):
        if _SENSITIVE_NAME.search(name) and value:
            values.append(value)
    body = arguments.get("body", "")
    headers = {name.lower(): value for name, value in arguments.get("headers", {}).items()}
    content_type = headers.get("content-type", "application/x-www-form-urlencoded").lower()
    if body and "json" in content_type:
        with suppress(json.JSONDecodeError):
            _collect_json_secrets(json.loads(body), values)
    elif body:
        for name, value in parse_qsl(body, keep_blank_values=True):
            if _SENSITIVE_NAME.search(name) and value:
                values.append(value)
    return list(dict.fromkeys(value for value in values if value))


def _collect_json_secrets(value: Any, found: list[str]) -> None:
    if isinstance(value, dict):
        for name, item in value.items():
            if _SENSITIVE_NAME.search(str(name)) and isinstance(item, (str, int, float)):
                found.append(str(item))
            _collect_json_secrets(item, found)
    elif isinstance(value, list):
        for item in value:
            _collect_json_secrets(item, found)


def _artifact_secrets(har: dict[str, Any] | None, traffic: str) -> list[str]:
    found: list[str] = []
    for entry in (har or {}).get("log", {}).get("entries", []):
        for section in (entry.get("request", {}), entry.get("response", {})):
            for header in section.get("headers", []):
                name = str(header.get("name", "")).lower()
                value = str(header.get("value", ""))
                if name in _SECRET_HEADERS and value:
                    found.append(value)
                elif name == "set-cookie" and value:
                    cookie = value.split(";", 1)[0].partition("=")[2]
                    if cookie:
                        found.append(cookie)
            found.extend(
                str(cookie.get("value"))
                for cookie in section.get("cookies", [])
                if cookie.get("value")
            )
    for match in re.finditer(
        r"(?im)^(?:authorization|proxy-authorization|cookie|x-api-key)\s*:\s*(.+)$",
        traffic,
    ):
        found.append(match.group(1).strip())
    for match in re.finditer(r"(?im)^set-cookie\s*:\s*[^=;\r\n]+=([^;\r\n]*)", traffic):
        if match.group(1):
            found.append(match.group(1))
    return list(dict.fromkeys(value for value in found if value))


def _redact_text(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        text = text.replace(secret, _MASK)
    return text


def _redact_json(value: Any, secrets: list[str]) -> Any:
    if isinstance(value, dict):
        return {key: _redact_json(item, secrets) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_json(item, secrets) for item in value]
    if isinstance(value, str):
        return _redact_text(value, secrets)
    return value


def _redact_traffic(text: str, secrets: list[str]) -> str:
    text = _redact_text(text, secrets)
    for name in _SECRET_HEADERS:
        text = re.sub(rf"(?im)^({re.escape(name)}\s*:\s*).*$", rf"\1{_MASK}", text)
    text = re.sub(r"(?im)^(set-cookie\s*:\s*[^=;\r\n]+)=([^;\r\n]*)(.*)$", rf"\1={_MASK}\3", text)
    return text


def _sanitize_har(har: dict[str, Any]) -> dict[str, Any]:
    for entry in har.get("log", {}).get("entries", []):
        for section in (entry.get("request", {}), entry.get("response", {})):
            for header in section.get("headers", []):
                name = str(header.get("name", "")).lower()
                if name in _SECRET_HEADERS:
                    header["value"] = _MASK
                elif name == "set-cookie":
                    value = str(header.get("value", ""))
                    cookie, separator, rest = value.partition(";")
                    key, equals, _ = cookie.partition("=")
                    header["value"] = f"{key}{equals}{_MASK}{separator}{rest}"
        for cookie in entry.get("request", {}).get("cookies", []):
            cookie["value"] = _MASK
        for cookie in entry.get("response", {}).get("cookies", []):
            cookie["value"] = _MASK
    return har


def _canonicalize_har(har: dict[str, Any], parts: Any) -> dict[str, Any]:
    for entry in har.get("log", {}).get("entries", []):
        request = entry.get("request", {})
        scanner_url = urlsplit(str(request.get("url", "")))
        request["url"] = urlunsplit(
            (parts.scheme, _authority(parts), scanner_url.path, scanner_url.query, "")
        )
    return har


def _dbms(report: dict[str, Any] | None, console: str) -> str:
    """sqlmap이 결정한 back-end DBMS를 보고서 또는 콘솔에서 추출한다."""
    for item in (report or {}).get("data", []):
        if not isinstance(item, dict) or item.get("type_name") != "DBMS":
            continue
        value = item.get("value", [])
        candidates = value if isinstance(value, list) else [value]
        for entry in candidates:
            if isinstance(entry, dict):
                name = str(entry.get("dbms", "")).strip()
                if name:
                    return name
    match = re.search(r"(?im)^back-end DBMS:\s*([A-Za-z][A-Za-z0-9 ._-]{0,48})$", console)
    if match:
        return match.group(1).strip()
    return "unknown"


def _techniques(report: dict[str, Any] | None) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for item in (report or {}).get("data", []):
        if item.get("type_name") != "TECHNIQUES":
            continue
        value = item.get("value", [])
        if not isinstance(value, list):
            continue
        for injection in value:
            if not isinstance(injection, dict):
                continue
            for technique in injection.get("data", []):
                if isinstance(technique, dict):
                    found.append(
                        {
                            "place": injection.get("place", ""),
                            "parameter": injection.get("parameter", ""),
                            "technique": technique.get("technique", ""),
                            "title": technique.get("title", ""),
                            "payload": technique.get("payload", ""),
                        }
                    )
    return found


def _import_har(
    har: dict[str, Any] | None,
    store: TransactionStore,
    context: ToolContext,
    techniques: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    records = []
    entries = (har or {}).get("log", {}).get("entries", [])
    primary_index = _primary_har_index(entries, techniques)
    for index, entry in enumerate(entries, start=1):
        request = entry.get("request", {})
        response = entry.get("response", {})
        content = response.get("content", {})
        body = str(content.get("text", ""))
        if content.get("encoding") == "base64":
            try:
                body = base64.b64decode(body).decode("utf-8", errors="replace")
            except (ValueError, TypeError):
                body = ""
        url = str(request.get("url", ""))
        record = {
            "schema_version": SCHEMA_VERSION,
            "transaction_id": context.call_id
            if index == primary_index
            else f"{context.call_id}.http.{index:04d}",
            "producer_call_id": context.call_id,
            "run_id": context.run_id,
            "request": {
                "method": str(request.get("method", "")),
                "url": url,
                "headers": _header_pairs(request.get("headers", [])),
                "query": [
                    {"name": name, "value": value, "occurrence": occurrence}
                    for name, value, occurrence in _query(url)
                ],
                "body": {
                    "state": "captured",
                    "text": str(request.get("postData", {}).get("text", "")),
                    "truncated": False,
                },
            },
            "response": {
                "status": int(response.get("status", 0)),
                "reason": str(response.get("statusText", "")),
                "http_version": str(response.get("httpVersion", "")),
                "headers": _header_pairs(response.get("headers", [])),
                "body": {
                    "state": "captured",
                    "text": body,
                    "bytes": len(body.encode("utf-8")),
                    "truncated": False,
                },
            },
            "timing": {
                "duration_ms": int(entry.get("time", 0)),
                "definition": "sqlmap HAR total client-side request time",
            },
            "execution": {
                "sent_at": str(entry.get("startedDateTime", "")),
                "redirects": [],
                "error": None,
                "timeout": False,
            },
        }
        store.add(context.run_id, record, secret_capture_provenance="sanitized")
        records.append(record)
    return records


def _primary_har_index(entries: list[dict[str, Any]], techniques: list[dict[str, Any]]) -> int:
    payload = str(techniques[0].get("payload", "")) if techniques else ""
    if payload:
        for index, entry in enumerate(entries, start=1):
            request = entry.get("request", {})
            haystack = unquote_plus(
                str(request.get("url", ""))
                + "\n"
                + str(request.get("postData", {}).get("text", ""))
            )
            if payload in haystack:
                return index
    return 1


def _header_pairs(headers: Any) -> list[dict[str, str]]:
    if not isinstance(headers, list):
        return []
    return [
        {"name": str(item.get("name", "")), "value": str(item.get("value", ""))}
        for item in headers
        if isinstance(item, dict)
    ]


def _query(url: str) -> list[tuple[str, str, int]]:
    seen: dict[str, int] = {}
    result = []
    for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        occurrence = seen.get(name, 0)
        result.append((name, value, occurrence))
        seen[name] = occurrence + 1
    return result


def _finding(
    arguments: dict[str, Any], result: _ScanResult, records: list[dict[str, Any]]
) -> Finding:
    evidence = _evidence(result.techniques, records, arguments["technique"])
    scope = (
        f"sqlmap {result.version}; technique={arguments['technique']}; "
        f"level={arguments.get('level', 1)}; requests={result.request_count}; "
        f"back-end DBMS: {_dbms(result.report, result.console)}"
    )

    def finding(
        verdict: Verdict,
        code: str,
        rationale: str,
        *,
        missing: tuple[str, ...] = (),
        next_checks: tuple[str, ...] = (),
    ) -> Finding:
        return Finding(
            check="sqli",
            verdict=verdict,
            title=f"SQL Injection {arguments['technique']} scan",
            target=arguments["url"],
            rationale=rationale,
            reason_code=code,
            evidence=evidence,
            remediation=(
                "Bind all SQL values with parameterized queries, validate request structure, "
                "and avoid exposing database errors."
            ),
            limitations=(
                scope,
                "The verdict covers only the named parameter, request context, "
                "and selected technique.",
                f"Sanitized scanner artifacts: {result.directory}",
            ),
            missing_evidence=missing,
            next_checks=next_checks,
        )

    if result.budget_exceeded:
        return finding(
            Verdict.REVIEW,
            "SCAN_REQUEST_BUDGET_EXCEEDED",
            "The active scan exceeded its HTTP request budget and was terminated.",
            missing=("A complete scan within an approved request budget is required.",),
        )
    if result.scope_violation:
        return finding(
            Verdict.REVIEW,
            "SCAN_SCOPE_VIOLATION_BLOCKED",
            f"The enforcing proxy blocked an out-of-scope request: {result.scope_violation}",
            missing=("A completed scan confined to the approved endpoint is required.",),
        )
    if result.timed_out:
        return finding(
            Verdict.REVIEW,
            "SCAN_TIMEOUT",
            "The active scan exceeded its execution timeout and was terminated.",
            missing=("A complete scan result is required.",),
        )
    if result.transport_mismatch:
        return finding(
            Verdict.REVIEW,
            "SQLMAP_EVIDENCE_MISMATCH",
            "The enforcing proxy request count and captured HAR entries did not match.",
            missing=("A complete one-to-one HTTP capture is required.",),
        )
    if result.return_code != 0:
        return finding(
            Verdict.REVIEW,
            "SQLMAP_EXECUTION_FAILED",
            f"sqlmap exited with status {result.return_code}; no conclusive verdict was accepted.",
            missing=("A successful scanner exit with complete HTTP evidence is required.",),
        )
    if not _observable_records(records):
        return finding(
            Verdict.REVIEW,
            "SQLMAP_HTTP_EVIDENCE_INCOMPLETE",
            "The scan did not preserve complete observable HTTP request/response evidence.",
            missing=("At least one complete, untruncated HTTP exchange is required.",),
        )
    if result.techniques:
        description = "; ".join(
            f"{item['parameter']} [{item['technique']}]: {item['title']}"
            for item in result.techniques
        )
        return finding(
            Verdict.FAIL,
            "SQLMAP_CONFIRMED_SQLI",
            "sqlmap confirmed an injection point and completed false-positive checks: "
            f"{description}",
        )
    report_errors = (result.report or {}).get("error", [])
    diagnostic = result.console + "\n" + "\n".join(map(str, report_errors))
    heuristic = bool(
        re.search(r"might be SQL injectable|heuristic test turned out positive", diagnostic, re.I)
    )
    standard_negative = bool(report_errors) and all(
        "all tested parameters do not appear to be injectable" in str(error)
        for error in report_errors
    )
    if result.report and result.report.get("success") and standard_negative and not heuristic:
        return finding(
            Verdict.PASS,
            "NO_SQLI_OBSERVED_IN_SCOPE",
            "sqlmap completed the selected technique and found no injectable parameter in scope.",
            next_checks=("Other SQLi techniques require separately approved scans.",),
        )
    reasons = []
    if heuristic:
        reasons.append("heuristic evidence suggested possible injection without confirmation")
    if report_errors:
        reasons.extend(str(error) for error in report_errors[:3])
    if result.report is None:
        reasons.append("machine-readable scanner report is missing or invalid")
    if result.return_code:
        reasons.append(f"scanner exited with status {result.return_code}")
    return finding(
        Verdict.REVIEW,
        "SQLMAP_INCONCLUSIVE",
        "; ".join(reasons) or "The scanner did not produce a conclusive result.",
        missing=("A completed scanner confirmation or controlled negative result is required.",),
        next_checks=(
            "Review the saved HAR and console log.",
            "Run another SQLi technique only as a separate approved scan.",
        ),
    )


def _observable_records(records: list[dict[str, Any]]) -> bool:
    return bool(records) and all(
        record.get("response")
        and int(record["response"].get("status", 0)) > 0
        and not record.get("execution", {}).get("error")
        and not record["response"].get("body", {}).get("truncated", True)
        for record in records
    )


def _evidence(
    techniques: list[dict[str, Any]], records: list[dict[str, Any]], technique: str
) -> tuple[EvidenceRef, ...]:
    if not records:
        return ()
    primary = next(
        (
            record
            for record in records
            if record["transaction_id"] == record.get("producer_call_id")
        ),
        records[0],
    )
    body = primary["response"]["body"]["text"]
    confirmed = bool(techniques)
    note = f"sqlmap {technique} {'confirmed probe' if confirmed else 'baseline/probe'} response"
    return (
        EvidenceRef(
            primary["transaction_id"],
            note,
            "/response/body/text",
            body[:1000],
        ),
    )


def finding_as_json(finding: Finding) -> str:
    """Runner가 공통 Finding을 안정적으로 직렬화할 때 사용한다."""

    return json.dumps(asdict(finding), ensure_ascii=False)
