"""A real loopback target, a fake oracle runner and the tool wiring for the oracle tests.

What is real: the target is an HTTP(S) server on 127.0.0.1, the gateway, `send_recorded`, the
`TransactionStore`, the child process and the Policy Guard. What is fake: the runner's judgement
(tests/fixtures/oracle/fake_runner.py stands in for ptai).
"""

from __future__ import annotations

import html
import http.server
import json
import shutil
import ssl
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from base_harness import worker_profiles
from base_harness.config import (
    Approval,
    LoopLimits,
    PentestOracleSettings,
    PolicyConfig,
    ToolLimits,
)
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.http import send_recorded
from base_harness.tools.builtin.oracle import OracleProcesses, pentest_oracle_tool
from base_harness.tools.builtin.oracle.catalog import (
    REDIRECT_CANARY_MARK,
    REFLECT_TOKEN,
    SSTI_MARKER,
    SSTI_POLYGLOT,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    PolicyDecision,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
)
from base_harness.verdict_tiers import policy_from_requirements
from base_harness.worker_profiles import VerifierRequirements

WORKER = "worker-1"
BASE = "h1"  # call ID of the recorded baseline
CALL = "o1"  # call ID of the oracle call
FAKE_RUNNER = Path(__file__).parent / "fixtures" / "oracle" / "fake_runner.py"
ALL_BUNDLES = ("sqli", "xss", "redirect", "injection")

Response = tuple[int, dict[str, str], str]
App = Callable[[dict[str, Any]], Response]


def page(body: str, status: int = 200, **headers: str) -> Response:
    return status, {"Content-Type": "text/html; charset=utf-8", **headers}, body


def vulnerable(request: dict[str, Any]) -> Response:
    """Answers each Phase 1 oracle with its signal, and a plain page otherwise."""
    q = request["params"].get("q", "")
    if "'1'='1'" in q:
        return page("<ul><li>row</li><li>row</li><li>row</li></ul>")
    if "'1'='2'" in q:
        return page("<ul></ul>")
    if q.startswith("http://"):
        return page("", 302, Location=q)
    if SSTI_POLYGLOT in q:
        return page(f"<p>hello ${SSTI_MARKER}</p>")
    return page(f"<p>results for {q}</p>")


def safe(request: dict[str, Any]) -> Response:
    """Escapes the parameter and never branches on it."""
    return page(f"<p>results for {html.escape(request['params'].get('q', ''))}</p>")


class _TargetServer(http.server.ThreadingHTTPServer):
    daemon_threads = True


class Target:
    """A real loopback HTTP(S) server that keeps every request it received."""

    def __init__(self, app: App = vulnerable, *, tls: tuple[Path, Path] | None = None) -> None:
        self.app = app
        self.requests: list[dict[str, Any]] = []
        target = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _serve(self) -> None:
                parts = urlsplit(self.path)
                pairs = parse_qsl(parts.query, keep_blank_values=True)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode("utf-8") if length else ""
                content_type = self.headers.get("Content-Type", "")
                # The fields of a JSON object or form body, as the application reads them.
                fields: dict[str, Any] = {}
                if raw and "json" in content_type:
                    try:
                        document = json.loads(raw)
                    except ValueError:
                        document = None
                    fields = document if isinstance(document, dict) else {}
                elif raw and "x-www-form-urlencoded" in content_type:
                    fields = dict(parse_qsl(raw, keep_blank_values=True))
                request = {
                    "method": self.command, "path": parts.path, "query": pairs,
                    "params": {**dict(pairs), **fields}, "body": raw, "fields": fields,
                    "headers": {name.lower(): value for name, value in self.headers.items()},
                }
                target.requests.append(request)
                status, headers, body = target.app(request)
                data = body.encode("utf-8")
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)
                self.close_connection = True

            do_GET = do_POST = _serve

            def log_message(self, *_: Any) -> None:
                return

        self._server = _TargetServer(("127.0.0.1", 0), Handler)
        self.scheme = "http"
        if tls is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*map(str, tls))
            self._server.socket = context.wrap_socket(self._server.socket, server_side=True)
            self.scheme = "https"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> Target:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def url(self) -> str:
        return f"{self.scheme}://127.0.0.1:{self.port}"

    def values(self, param: str = "q") -> list[str]:
        """The values of one parameter in arrival order."""
        return [request["params"].get(param, "") for request in self.requests]


def make_runner(directory: Path, scenario: dict[str, Any] | None = None) -> Path:
    """A copy of the fake runner with this scenario written in."""
    source = FAKE_RUNNER.read_text(encoding="utf-8")
    assert "SCENARIO = {}" in source
    path = directory / f"fake_runner_{len(list(directory.glob('fake_runner_*.py')))}.py"
    path.write_text(source.replace("SCENARIO = {}", f"SCENARIO = {scenario or {}!r}"),
                    encoding="utf-8")
    return path


class Kit:
    """One worker with a recorded baseline and the oracle tool over a real Policy Guard."""

    def __init__(
        self,
        tmp_path: Path,
        target: Target,
        *,
        scenario: dict[str, Any] | None = None,
        bundles: tuple[str, ...] = ALL_BUNDLES,
        intensity: str = "normal",
        approvals: int = 1,
        approval_path: str = "/*",
        limits: ToolLimits | None = None,
        timeout_s: float = 20.0,
        max_requests: int = 40,
        auth_store: AuthContextStore | None = None,
        extra_secrets: Callable[[], tuple[str, ...]] | None = None,
        baseline: str | None = "/search?q=books&page=2",
        baseline_headers: dict[str, str] | None = None,
        methods: tuple[str, ...] = ("GET",),
        approval_methods: tuple[str, ...] | None = None,
    ) -> None:
        """`methods` is what the tool is built for; `approval_methods` (the same unless
        given) is what the guard holds an approval record for, `approvals` calls each."""
        self.target = target
        self.store = TransactionStore()
        self.limits = limits or ToolLimits()
        self.artifact_root = tmp_path / "oracle"
        self.processes = OracleProcesses()
        self.auth_store = auth_store
        self.authorized: list[tuple[str, str, str, PolicyDecision]] = []
        approval_url = target.url + approval_path
        # The composition root's authorize (design 5.8): an internal spec of the same name
        # with the resolved URL, checked by the real guard, which spends the approval.
        self.guard = DefaultPolicyGuard(PolicyConfig(
            allowed_hosts=(f"127.0.0.1:{target.port}",),
            approvals=tuple(
                Approval(
                    f"EXPERIMENT-ORACLE-{method}", "pentest_oracle", method, approval_url,
                    max_calls=approvals,
                ) for method in (methods if approval_methods is None else approval_methods)
            ) if approvals else (),
        ))
        internal = ToolSpec(
            name="pentest_oracle", description="", parameters={},
            handler=lambda arguments, context: "", mutating=True, url_params=("url",),
        )

        def authorize(method: str, url: str, worker_run_id: str) -> PolicyDecision:
            decision = self.guard.check(
                internal, {"method": method, "url": url}, worker_run_id=worker_run_id
            )
            self.authorized.append((method, url, worker_run_id, decision))
            return decision

        self.runner = make_runner(tmp_path, scenario)
        self.tool = pentest_oracle_tool(
            self.store,
            settings=PentestOracleSettings(
                python=sys.executable, ptai_version="1.6.2", bundles=bundles,
                intensity=intensity, max_requests=max_requests, timeout_s=timeout_s,
            ),
            artifact_root=self.artifact_root,
            limits=self.limits,
            authorize=authorize,
            approval_url=approval_url,
            methods=methods,
            auth_store=auth_store,
            extra_secrets=extra_secrets,
            runner=self.runner,
            processes=self.processes,
        )
        if baseline is not None:
            self.record(baseline, BASE, headers=baseline_headers)

    def record(
        self, path: str, call_id: str, *, headers: dict[str, str] | None = None,
        worker: str = WORKER, method: str = "GET", body: str | None = None,
    ) -> dict[str, Any]:
        """Record a normal request of this worker through the HTTP tools' sending path."""
        return send_recorded(
            {"method": method, "url": self.target.url + path,
             "headers": headers or {"Accept": "text/html", "User-Agent": "recorder"}},
            None if method == "GET" else body or "",
            ToolContext(worker, call_id, timeout_s=5.0),
            store=self.store, limits=self.limits, transport=None, proxy=None, auth_store=None,
        )

    def call(self, kind: str, *, call_id: str = CALL, worker: str = WORKER,
             **arguments: Any) -> ToolOutput:
        arguments = {"baseline_call_id": BASE, "target_param": "q", "location": "query",
                     "oracle_kind": kind, **arguments}
        output = self.tool.handler(arguments, ToolContext(worker, call_id, timeout_s=60.0))
        assert isinstance(output, ToolOutput)
        return output

    def directory(self, call_id: str = CALL, worker: str = WORKER) -> Path:
        return self.artifact_root / worker / call_id

    def manifest(self, call_id: str = CALL) -> dict[str, Any]:
        return json.loads((self.directory(call_id) / "manifest.json").read_text("utf-8"))


def expected_values(kind: str, n: int = 3) -> list[str]:
    """What a complete negative run of a kind sends in the target parameter, in order."""
    from base_harness.tools.builtin.oracle.catalog import CONTROL_VALUE, SQLI_CONTEXTS

    if kind == "sqli":
        return [value for pair in SQLI_CONTEXTS for _ in range(n) for value in pair]
    if kind == "reflection":
        return [REFLECT_TOKEN] * n
    if kind == "open_redirect":
        return [f"http://{REDIRECT_CANARY_MARK}/"] * n
    return [SSTI_POLYGLOT, CONTROL_VALUE] * n


class Sink:
    """Keeps every audit event the loop emits."""

    def __init__(self) -> None:
        self.events: list[Any] = []

    def emit(self, *args: Any, **kwargs: Any) -> None:
        self.events.append((args, kwargs))


def run_in_loop(kit: Kit, kind: str, *, trusted: bool = True, **arguments: Any):
    """One worker run that calls the tool once: real registry, executor and loop, scripted
    model. Returns the run result, the audit sink and the model client (which keeps its inputs)."""
    registry = ToolRegistry()
    registry.register(kit.tool)
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits(timeout_s=30.0))
    sink = Sink()
    client = ScriptedClient([
        ModelResponse(
            Message("assistant", "", tool_calls=(ToolCall(CALL, "pentest_oracle", {
                "baseline_call_id": BASE, "target_param": "q", "location": "query",
                "oracle_kind": kind, **arguments}),)),
            FinishReason.TOOL_CALLS,
        ),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ])
    loop = AgentLoop(
        client, registry, executor, sink,
        LoopLimits(max_steps=6, max_tool_calls=40, repeat_call_limit=50),
        assurance_policy=policy_from_requirements(VerifierRequirements()),
        evidence_lookup=lambda call_id: kit.store.record(WORKER, call_id),
        trusted_host_verifiers={"pentest_oracle": kit.tool} if trusted else None,
        host_run_id="run-1",
    )
    return loop.run("task", run_id=WORKER), sink, client


REPO = Path(__file__).resolve().parents[1]


def install_oracle_profile(tmp_path: Path, monkeypatch: Any, *, present: bool = True) -> Path:
    """The profile assets a test runs with. `present=True» is the repository as it is, which
    ships the `pentest_oracle» profile. `present=False» points the profile snapshot at a copy
    without that profile, as on an installation that lacks it."""
    if present:
        monkeypatch.setattr(worker_profiles, "ROOT", REPO)
        return REPO
    root = tmp_path / "profile-assets"
    for name in ("profiles", "prompts", "skills", "text_tools"):
        shutil.copytree(REPO / name, root / name)
    (root / "profiles" / "workers" / "pentest_oracle.json").unlink()
    monkeypatch.setattr(worker_profiles, "ROOT", root)
    return root


def fake_interpreter(
    directory: Path, runner: Path | None = None, *, version: str = "1.6.2",
    probe: str = "", name: str = "python",
) -> Path:
    """An executable standing in for the ptai interpreter of an experiment.

    Asked for the installed version (`-c»), it runs `probe» (shell) when given and otherwise
    prints `version». Started as the runner, it runs `runner» (a fake_runner.py copy) with the
    real interpreter, isolated as the adapter asked.
    """
    path = directory / name
    probe = probe or f"echo {version}"
    run = f'exec "{sys.executable}" -I -B "{runner}"' if runner is not None else "exit 97"
    path.write_text(
        "#!/bin/sh\n"
        'for a in "$@"; do if [ "$a" = "-c" ]; then\n'
        f"{probe}\nexit $?\nfi; done\n{run}\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path
