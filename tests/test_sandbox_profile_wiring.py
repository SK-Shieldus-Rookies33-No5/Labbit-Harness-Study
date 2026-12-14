"""Iter66: `web_search` / `code_sandbox` host wiring and the `sandbox_only` comparison profile.

Contracts protected here (owner: `app_research` + the engine registry in `app.py`, and the
profile files):

* `sandbox_only` exposes exactly code_sandbox, web_search and report_finding (plus the run
  notes tool only when the run opts into notes); `general` gains web_search, never the sandbox.
* In a real engine run, a search query naming a scope host or carrying a run secret is refused
  before the backend sees it, while a public query is sent; the paired allow case catches an
  implementation that refuses everything.
* `code_sandbox` binds `allow_network` to the run's live recording proxy and its CA file, and
  fails closed with `proxy_required` when the run has none.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from base_harness import app_research, worker_profiles
from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.run_notes import RECORD_RUN_NOTE_TOOL
from base_harness.safety import PatternOutputGuard
from base_harness.tools.builtin.common import code_sandbox_tool
from base_harness.tools.code_sandbox import SandboxResult, SandboxStatus
from base_harness.tools.transactions import TransactionStore
from base_harness.tools.web_search import SearchResult
from base_harness.traffic import HttpForwardProxy, TrafficStore
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    ScopeSpec,
    ToolCall,
    ToolContext,
)

TARGET = "https://target.example"
SECRET = "Zq7-objective-canary-91"
SANDBOX_TOOLS = ("code_sandbox", "web_search", "report_finding")


# ------------------------------------------------------------------------- profiles


def test_sandbox_only_profile_exposes_exactly_the_comparison_tools() -> None:
    snapshot = worker_profiles.load_snapshot()
    profile = snapshot.profiles["sandbox_only"]
    assert profile.allowed_tools == SANDBOX_TOOLS
    assert profile.private_tools == () and profile.skill_paths == ()
    assert profile.selection is not None and "Comparison arm" in profile.selection.purpose
    # Ungrouped: a `group:<id>` selector or provider route never pulls the arm in by accident.
    assert profile.group is None
    available = ("http_request", "http_send", "sqlmap_sqli_scan", "api_inventory",
                 *SANDBOX_TOOLS, "xss_verify_reflected")
    assert worker_profiles.effective_tools(profile, (), available) == SANDBOX_TOOLS


def test_general_includes_web_search_and_code_sandbox_by_default() -> None:
    snapshot = worker_profiles.load_snapshot()
    general = snapshot.profiles["general"].allowed_tools or ()
    assert "web_search" in general and "code_sandbox" in general
    listing_sandbox = {
        pid for pid, p in snapshot.profiles.items()
        if p.allowed_tools is None or "code_sandbox" in p.allowed_tools
    }
    assert listing_sandbox == {"general", "sandbox_only", "sandbox_recon"}


# -------------------------------------------------------------------- engine run


def _text(text: str) -> ModelResponse:
    return ModelResponse(Message("assistant", text), FinishReason.STOP)


def _calls(*calls: ToolCall) -> ModelResponse:
    return ModelResponse(Message("assistant", tool_calls=calls), FinishReason.TOOL_CALLS)


def _decision(*intents: tuple[str, str]) -> ModelResponse:
    return _text(json.dumps(dict(
        action="continue" if intents else "complete", summary="s",
        intents=[
            dict(id=iid, profile_id=pid, task=f"Do {iid}", instructions="Report.",
                 max_steps=4, max_tool_calls=6, intent="check")
            for iid, pid in intents
        ],
        **({} if intents else {"proposed_outcome": "achieved"}),
    )))


class _Provider:
    def __init__(self) -> None:
        self.queries: list[str] = []

    def search(self, query: str, *, max_results: int, timeout_s: float) -> list[SearchResult]:
        self.queries.append(query)
        return [SearchResult("ASVS", "https://owasp.org/asvs", "session rules", "fake")]


def _run(tmp_path: Path, monkeypatch, worker_turns, *, profile_id="sandbox_only",
         run_notes=False, **harness_kwargs):
    provider = _Provider()
    monkeypatch.setattr(app_research, "build_search_provider_from_env", lambda: provider)
    worker = ScriptedClient([*worker_turns, _text("done")])
    planner = ScriptedClient([_decision(("a", profile_id)), _decision()])
    if profile_id == "sandbox_only":
        # Iter67: the arm is opt-in; a run without a selection never offers it.
        harness_kwargs.setdefault("worker_profile_ids", ("sandbox_only",))
    harness = Harness(
        HarnessConfig(log_dir=tmp_path, policy=PolicyConfig(allowed_hosts=("target.example",))),
        model=worker, objective_secrets=(SECRET,), **harness_kwargs,
    )
    spec = ObjectiveSpec("research", scope=ScopeSpec(target_urls=(TARGET + "/",)),
                         run_notes=run_notes)
    harness.run_iterative(spec, planner_model=planner)
    return worker, provider, tmp_path


def _tool_names(worker: ScriptedClient) -> list[str]:
    return [tool["function"]["name"] for tool in worker.calls[0][1]]


def _results(root: Path) -> dict[str, dict]:
    results = {}
    for path in root.rglob("*.events.jsonl"):
        for line in path.read_text().splitlines():
            event = json.loads(line)
            if event["event"] == "tool_result":
                results[event["data"]["call_id"]] = event["data"]
    return results


@pytest.mark.parametrize("run_notes", [False, True])
def test_sandbox_only_worker_catalog_in_a_real_engine_run(tmp_path, monkeypatch, run_notes):
    worker, _, _ = _run(tmp_path, monkeypatch, [], run_notes=run_notes)
    names = _tool_names(worker)
    # The run notes tool is appended by the worker wiring (not allowed_tools) only when the
    # run opts in, and always last; the profile itself never lists it.
    assert sorted(names[:3]) == sorted(SANDBOX_TOOLS)
    assert names[3:] == ([RECORD_RUN_NOTE_TOOL] if run_notes else [])


def test_general_worker_receives_web_search_and_code_sandbox(tmp_path, monkeypatch):
    worker, _, _ = _run(tmp_path, monkeypatch, [], profile_id="general")
    names = _tool_names(worker)
    assert "web_search" in names and "code_sandbox" in names


def test_engine_search_refuses_target_hosts_and_run_secrets_but_sends_public_queries(
    tmp_path, monkeypatch,
):
    calls = [
        ToolCall("q_target", "web_search", {"query": "target.example login bypass"}),
        ToolCall("q_port", "web_search", {"query": "TARGET.EXAMPLE admin panel"}),
        ToolCall("q_secret", "web_search", {"query": f"what is {SECRET}"}),
        ToolCall("q_public", "web_search", {"query": "OWASP ASVS session management"}),
    ]
    _, provider, root = _run(tmp_path, monkeypatch, [_calls(*calls)])
    results = _results(root)
    errors = {cid: json.loads(results[cid]["content"]).get("error") for cid in results}
    assert errors["q_target"] == "query_blocked_private_or_target"
    assert errors["q_port"] == "query_blocked_private_or_target"
    assert errors["q_secret"] == "query_blocked_secret_screening"
    assert errors["q_public"] is None and results["q_public"]["status"] == "ok"
    # Side effect on the protected resource: only the public query reached the backend.
    assert provider.queries == ["OWASP ASVS session management"]
    # The refused secret is not echoed into any worker log.
    for path in root.rglob("*.events.jsonl"):
        assert SECRET not in path.read_text()


def test_engine_sandbox_without_a_proxy_refuses_network_and_redacts_run_secrets(
    tmp_path, monkeypatch,
):
    calls = [
        ToolCall("net", "code_sandbox",
                 {"language": "python", "code": "print(1)", "allow_network": True}),
        ToolCall("leak", "code_sandbox",
                 {"language": "python", "code": f"print('x' + {SECRET!r})"}),
    ]
    _, _, root = _run(tmp_path, monkeypatch, [_calls(*calls)])
    results = _results(root)
    net = json.loads(results["net"]["content"])
    assert (net["status"], net["error_code"]) == ("rejected", "proxy_required")
    leak = json.loads(results["leak"]["content"])
    assert leak["status"] == "ok" and SECRET not in leak["stdout"]
    assert "x" in leak["stdout"]  # the paired benign part of the output is kept


def test_engine_sandbox_binds_the_runs_live_recording_proxy_and_ca(tmp_path, monkeypatch):
    seen: list[dict] = []

    def fake_run_code(language, code, **kwargs):
        proxy = kwargs["proxy_url"]
        ca = kwargs["proxy_ca_file"]
        seen.append({"proxy_url": proxy, "ca": ca, "ca_exists": bool(ca) and Path(ca).is_file()})
        return SandboxResult(status=SandboxStatus.OK, language=language)

    monkeypatch.setattr(code_sandbox_tool, "run_code", fake_run_code)
    call = ToolCall("net", "code_sandbox",
                    {"language": "python", "code": "print(1)", "allow_network": True})
    _run(tmp_path, monkeypatch, [_calls(call)], use_http_proxy=True)
    (bound,) = seen
    assert bound["proxy_url"].startswith(("http://127.0.0.1:", "http://[::1]:"))
    assert bound["ca_exists"]


# ------------------------------------------------------------------------- units


class _Proxy:
    def __init__(self, running: bool = True) -> None:
        self.is_running = running
        self.proxy_url = "http://127.0.0.1:18080"
        self.ca_file = "/run/ca.pem"


def _capture_factory(monkeypatch) -> list[dict]:
    seen: list[dict] = []

    def fake_run_code(language, code, **kwargs):
        seen.append(kwargs)
        return SandboxResult(status=SandboxStatus.OK, language=language)

    monkeypatch.setattr(code_sandbox_tool, "run_code", fake_run_code)
    return seen


@pytest.mark.parametrize(("source", "expected"), [
    (lambda: _Proxy(), ("http://127.0.0.1:18080", "/run/ca.pem")),
    (lambda: _Proxy(running=False), (None, None)),
    (lambda: None, (None, None)),
])
def test_sandbox_reads_the_proxy_binding_when_each_call_runs(monkeypatch, source, expected):
    seen = _capture_factory(monkeypatch)
    spec = app_research.run_code_sandbox_tool(
        proxy_source=source, known_secrets=lambda: (SECRET,), secret_index=None,
    )
    spec.handler({"language": "python", "code": "print(1)", "allow_network": True},
                 ToolContext("w", "c1"))
    (kwargs,) = seen
    assert (kwargs["proxy_url"], kwargs["proxy_ca_file"]) == expected
    assert SECRET in kwargs["known_secrets"]


def test_sandbox_without_proxy_fails_closed_before_spawning() -> None:
    spec = app_research.run_code_sandbox_tool(
        proxy_source=lambda: None, known_secrets=lambda: (), secret_index=None,
    )
    output = spec.handler(
        {"language": "python", "code": "print(1)", "allow_network": True}, ToolContext("w", "c"),
    )
    body = json.loads(output.content)
    assert output.is_error and body["error_code"] == "proxy_required"


class _Store:
    def __init__(self, secret: str = "", complete: bool = True) -> None:
        self.secret, self.complete, self.probes = secret, complete, []

    def run_text_contains_secret(self, run_id, text):
        self.probes.append((run_id, len(text)))
        if len(text) > 8192:
            return None
        if self.secret and self.secret in text:
            return True
        return False if self.complete else None


def test_secret_index_view_windows_long_output_and_fails_closed() -> None:
    secret = "s" * 40
    # A secret straddling the first window boundary is still found in an overlapping window.
    text = "a" * 8180 + secret + "b" * 30000
    store = _Store(secret)
    assert app_research.RunSecretIndexView(store, "run").contains(text)
    assert all(run_id == "run" and size <= 8192 for run_id, size in store.probes)
    assert not app_research.RunSecretIndexView(_Store(secret), "run").contains("a" * 40000)
    assert app_research.RunSecretIndexView(_Store(complete=False), "run").contains("benign")


def test_run_secret_matcher_and_blocked_hosts() -> None:
    matcher = app_research.run_secret_matcher(
        _Store("indexed-token-value"), "run", known_secrets=lambda: (SECRET,),
        context_ids=lambda: ("ctx-7",),
    )
    assert matcher(f"about {SECRET}") and matcher("indexed-token-value leak")
    assert matcher("use ctx-7")
    assert matcher("OWASP ASVS session management") is False
    unanswered = app_research.run_secret_matcher(
        _Store(complete=False), "run", known_secrets=lambda: (),
    )
    assert unanswered("OWASP ASVS session management")
    hosts = app_research.research_blocked_hosts(
        ("https://app.target.example:8443/x",), ("api.target.example:9000",), ("[::1]:80",),
    )
    assert hosts == ("app.target.example", "api.target.example", "::1")


def test_web_search_tool_registers_unconfigured_for_an_invalid_backend() -> None:
    def broken():
        raise ValueError("invalid SearXNG base URL")

    spec = app_research.run_web_search_tool(
        output_guard=PatternOutputGuard(), secret_matcher=lambda text: False,
        blocked_hosts=(), provider_factory=broken,
    )
    output = spec.handler({"query": "owasp"}, ToolContext("w", "c"))
    assert json.loads(output.content)["error"] == "search_provider_unconfigured"


# ------------------------------------------------- Iter67: the pure comparison arm


def test_sandbox_only_alone_is_a_valid_selection_and_never_in_a_default_run(tmp_path) -> None:
    """Contract (owner: worker_profiles + experiment config): `sandbox_only` alone is a
    valid run-level selection (no `general`, not a scan-only run), and a run without a
    selection never offers its card, so the default planner prompt is unchanged."""
    from base_harness.config import LoopLimits
    from base_harness.planner.iterative import (
        build_decision_messages,
        compute_budgets,
        decision_schema,
    )
    from base_harness.run_plan import load_experiment
    from base_harness.scan_selection import scoped_snapshot
    from base_harness.tools import ToolRegistry
    from base_harness.types import ExplorationState

    snapshot = worker_profiles.load_snapshot()
    assert worker_profiles.profile_selection_problem(("sandbox_only",), snapshot.profiles) == ""
    alone = worker_profiles.restrict_snapshot(snapshot, ("sandbox_only",))
    assert set(alone.profiles) == {"sandbox_only"}
    # Paired refusals: a specialist without general is still refused, arm or not.
    for refused in (("sqli_proof",), ("sandbox_only", "sqli_proof")):
        assert "must include general" in worker_profiles.profile_selection_problem(
            refused, snapshot.profiles,
        )

    default = worker_profiles.restrict_snapshot(snapshot, None)
    assert "sandbox_only" not in default.profiles
    assert set(default.profiles) == set(snapshot.profiles) - {"sandbox_only", "sandbox_recon"}
    default_field = decision_schema(ToolRegistry(), LoopLimits(), 3)["properties"]["intents"][
        "items"]["properties"]["profile_id"]
    assert "sandbox_only" not in default_field["enum"]
    assert "sandbox_only" not in {c["id"] for c in default_field["x-available_profiles"]}
    # The explicit selection still offers it (next to general, or alone).
    both = worker_profiles.restrict_snapshot(snapshot, ("general", "sandbox_only"))
    assert "sandbox_only" in decision_schema(ToolRegistry(), LoopLimits(), 3, both)[
        "properties"]["intents"]["items"]["properties"]["profile_id"]["enum"]

    # The arm-only planner is not told it runs a scan-only selection (paired: a real one is).
    spec, state = ObjectiveSpec("research"), ExplorationState("run")

    def system_prompt(selected):
        return build_decision_messages(
            spec, state, ToolRegistry(), LoopLimits(), 1,
            compute_budgets(spec, state, None, None, None), snapshot=selected,
        )[0].content

    scan_preamble = "This run permits only these specialist worker profiles"
    assert scan_preamble not in system_prompt(alone)
    assert scan_preamble in system_prompt(scoped_snapshot(snapshot, ("xss_proof",)))

    # run-plan config: the arm alone is a worker selection, not a scan-only run.
    config = tmp_path / "experiment.json"
    config.write_text(json.dumps({
        "schema_version": "experiment-1", "name": "sandbox-arm", "objective": "Map {base_url}",
        "target": {"base_url": "http://127.0.0.1:8080/", "allowed_hosts": ["127.0.0.1:8080"]},
        "worker_profiles": ["sandbox_only"],
    }), encoding="utf-8")
    cfg = load_experiment(config)
    assert cfg.worker_profiles == ("sandbox_only",)
    assert cfg.scan_profiles is None  # applied as worker_profile_ids, not scan metadata


# Live proxy fixtures: a real local upstream, a real HttpForwardProxy and real stores.

class _Upstream(BaseHTTPRequestHandler):
    seen: list[tuple[str, dict[str, str]]] = []

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        type(self).seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
        body = f"hello {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        return


@pytest.fixture
def live(tmp_path):
    _Upstream.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    authority = f"127.0.0.1:{server.server_address[1]}"
    sink = TrafficStore(tmp_path / "traffic.sqlite3")
    store = TransactionStore(durable_sink=sink)
    store.bind_worker("worker-a", "run", "intent-a")
    store.bind_worker("worker-b", "run", "intent-b")
    proxy = HttpForwardProxy(
        sink, allowed_hosts=(authority,),
        secret_capture_observer=store.observe_proxy_secret_capture,
    ).start()
    try:
        yield SimpleNamespace(
            url=f"http://{authority}", store=store, sink=sink, proxy=proxy,
        )
    finally:
        proxy.close()
        sink.close()
        server.shutdown()
        server.server_close()


def _live_sandbox(live, **kwargs):
    index = app_research.RunSecretIndexView(live.store, "run")
    return app_research.run_code_sandbox_tool(
        proxy_source=lambda: live.proxy, known_secrets=lambda: (SECRET,),
        secret_index=index, worker_binding=live.store.get_worker_binding,
        input_provider=app_research.run_sandbox_input_provider(
            live.store, known_secrets=lambda: (SECRET,), secret_index=index,
        ),
        ingest_transaction=live.store.ingest_proxy_transaction,
        **kwargs,
    )


_FETCH = """
import os, urllib.request
with urllib.request.urlopen({url!r}, timeout=10) as response:
    print(response.status, response.read().decode())
print("proxy=" + os.environ["HTTP_PROXY"])
"""


def test_sandbox_network_reaches_target_through_the_real_proxy_as_its_worker(live) -> None:
    """Contract (owner: app_research + HttpForwardProxy sessions): a networked sandbox call
    of worker-a goes through the run's real recording proxy, gets 200, and is stored in
    `traffic_entries` under worker-a's run, intent and worker IDs. The per-call credential is
    masked in output, revoked afterwards, and never makes the capture a verified sender."""
    spec = _live_sandbox(live)
    output = spec.handler(
        {"language": "python", "code": _FETCH.format(url=live.url + "/page"),
         "allow_network": True, "timeout_s": 20},
        ToolContext("worker-a", "call-1", timeout_s=60),
    )
    body = json.loads(output.content)
    assert body["status"] == "ok", body
    assert body["network_mode"] == "proxy"
    assert "200 hello /page" in body["stdout"]
    # The child saw the session only in its proxy variable; output shows it masked.
    proxy_line = next(line for line in body["stdout"].splitlines() if line.startswith("proxy="))
    assert "bh-session-" not in proxy_line and "[masked]" in proxy_line.lower()
    assert [path for path, _ in _Upstream.seen] == ["/page"]
    assert "proxy-authorization" not in _Upstream.seen[0][1]  # never forwarded upstream

    (entry,) = live.sink.search(run_id="run", worker_run_id="worker-a")
    assert entry.source == "proxy" and entry.status_code == 200
    assert entry.intent_id == "intent-a"
    assert entry.transaction_id == "call-1.http.0001"
    assert entry.record["execution"]["session_binding"] == "sandbox"
    assert entry.record["execution"]["sender_binding_verified"] is False
    assert output.child_evidence_ids == ("call-1.http.0001",)
    assert body["recorded_transaction_count"] == 1
    assert body["recorded_transactions"] == [
        {"call_id": "call-1.http.0001", "method": "GET", "url": live.url + "/page", "status": 200}
    ]
    assert live.store.get("worker-a", "call-1.http.0001") is not None
    assert live.sink.search(run_id="run", worker_run_id="worker-b") == ()
    assert live.proxy._state._sessions == {}  # revoked when the call returned

    # Iter68: report_finding can cite the proxy-recorded child transaction with quotes.
    from base_harness.tools.builtin.common.findings import report_finding_tool

    report_spec = report_finding_tool(live.store)
    report_out = report_spec.handler(
        {
            "check": "sandbox_probe",
            "verdict": "PASS",
            "title": "Page observed",
            "target": live.url + "/page",
            "rationale": "Observed 200 response via recording proxy.",
            "evidence": [
                {
                    "call_id": "call-1.http.0001",
                    "field": "/response/status",
                    "quote": "200",
                },
                {
                    "call_id": "call-1.http.0001",
                    "field": "/response/body/text",
                    "quote": "hello /page",
                },
            ],
        },
        ToolContext(
            "worker-a", "call-report",
            evidence_ids=frozenset(("call-1", *output.child_evidence_ids)),
        ),
    )
    assert not report_out.is_error, report_out.content
    assert len(report_out.findings) == 1
    assert report_out.findings[0].evidence[0].call_id == "call-1.http.0001"

    # Iter71: bare-origin target is deterministically bound to cited same-origin endpoint URLs.
    from base_harness import judge_cli

    bare_out = report_spec.handler(
        {
            "check": "sandbox_probe_bare",
            "verdict": "PASS",
            "title": "Bare origin target normalized",
            "target": live.url,
            "rationale": "Observed 200 response via recording proxy.",
            "evidence": [
                {"call_id": "call-1.http.0001", "field": "/response/status", "quote": "200"}
            ],
        },
        ToolContext(
            "worker-a", "call-report-bare",
            evidence_ids=frozenset(("call-1", *output.child_evidence_ids)),
        ),
    )
    assert not bare_out.is_error, bare_out.content
    assert bare_out.findings[0].target == live.url + "/page"
    bindings = judge_cli._target_bindings(bare_out.findings[0].target)
    assert judge_cli._bound(live.url + "/page", bindings)

    # Paired refusals at the proxy: a revoked session and a forged one are 407 and store
    # nothing; a request with no credential keeps the legacy unbound behaviour.
    user, password = live.proxy.register_session(
        worker_run_id="worker-a", parent_run_id="run", label="sandbox",
    )
    live.proxy.revoke_session(user)
    import httpx

    host = live.proxy.proxy_url.removeprefix("http://")
    for credential in (f"{user}:{password}", f"{user}:wrong", "bh-session-forged:x"):
        with httpx.Client(proxy=f"http://{credential}@{host}", timeout=5.0) as client:
            assert client.get(live.url + "/denied").status_code == 407
    assert len(live.sink.search(run_id="run")) == 1
    assert [path for path, _ in _Upstream.seen] == ["/page"]


def test_sandbox_network_fails_closed_when_the_proxy_cannot_issue_a_session(live) -> None:
    def refuse(**_kwargs):
        raise RuntimeError("proxy session capacity exhausted")

    live.proxy.register_session = refuse
    output = _live_sandbox(live).handler(
        {"language": "python", "code": _FETCH.format(url=live.url + "/x"),
         "allow_network": True},
        ToolContext("worker-a", "call-2", timeout_s=60),
    )
    assert json.loads(output.content)["error_code"] == "proxy_required"
    assert _Upstream.seen == [] and live.sink.search(run_id="run") == ()


_READ_INPUT = """
import json, os, stat
path = os.path.join("inputs", {ref!r})
print(oct(stat.S_IMODE(os.stat(path).st_mode)))
record = json.load(open(path))
print(record["request"]["url"])
try:
    open(path, "a").write("x")
except OSError as exc:
    print("write-refused", type(exc).__name__)
"""


def test_sandbox_mounts_only_the_calling_workers_own_captures(live) -> None:
    """Contract (owner: app_research input provider): `input_refs` mount the calling
    worker's own captures read-only (0400) under `inputs/`; another worker's capture of the
    same run, and an unknown ID, are refused before anything is spawned."""
    from base_harness.config import ToolLimits
    from base_harness.tools.builtin.common.http import http_tools

    request = {t.name: t for t in http_tools(live.store, ToolLimits(), proxy=live.proxy)}[
        "http_request"]
    for worker, call in (("worker-a", "tx-a"), ("worker-b", "tx-b")):
        result = request.handler({"url": f"{live.url}/{worker}"}, ToolContext(worker, call))
        assert not result.is_error
    spec = _live_sandbox(live)
    # A sandbox proxy capture of worker-a is its own capture too.
    spec.handler(
        {"language": "python", "code": _FETCH.format(url=live.url + "/sandboxed"),
         "allow_network": True},
        ToolContext("worker-a", "call-net", timeout_s=60),
    )
    sandbox_tx = next(
        e.transaction_id for e in live.sink.search(run_id="run", worker_run_id="worker-a")
        if e.transaction_id == "call-net.http.0001"
    )

    for ref, path in (("tx-a", "/worker-a"), (sandbox_tx, "/sandboxed")):
        output = spec.handler(
            {"language": "python", "code": _READ_INPUT.format(ref=ref), "input_refs": [ref]},
            ToolContext("worker-a", f"read-{ref}", timeout_s=60),
        )
        body = json.loads(output.content)
        assert body["status"] == "ok", body
        lines = body["stdout"].splitlines()
        assert len(lines) == 3, body
        assert lines[0] == "0o400"
        assert lines[1] == live.url + path
        assert lines[2].startswith("write-refused")

    spawned: list[str] = []
    original = code_sandbox_tool.run_code

    def counting(*args, **kwargs):
        spawned.append(args[0])
        return original(*args, **kwargs)

    code_sandbox_tool.run_code = counting
    try:
        other = json.loads(spec.handler(
            {"language": "python", "code": "print(1)", "input_refs": ["tx-b"]},
            ToolContext("worker-a", "read-other", timeout_s=60),
        ).content)
        unknown = json.loads(spec.handler(
            {"language": "python", "code": "print(1)", "input_refs": ["tx-none"]},
            ToolContext("worker-a", "read-unknown", timeout_s=60),
        ).content)
        # The paired allow case: worker-b mounts its own capture.
        own_b = json.loads(spec.handler(
            {"language": "python", "code": _READ_INPUT.format(ref="tx-b"),
             "input_refs": ["tx-b"]},
            ToolContext("worker-b", "read-own-b", timeout_s=60),
        ).content)
    finally:
        code_sandbox_tool.run_code = original
    assert other["status"] == "rejected" and "another worker" in other["error"]
    assert unknown["status"] == "rejected" and "unknown input_ref" in unknown["error"]
    assert spawned == ["python"]  # only worker-b's own mount reached the sandbox
    assert own_b["status"] == "ok" and own_b["stdout"].splitlines()[1] == live.url + "/worker-b"


def test_sandbox_input_with_a_run_secret_is_withheld(live) -> None:
    class _Store:
        def __init__(self, inner):
            self.inner = inner

        def record(self, run_id, transaction_id):
            return {"request": {"url": "https://t/x"}, "note": f"leak {SECRET}"}

        def get_worker_binding(self, worker_run_id):
            return ("run", "intent-a")

        traffic_store = None

    provide = app_research.run_sandbox_input_provider(
        _Store(live.store), known_secrets=lambda: (SECRET,), secret_index=None,
    )
    with pytest.raises(code_sandbox_tool.InputRefRejected, match="run secret"):
        provide("tx", ToolContext("worker-a", "c"))


def test_proxy_allow_sandbox_in_scope_post_enforces_domain_and_method(tmp_path):
    from base_harness.traffic.proxy import HttpForwardProxy, ProxyConfig
    from base_harness.traffic.store import TrafficStore

    store = TrafficStore(tmp_path / "traffic.sqlite3")
    try:
        # Default config denies sandbox POST without PolicyGuard approval.
        strict = HttpForwardProxy(
            store=store, config=ProxyConfig(), allowed_hosts=("bank.example",), guard=None,
        )
        assert strict._state.check_target_allowed(
            "POST", "https://bank.example/api/inquiries", "bank.example", 443,
            session_label="sandbox",
        ) is not None

        # Opt-in config allows in-scope sandbox POST only, still blocking out-of-scope & DELETE.
        enabled = HttpForwardProxy(
            store=store,
            config=ProxyConfig(allow_sandbox_in_scope_post=True),
            allowed_hosts=("bank.example",),
            guard=None,
        )
        assert enabled._state.check_target_allowed(
            "POST", "https://bank.example/api/inquiries", "bank.example", 443,
            session_label="sandbox",
        ) is None
        assert "outside proxy allowed_hosts" in (
            enabled._state.check_target_allowed(
                "POST", "https://evil.example/exfil", "evil.example", 443,
                session_label="sandbox",
            ) or ""
        )
        assert enabled._state.check_target_allowed(
            "DELETE", "https://bank.example/api/inquiries/1", "bank.example", 443,
            session_label="sandbox",
        ) is not None
        assert enabled._state.check_target_allowed(
            "POST", "https://bank.example/api/inquiries", "bank.example", 443,
            session_label="",
        ) is not None
    finally:
        store.close()


def test_sandbox_recon_opt_in_only_and_hybrid_preset_loads():
    from pathlib import Path

    from base_harness.run_plan import load_experiment

    default_profiles = worker_profiles.load_default_snapshot().profiles
    assert "sandbox_recon" not in default_profiles
    assert "sandbox_only" not in default_profiles

    exp_dir = Path(__file__).resolve().parents[1] / "experiments"
    for filename in (
        "bank-full-checklist-basalt-qwen4-hybrid.json",
        "bank-full-checklist-claude-cli-opus-5-5-hybrid.json",
    ):
        cfg = load_experiment(exp_dir / filename)
        assert cfg.worker_profiles is not None
        assert "sandbox_recon" in cfg.worker_profiles
        assert cfg.scan_profiles is None
        assert len(cfg.objective) <= 4000
        assert "X-Preferred-Region" not in cfg.objective


def test_sandbox_recon_hybrid_does_not_inject_specialist_only_abort_banner():
    from dataclasses import replace

    from base_harness.config import LoopLimits
    from base_harness.planner.iterative import build_decision_messages
    from base_harness.tools.registry import ToolRegistry
    from base_harness.types import ExplorationState, ObjectiveSpec

    full_snapshot = worker_profiles.load_snapshot()
    hybrid_snapshot = replace(
        full_snapshot,
        profiles={
            pid: full_snapshot.profiles[pid]
            for pid in ("sandbox_recon", "sqli_proof", "xss_proof", "bola_idor")
        },
    )
    specialist_snapshot = replace(
        full_snapshot,
        profiles={pid: full_snapshot.profiles[pid] for pid in ("sqli_proof", "xss_proof")},
    )
    spec = ObjectiveSpec("Test objective")
    state = ExplorationState(run_id="run-1")
    catalog = ToolRegistry()
    limits = LoopLimits()
    banner = "This run permits only these specialist worker profiles:"

    hybrid_messages = build_decision_messages(
        spec, state, catalog, limits, 1, (4, 8, 12, 4), snapshot=hybrid_snapshot,
    )
    assert banner not in hybrid_messages[0].content

    specialist_messages = build_decision_messages(
        spec, state, catalog, limits, 1, (4, 8, 12, 4), snapshot=specialist_snapshot,
    )
    assert banner in specialist_messages[0].content


def test_report_finding_rebinds_outer_code_sandbox_call_id(live):
    from base_harness.tools.builtin.common.findings import report_finding_tool

    spec = _live_sandbox(live)
    multi_fetch = (
        "import urllib.request\n"
        f"for p in ('/alpha', '/beta'):\n"
        f"    print(urllib.request.urlopen({live.url!r} + p).status)\n"
    )
    single_out = spec.handler(
        {
            "language": "python",
            "code": _FETCH.format(url=live.url + "/only"),
            "allow_network": True,
        },
        ToolContext("worker-a", "sb-single", timeout_s=60),
    )
    multi_out = spec.handler(
        {"language": "python", "code": multi_fetch, "allow_network": True},
        ToolContext("worker-a", "sb-multi", timeout_s=60),
    )
    assert single_out.child_evidence_ids == ("sb-single.http.0001",)
    assert multi_out.child_evidence_ids == ("sb-multi.http.0001", "sb-multi.http.0002")

    report = report_finding_tool(live.store)
    ev_ids = frozenset((
        "sb-single", "sb-multi", *single_out.child_evidence_ids, *multi_out.child_evidence_ids
    ))

    # 1. Single child -> deterministically rebounds outer call_id to .http.0001.
    out1 = report.handler(
        {
            "check": "header_check",
            "verdict": "FAIL",
            "title": "Single child rebind",
            "target": live.url + "/only",
            "rationale": "observed",
            "evidence": [{"call_id": "sb-single", "field": "/response/status", "quote": "200"}],
        },
        ToolContext("worker-a", "rep-1", ev_ids),
    )
    assert not out1.is_error, out1.content
    assert out1.findings[0].evidence[0].call_id == "sb-single.http.0001"
    assert "sb-single -> sb-single.http.0001" in out1.content

    # 2. Multi-child disambiguated by target URL -> rebounds to matching .http.0002.
    out2 = report.handler(
        {
            "check": "header_check",
            "verdict": "FAIL",
            "title": "Target disambiguated rebind",
            "target": live.url + "/beta",
            "rationale": "observed",
            "evidence": [{"call_id": "sb-multi", "field": "/response/status", "quote": "200"}],
        },
        ToolContext("worker-a", "rep-2", ev_ids),
    )
    assert not out2.is_error, out2.content
    assert out2.findings[0].evidence[0].call_id == "sb-multi.http.0002"

    # 3. Multi-child ambiguous on FAIL (bare origin target) -> rejected with explicit child IDs.
    out3 = report.handler(
        {
            "check": "header_check",
            "verdict": "FAIL",
            "title": "Ambiguous outer call_id",
            "target": live.url,
            "rationale": "observed",
            "evidence": [{"call_id": "sb-multi", "field": "/response/status", "quote": "200"}],
        },
        ToolContext("worker-a", "rep-3", ev_ids),
    )
    assert out3.is_error
    assert "sb-multi.http.0001" in out3.content and "sb-multi.http.0002" in out3.content
