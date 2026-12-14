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
from pathlib import Path

import pytest

from base_harness import app_research, worker_profiles
from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.run_notes import RECORD_RUN_NOTE_TOOL
from base_harness.safety import PatternOutputGuard
from base_harness.tools.builtin.common import code_sandbox_tool
from base_harness.tools.code_sandbox import SandboxResult, SandboxStatus
from base_harness.tools.web_search import SearchResult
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


def test_general_gains_web_search_but_never_the_sandbox() -> None:
    snapshot = worker_profiles.load_snapshot()
    general = snapshot.profiles["general"].allowed_tools or ()
    assert "web_search" in general and "code_sandbox" not in general
    listing_sandbox = {
        pid for pid, p in snapshot.profiles.items()
        if p.allowed_tools is None or "code_sandbox" in p.allowed_tools
    }
    assert listing_sandbox == {"sandbox_only"}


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


def test_general_worker_receives_web_search_but_not_the_sandbox(tmp_path, monkeypatch):
    worker, _, _ = _run(tmp_path, monkeypatch, [], profile_id="general")
    names = _tool_names(worker)
    assert "web_search" in names and "code_sandbox" not in names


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
