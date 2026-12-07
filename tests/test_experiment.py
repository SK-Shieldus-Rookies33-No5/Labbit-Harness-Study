"""experiment-1 계약·러너 검증. 네트워크·실제 모델·.env 없이 동작한다."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread

import pytest

import base_harness.run_plan as exp
from base_harness.config import HarnessConfig, ModelConfig
from base_harness.errors import ConfigError
from base_harness.run_db import RunDB
from base_harness.run_plan import ExperimentError, load_experiment, run_experiment
from base_harness.types import FinishReason, Message, ModelResponse, ObjectiveOutcome, ToolCall

ROOT = Path(__file__).resolve().parent.parent
BASE = {
    "schema_version": "experiment-1",
    "name": "t1",
    "objective": "Audit {base_url}/",
    "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1:9"]},
    "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
    "provider_file": "prov/p.json",
    "output": {"dir": "out"},
}


def test_lifecycle_returns_current_snapshot_if_cancel_does_not_settle() -> None:
    calls = []
    current_snapshot = object()

    class Manager:
        def start_run(self, spec, *, run_id, background):
            calls.append(("start", run_id, background))

        def wait(self, run_id, *, timeout_s):
            calls.append(("wait", timeout_s))
            raise TimeoutError("still running")

        def cancel_run(self, run_id, *, reason):
            calls.append(("cancel", reason))

        def get_snapshot(self, run_id):
            calls.append(("snapshot", run_id))
            return current_snapshot

    assert exp.CANCEL_WAIT_TIMEOUT_S == 15.0
    assert exp._run_lifecycle(Manager(), object(), "run", 3.0) is current_snapshot
    assert calls == [
        ("start", "run", True),
        ("wait", 3.0),
        ("cancel", "TimeoutError: stop requested"),
        ("wait", exp.CANCEL_WAIT_TIMEOUT_S),
        ("snapshot", "run"),
    ]


def write(tmp_path: Path, data, name="exp.json") -> Path:
    path = tmp_path / name
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return path


def mutated(**changes):
    data = copy.deepcopy(BASE)
    for key, value in changes.items():
        data[key] = value
    return data


def test_general_only_worker_profiles_reject_specialist_guidance(tmp_path):
    # T20: general no longer carries sqli tools, so sqli guidance needs sqli_proof.
    with pytest.raises(ExperimentError, match=r"\$\.worker_profiles.*must include sqli_proof"):
        load_experiment(
            write(tmp_path, mutated(worker_profiles=["general"], planner_guidance=["sqli"]))
        )
    cfg = load_experiment(write(tmp_path, mutated(planner_guidance=["sqli"]), "omitted.json"))
    assert cfg.worker_profiles is None
    assert cfg.planner_guidance == ("sqli",)


_GUIDANCE_PROFILE = {
    "bola": "bola_idor",
    "sqli": "sqli_proof",
    "xss": "xss_proof",
    "file_download": "file_download_proof",
}


@pytest.mark.parametrize(
    "path", sorted((ROOT / "experiments").glob("*.json")), ids=lambda p: p.name
)
def test_every_shipped_experiment_loads_with_guidance_profiles(path):
    # T22
    try:
        cfg = load_experiment(path)
    except ExperimentError as exc:
        if "existing sqlmap.py" not in str(exc):
            raise
        # private sqlmap path is machine-specific; check the declared pair from the raw JSON
        raw = json.loads(path.read_text(encoding="utf-8"))
        for family in raw.get("planner_guidance", []):
            assert _GUIDANCE_PROFILE[family] in raw["worker_profiles"]
        return
    if cfg.worker_profiles is not None:
        for family in cfg.planner_guidance:
            assert _GUIDANCE_PROFILE[family] in cfg.worker_profiles


def test_bola_coverage_requires_selected_bola_profile(tmp_path):
    coverage = {"bola": {"methods": ["GET"]}}
    with pytest.raises(ExperimentError, match=r"\$\.worker_profiles.*bola_idor"):
        load_experiment(
            write(
                tmp_path,
                mutated(worker_profiles=["xss_proof"], coverage_checks=coverage),
            )
        )

    selected = load_experiment(
        write(
            tmp_path,
            mutated(worker_profiles=["xss_proof", "bola_idor"], coverage_checks=coverage),
        )
    )
    assert selected.scan_enabled("bola_idor")
    assert selected.coverage_checks == coverage

    legacy = load_experiment(write(tmp_path, mutated(coverage_checks=coverage)))
    assert legacy.scan_profiles is None
    assert legacy.coverage_checks == coverage


def test_file_download_profile_is_strict_and_round_trips(tmp_path):
    data = mutated(
        file_download={
            "target_path": "/etc/passwd",
            "max_depth": 3,
            "expected_markers": ["root:", ":0:0:"],
        }
    )
    cfg = load_experiment(write(tmp_path, data))
    assert cfg.file_download is not None
    assert cfg.file_download.probes()[0] == "/etc/passwd"
    assert cfg.to_dict()["file_download"] == data["file_download"]
    assert (
        load_experiment(
            write(tmp_path, mutated(file_download={"target_path": "/etc/passwd"}))
        ).file_download.expected_markers
        == ()
    )
    with pytest.raises(ExperimentError, match="file_download"):
        load_experiment(
            write(tmp_path, mutated(file_download={"target_path": "/etc/passwd", "unknown": True}))
        )


def test_xss_browser_requires_explicit_repeat_safe_exact_scope(tmp_path):
    browser = {
        "enabled": True,
        "repeat_safe_get_confirmed": True,
        "target_urls": ["http://127.0.0.1:9/"],
        "static_paths": ["/assets/app.js"],
        "repeat_safe_query_paths": [
            {"path": "/api/notices/search", "parameter_names": ["keyword"]},
        ],
        "external_static_origins": [
            "https://fonts.googleapis.com", "https://fonts.gstatic.com",
        ],
    }
    cfg = load_experiment(
        write(tmp_path, mutated(scan_profiles=["xss_proof"], xss_browser=browser))
    )
    assert cfg.to_dict()["xss_browser"] == browser
    signer_browser = {**browser, "local_signer_status": True}
    signer = load_experiment(write(
        tmp_path, mutated(scan_profiles=["xss_proof"], xss_browser=signer_browser),
        "signer.json",
    ))
    assert signer.xss_browser is not None and signer.xss_browser.local_signer_status is True
    assert signer.to_dict()["xss_browser"] == signer_browser
    assert load_experiment(write(tmp_path, mutated())).xss_browser is None
    without_queries = {key: value for key, value in browser.items() if key != "repeat_safe_query_paths"}
    assert load_experiment(
        write(tmp_path, mutated(xss_browser=without_queries), "without-queries.json")
    ).to_dict()["xss_browser"]["repeat_safe_query_paths"] == []
    without_external = {key: value for key, value in browser.items() if key != "external_static_origins"}
    assert load_experiment(
        write(tmp_path, mutated(xss_browser=without_external), "without-external.json")
    ).to_dict()["xss_browser"]["external_static_origins"] == []

    invalid = (
        {**browser, "local_signer_status": "true"},
        {**browser, "enabled": False},
        {**browser, "repeat_safe_get_confirmed": False},
        {**browser, "target_urls": ["http://other.test/"]},
        {**browser, "target_urls": ["http://127.0.0.1:9/?q=1"]},
        {**browser, "static_paths": ["/api/accounts"]},
        {**browser, "static_paths": ["/assets/../app.js"]},
        {**browser, "repeat_safe_query_paths": ["/api/search"]},
        {**browser, "repeat_safe_query_paths": [
            {"path": "/api/../accounts", "parameter_names": ["q"]},
        ]},
        {**browser, "repeat_safe_query_paths": [
            {"path": "/api/search?q=1", "parameter_names": ["q"]},
        ]},
        {**browser, "repeat_safe_query_paths": [
            {"path": "/api/search", "parameter_names": ["*"]},
        ]},
        {**browser, "external_static_origins": ["http://fonts.googleapis.com"]},
        {**browser, "external_static_origins": ["https://fonts.googleapis.com/css"]},
        {**browser, "external_static_origins": ["https://fonts.gstatic.com"] * 2},
        {**browser, "external_static_origins": [
            f"https://font{i}.example.test" for i in range(5)
        ]},
    )
    for index, value in enumerate(invalid):
        with pytest.raises(ExperimentError, match=r"\$\.xss_browser"):
            load_experiment(write(tmp_path, mutated(xss_browser=value), f"bad-{index}.json"))
    with pytest.raises(ExperimentError, match=r"xss_proof"):
        load_experiment(write(tmp_path, mutated(scan_profiles=["sqli_proof"], xss_browser=browser)))
    with pytest.raises(ExperimentError, match="UI-only"):
        run_experiment(cfg, model=object())
    assert not cfg.output_dir.exists()


def test_xss_customer_get_targets_are_exact_and_second_origin_only(tmp_path):
    target = {
        "base_url": "https://bank.example:8443/",
        "allowed_hosts": ["bank.example:8443", "bank.example:443"],
    }
    admin = "https://bank.example:8443/console/inquiries"
    customer = "https://bank.example/support/inquiry"
    browser = {
        "enabled": True, "repeat_safe_get_confirmed": True,
        "target_urls": [admin], "customer_target_urls": [customer],
    }
    cfg = load_experiment(write(tmp_path, mutated(
        target=target, scan_profiles=["xss_proof"], xss_browser=browser,
    )))
    assert cfg.xss_browser is not None
    assert cfg.xss_browser.customer_target_urls == (customer,)
    assert cfg.to_dict()["xss_browser"] == {
        **browser, "static_paths": [], "repeat_safe_query_paths": [],
        "external_static_origins": [],
    }
    invalid = (
        [admin], [customer + "?q=1"], [customer + "#top"],
        ["https://evil.example/support"], ["https://user:pass@bank.example/support"],
        [customer, customer], [customer, "https://bank.example:9443/other"],
        ["https://bank.example/support/../admin"],
        ["https://bank.example/support%2Finquiry"],
        [customer + "/" * 3000], "not-a-list",
    )
    for index, urls in enumerate(invalid):
        with pytest.raises(ExperimentError, match="customer_target_urls"):
            load_experiment(write(tmp_path, mutated(
                target=target, scan_profiles=["xss_proof"],
                xss_browser={**browser, "customer_target_urls": urls},
            ), f"invalid-customer-{index}.json"))


def test_private_sqlmap_is_explicit_and_target_scoped(tmp_path):
    scanner = tmp_path / "sqlmap.py"
    scanner.write_text("# fixture\n")
    settings = {
        "executable": "sqlmap.py", "max_requests": 40, "timeout_s": 540,
        "approval_url": "http://127.0.0.1:9/*", "methods": ["GET", "POST"],
        "max_calls": 1,
    }
    cfg = load_experiment(write(tmp_path, mutated(private_tools={"sqlmap_sqli_scan": settings})))
    assert cfg.private_sqlmap is not None
    assert cfg.private_sqlmap.executable == scanner
    assert cfg.to_dict()["private_tools"]["sqlmap_sqli_scan"]["max_requests"] == 40
    with pytest.raises(ExperimentError, match="approval was not granted"):
        run_experiment(cfg, model=object())
    invalid = dict(settings, approval_url="http://other.test/*")
    with pytest.raises(ExperimentError, match="approval_url"):
        load_experiment(write(tmp_path, mutated(private_tools={"sqlmap_sqli_scan": invalid})))


def test_private_sqlmap_call_count_is_unbounded_and_request_cap_is_200(tmp_path):
    (tmp_path / "sqlmap.py").write_text("# fixture\n")
    settings = {
        "executable": "sqlmap.py", "approval_url": "http://127.0.0.1:9/*", "methods": ["GET"],
    }

    def load(**changes):
        return load_experiment(write(
            tmp_path, mutated(private_tools={"sqlmap_sqli_scan": {**settings, **changes}})
        )).private_sqlmap

    defaults = load()
    assert (defaults.max_calls, defaults.max_requests) == (1, 40)
    # One scan per input: the author sets the call count, as for pentest_oracle.
    assert load(max_calls=11).max_calls == 11
    assert load(max_calls=250).max_calls == 250
    assert load(max_requests=200).max_requests == 200
    for invalid, path in (
        ({"max_calls": 0}, "max_calls"), ({"max_calls": True}, "max_calls"),
        ({"max_requests": 201}, "max_requests"), ({"max_requests": 0}, "max_requests"),
    ):
        with pytest.raises(ExperimentError, match=rf"sqlmap_sqli_scan\.{path}"):
            load(**invalid)


def test_private_sqlmap_reaches_only_sqli_proof_worker(tmp_path):
    (tmp_path / "sqlmap.py").write_text("# fixture\n")
    data = mutated(private_tools={"sqlmap_sqli_scan": {
        "executable": "sqlmap.py", "approval_url": "http://127.0.0.1:9/*",
        "methods": ["GET"],
    }})

    class Model:
        worker_tools = None

        def __init__(self, profile_id="sqli_proof"):
            self.profile_id = profile_id

        def complete(self, messages, tools):
            try:
                state = json.loads(messages[-1].content)
            except ValueError:
                state = None
            if isinstance(state, dict) and state.get("mode") == "finalize":
                answer = {"summary": "No scan performed", "objective_outcome": "incomplete"}
            elif isinstance(state, dict) and state.get("round_index") == 1:
                answer = {"action": "continue", "summary": "proof", "intents": [{
                    "id": "proof", "profile_id": self.profile_id, "intent": "proof",
                    "task": "inspect available tools", "instructions": "no scan",
                    "max_steps": 2, "max_tool_calls": 1,
                }]}
            elif isinstance(state, dict) and "round_index" in state:
                answer = {"action": "complete", "proposed_outcome": "achieved",
                    "summary": "done", "intents": []}
            else:
                self.worker_tools = {item["function"]["name"] for item in tools}
                answer = "done"
            return ModelResponse(Message("assistant", json.dumps(answer) if isinstance(answer, dict)
                                         else answer), FinishReason.STOP)

    model = Model("sqli_proof")
    run_experiment(load_experiment(write(tmp_path, data)), model=model,
                   auto_approve_in_scope=True, capture_model_exchanges=False)
    assert "sqlmap_sqli_scan" in model.worker_tools
    general = Model("general")
    run_experiment(load_experiment(write(tmp_path, data, "general.json")), model=general,
                   auto_approve_in_scope=True, capture_model_exchanges=False)
    assert "sqlmap_sqli_scan" not in (general.worker_tools or set())


def test_objective_env_values_reach_model_but_not_effective_config(tmp_path, monkeypatch):
    data = mutated(objective="Audit {base_url} as {{ENV:TEST_AUDIT_USER}}")
    cfg = load_experiment(write(tmp_path, data))
    with pytest.raises(ExperimentError, match="TEST_AUDIT_USER is missing"):
        run_experiment(cfg, model=object())
    monkeypatch.setenv("TEST_AUDIT_USER", "private-fixture-user")
    class Capturing(Scripted):
        seen_secret = False

        def complete(self, messages, tools):
            self.seen_secret |= any("private-fixture-user" in item.content for item in messages)
            return super().complete(messages, tools)

    model = Capturing()
    result = run_experiment(cfg, model=model, capture_model_exchanges=False)
    assert model.seen_secret
    effective = result.effective_config_path.read_text()
    assert "private-fixture-user" not in effective
    assert "{{ENV:TEST_AUDIT_USER}}" in effective


class Scripted:
    """플래너: 1라운드 intent 1개 → 2라운드 complete. 워커: 도구 없이 텍스트(네트워크 없음)."""

    def __init__(
        self, base_url: str = "http://127.0.0.1:9", assessment: str = "incomplete"
    ) -> None:
        self.base = base_url
        self.assessment = assessment

    def complete(self, messages, tools):
        if messages[0].content.startswith("Revise one permission application"):
            return ModelResponse(
                Message(
                    "assistant",
                    json.dumps(
                        {
                            "request_index": 0,
                            "operation": "remove_query",
                            "max_calls": 1,
                        }
                    ),
                ),
                FinishReason.STOP,
            )
        try:
            state = json.loads(messages[-1].content)
        except ValueError:
            state = None
        if isinstance(state, dict) and state.get("mode") == "finalize":
            assert not tools
            content = json.dumps(
                {"summary": "Fixture summary", "objective_outcome": self.assessment}
            )
            return ModelResponse(Message("assistant", content), FinishReason.STOP)
        if isinstance(state, dict) and "round_index" in state:
            if state["round_index"] == 1:
                decision = {
                    "action": "continue",
                    "summary": "probe",
                    "intents": [
                        {
                            "id": "probe",
                            "profile_id": "general",
                            "intent": "probe",
                            "target": f"{self.base}/",
                            "task": "look",
                            "instructions": "answer without tools",
                            "max_steps": 2,
                            "max_tool_calls": 1,
                        }
                    ],
                }
            else:
                decision = {"action": "complete", "proposed_outcome": "achieved",
                    "summary": "done", "intents": []}
            return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)
        return ModelResponse(Message("assistant", "nothing to do"), FinishReason.STOP)


class PermissionScripted(Scripted):
    def __init__(self, request_url: str) -> None:
        super().__init__()
        self.request_url = request_url
        self.worker_calls = 0

    def complete(self, messages, tools):
        try:
            state = json.loads(messages[-1].content)
        except ValueError:
            state = None
        if isinstance(state, dict) and state.get("round_index") == 1:
            response = super().complete(messages, tools)
            decision = json.loads(response.message.content)
            decision["permission_requests"] = [
                {
                    "tool": "http_request",
                    "method": "GET",
                    "url": self.request_url,
                    "max_calls": 2,
                }
            ]
            decision["permission_intents"] = {"0": ["probe"]}
            return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)
        if state is None:
            self.worker_calls += 1
        return super().complete(messages, tools)


def test_planner_permission_is_reviewed_before_worker(tmp_path):
    cfg = load_experiment(write(tmp_path, BASE))
    model = PermissionScripted("http://127.0.0.1:9/*")
    requests = []
    run_experiment(
        cfg,
        capture_model_exchanges=False,
        model=model,
        permission_reviewer=lambda items: requests.extend(items) or True,
    )
    assert len(requests) == 1
    assert requests[0].url == "http://127.0.0.1:9/*"
    assert model.worker_calls == 1


def test_planner_permission_cannot_expand_allowed_hosts(tmp_path):
    cfg = load_experiment(write(tmp_path, BASE))
    model = PermissionScripted("http://other.test/*")
    requests = []
    result = run_experiment(
        cfg,
        capture_model_exchanges=False,
        model=model,
        permission_reviewer=lambda items: requests.extend(items) or True,
    )
    assert not requests
    assert model.worker_calls == 0
    assert result.status == "completed"


def test_denied_planner_permission_does_not_start_worker(tmp_path):
    cfg = load_experiment(write(tmp_path, BASE))
    model = PermissionScripted("http://127.0.0.1:9/*")
    result = run_experiment(
        cfg, capture_model_exchanges=False, model=model, permission_reviewer=lambda items: False
    )
    assert model.worker_calls == 0
    assert result.status == "completed"


def test_invalid_query_permission_is_revised_reviewed_and_resumed(tmp_path):
    cfg = load_experiment(write(tmp_path, BASE))
    model = PermissionScripted("http://127.0.0.1:9/*?token=PRIVATE_MARKER")
    reviewed = []
    result = run_experiment(
        cfg,
        capture_model_exchanges=False,
        model=model,
        permission_reviewer=lambda items: reviewed.extend(items) or True,
    )
    assert model.worker_calls == 1
    assert [item.url for item in reviewed] == ["http://127.0.0.1:9/*"]
    assert result.stop_reason == "permission_recovery_completed"
    archive = RunDB(Path(result.events_path))
    decisions = [
        event["data"]
        for event in archive.events(result.run_id)
        if event["event"] == "permission_decision"
    ]
    assert [item["approved"] for item in decisions] == [False, True]
    assert b"PRIVATE_MARKER" not in Path(result.events_path).read_bytes()


def test_reviewer_requests_one_revision_then_approves_same_task(tmp_path):
    cfg = load_experiment(write(tmp_path, BASE))
    model = PermissionScripted("http://127.0.0.1:9/*")
    seen = []

    def reviewer(items, details=None):
        seen.append((items, details))
        return "request_revision" if len(seen) == 1 else True

    result = run_experiment(
        cfg, capture_model_exchanges=False, model=model, permission_reviewer=reviewer
    )
    assert result.stop_reason == "permission_recovery_completed"
    assert model.worker_calls == 1
    assert len(seen) == 2
    assert seen[0][1] is None
    assert seen[1][1]["comparison"] == "narrower"
    assert seen[1][1]["candidate"]["url"] == "http://127.0.0.1:9/*"


def test_shipped_run_path_resumes_A_B_C_with_pinned_documents(tmp_path):
    cfg = load_experiment(write(tmp_path, mutated(
        budgets={"max_rounds": 1, "max_intents_per_round": 3, "max_concurrency": 1}
    )))
    b_done = Event()

    class ABCModel(PermissionScripted):
        def complete(self, messages, tools):
            try:
                state = json.loads(messages[-1].content)
            except ValueError:
                state = None
            if isinstance(state, dict) and state.get("round_index") == 1:
                response = super().complete(messages, tools)
                decision = json.loads(response.message.content)
                decision["intents"].extend([
                    {"id": "B", "intent": "compare", "task": "compare pinned inputs",
                     "instructions": "compare", "max_steps": 2,
                     "max_tool_calls": 0, "profile_id": "document_comparison",
                     "inputs": ["before", "after"]},
                    {"id": "C", "intent": "summarize A", "task": "summarize A",
                     "instructions": "summarize", "max_steps": 2,
                     "max_tool_calls": 0, "profile_id": "general",
                     "depends_on": ["probe"]},
                ])
                return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)
            response = super().complete(messages, tools)
            if any("Pinned document inputs" in message.content for message in messages):
                b_done.set()
            return response

    model = ABCModel("http://127.0.0.1:9/*?token=PRIVATE_MARKER")

    def reviewer(items, details=None):
        assert details is not None and b_done.wait(2)
        assert [item.url for item in items] == ["http://127.0.0.1:9/*"]
        return True

    result = run_experiment(
        cfg,
        capture_model_exchanges=False,
        model=model,
        permission_reviewer=reviewer,
        documents={"before": b"private-before", "after": b"private-after"},
    )
    assert result.stop_reason == "permission_recovery_completed"
    events = RunDB(Path(result.events_path)).events(result.run_id)
    assert [event["intent_id"] for event in events
            if event["event"] == "intent_completed"] == ["B", "probe", "C"]
    assert [event["data"]["approval_mode"] for event in events
            if event["event"] == "permission_decision" and "approval_mode" in event["data"]] == [
                "interactive"
            ]
    assert b"private-before" not in Path(result.events_path).read_bytes()


def test_auto_mode_records_revised_approval_mode(tmp_path):
    cfg = load_experiment(write(tmp_path, BASE))
    model = PermissionScripted("http://127.0.0.1:9/*?token=PRIVATE_MARKER")
    result = run_experiment(
        cfg, capture_model_exchanges=False, model=model, auto_approve_in_scope=True
    )
    assert result.stop_reason == "permission_recovery_completed"
    approvals = [event["data"] for event in RunDB(Path(result.events_path)).events(result.run_id)
                 if event["event"] == "permission_decision" and event["data"].get("approved")]
    assert len(approvals) == 1 and approvals[0]["approval_mode"] == "auto_in_scope"


@pytest.mark.parametrize(
    ("request_url", "starts_worker"),
    [
        ("http://127.0.0.1:9/*", True),
        ("http://other.test/*", False),
    ],
)
def test_auto_approve_flag_respects_allowed_hosts(tmp_path, request_url, starts_worker):
    cfg = load_experiment(write(tmp_path, BASE))
    model = PermissionScripted(request_url)
    result = run_experiment(
        cfg, capture_model_exchanges=False, model=model, auto_approve_in_scope=True
    )
    assert (model.worker_calls == 1) is starts_worker
    record = json.loads(result.effective_config_path.read_text("utf-8"))
    assert record["permission_approval"] == "auto_in_scope"
    decision = [
        event["data"]
        for event in RunDB(Path(result.events_path)).events(result.run_id)
        if event["event"] == "permission_decision"
    ][0]
    assert decision["approved"] is starts_worker
    if not starts_worker:
        assert decision["reason_code"] == "url_scope_rejected"
        assert decision["request_index"] == 0


def test_run_parser_accepts_auto_approve_flag_only_for_run():
    parser = exp.build_parser()
    args = parser.parse_args(
        ["run", "experiments/bank-file-download.json", "--auto-approve-in-scope"]
    )
    assert args.auto_approve_in_scope is True
    with pytest.raises(SystemExit):
        parser.parse_args(
            ["check", "experiments/bank-file-download.json", "--auto-approve-in-scope"]
        )


def test_run_cli_pins_document_argument(tmp_path, monkeypatch):
    config = write(tmp_path, BASE)
    document = tmp_path / "before.txt"
    document.write_text("private CLI input", encoding="utf-8")
    received = []

    def run_with_model(cfg, **kwargs):
        received.append(kwargs.get("documents"))
        return run_experiment(cfg, capture_model_exchanges=False, model=Scripted(), **kwargs)

    monkeypatch.setattr(exp, "run_experiment", run_with_model)
    exp.main(["run", str(config), "--document", f"before={document}"])
    assert received == [{"before": b"private CLI input"}]


def test_valid_load_and_path_resolution_from_other_cwd(tmp_path, monkeypatch):
    sub = tmp_path / "cfgs"
    sub.mkdir()
    path = write(sub, BASE)
    other = tmp_path / "elsewhere"
    other.mkdir()
    monkeypatch.chdir(other)
    cfg = load_experiment(path)
    assert cfg.name == "t1"
    assert cfg.provider_file == (sub / "prov/p.json").resolve()
    assert cfg.output_dir == (sub / "out").resolve()
    assert cfg.constraints.max_rounds == 3 and cfg.loop.max_steps == 12  # 기본값
    assert cfg.to_dict()["budgets"]["max_rounds"] == 3


def test_baseline_file_is_valid_and_uses_fixture():
    cfg = load_experiment(ROOT / "experiments" / "local-baseline.json")
    assert cfg.target.base_url == "http://127.0.0.1:8080/"
    assert cfg.provider_file == (ROOT / "providers" / "basalt.json").resolve()
    assert cfg.output_dir == (ROOT / "runs/experiments/local-baseline").resolve()


def test_time_limited_baseline_file_uses_automatic_rounds():
    cfg = load_experiment(ROOT / "experiments" / "time-limited-baseline.json")
    assert cfg.constraints.max_rounds == 0
    assert cfg.constraints.max_run_seconds == 600


def test_bank_download_experiment_is_valid_and_time_limited():
    cfg = load_experiment(ROOT / "experiments" / "bank-file-download.json")
    assert cfg.target.base_url == "https://bank.ctype.cloud/"
    assert cfg.constraints.max_rounds == 0
    assert cfg.constraints.max_run_seconds == 3600
    assert cfg.file_download is not None
    assert cfg.file_download.target_path == "/etc/passwd"


def test_time_limited_experiment_can_disable_round_cap(tmp_path):
    path = write(
        tmp_path,
        mutated(
            budgets={"max_rounds": 0},
            timeouts={"run_s": 600, "finalize_reserve_s": 90},
        ),
    )
    cfg = load_experiment(path)
    assert cfg.constraints.max_rounds == 0
    assert cfg.constraints.max_run_seconds == 600
    assert cfg.to_dict()["budgets"]["max_rounds"] == 0


def test_automatic_rounds_require_run_timeout(tmp_path):
    path = write(
        tmp_path,
        mutated(budgets={"max_rounds": 0}, timeouts={"run_s": None}),
    )
    with pytest.raises(ExperimentError, match="max_rounds=0 requires max_run_seconds"):
        load_experiment(path)


@pytest.mark.parametrize(
    ("data", "needle"),
    [
        (mutated(extra=1), "unknown field"),
        (mutated(budgets={"max_rounds": 2, "bogus": 1}), "$.budgets"),
        (mutated(loop={"max_steps": 2, "x": 1}), "$.loop"),
        (
            mutated(
                target={
                    "base_url": "http://x.invalid/",
                    "allowed_hosts": ["x.invalid"],
                    "kind": "url",
                }
            ),
            "unknown field",
        ),
        (mutated(budgets={"max_rounds": "3"}), "$.budgets.max_rounds"),
        (mutated(budgets={"max_rounds": True}), "must be an integer"),
        (mutated(budgets={"max_rounds": None}), "must be an integer"),
        (mutated(budgets={"max_rounds": -1}), "out of range"),
        (mutated(budgets={"max_concurrency": 99}), "out of range"),
        (mutated(budgets={"stop_on_worker_failure": 1}), "true or false"),
        (mutated(timeouts={"tool_s": -1}), "$.timeouts.tool_s"),
        (mutated(timeouts={"run_wait_s": True}), "finite number"),
        (mutated(mode="live"), "unknown field"),
        (mutated(schema_version="experiment-2"), "$.schema_version"),
        (mutated(name="bad name"), "$.name"),
        (mutated(objective="  "), "blank"),
        (
            mutated(
                target={
                    "base_url": "http://x.invalid",
                    "allowed_hosts": ["y"],
                }
            ),
            "allowed_hosts",
        ),
        (
            mutated(
                target={
                    "base_url": "http://x.invalid",
                }
            ),
            "missing required",
        ),
    ],
)
def test_invalid_configs_are_rejected_with_path(tmp_path, data, needle):
    path = write(tmp_path, data)
    with pytest.raises(ExperimentError) as err:
        load_experiment(path)
    assert needle in str(err.value) and str(path.resolve()) in str(err.value)


def test_missing_required_invalid_json_duplicate_and_missing_file(tmp_path):
    data = mutated()
    del data["objective"]
    with pytest.raises(ExperimentError, match="missing required"):
        load_experiment(write(tmp_path, data))
    with pytest.raises(ExperimentError, match="invalid JSON"):
        load_experiment(write(tmp_path, "{not json"))
    with pytest.raises(ExperimentError, match="duplicate key"):
        load_experiment(write(tmp_path, '{"name": "a", "name": "b"}'))
    with pytest.raises(ExperimentError, match="not found"):
        load_experiment(tmp_path / "nope.json")


def test_provider_failure_happens_before_any_run_artifact(tmp_path, monkeypatch):
    def no_provider(cls, *a, **k):
        raise ConfigError("no model provider file selected")

    monkeypatch.setattr(exp.HarnessConfig, "from_env", classmethod(no_provider))
    monkeypatch.setattr(exp, "Harness", lambda *a, **k: pytest.fail("Harness built too early"))
    cfg = load_experiment(write(tmp_path, BASE))
    with pytest.raises(ConfigError, match="no model provider file selected"):
        run_experiment(cfg)
    assert not (tmp_path / "out").exists()


def test_provider_precedence_cli_over_config_over_env(tmp_path, monkeypatch):
    cfg = load_experiment(write(tmp_path, BASE))
    seen: list[object] = []

    def fake_from_env(cls, *a, provider_file=None, **k):
        seen.append(provider_file)
        raise ConfigError("stop")

    monkeypatch.setattr(exp.HarnessConfig, "from_env", classmethod(fake_from_env))
    for kwargs in ({"provider_file": tmp_path / "cli.json"}, {}):
        with pytest.raises(ConfigError):
            run_experiment(cfg, **kwargs)
    assert seen[0] == (tmp_path / "cli.json").resolve()
    assert seen[1] == (tmp_path / "prov/p.json").resolve()
    no_provider = mutated()
    del no_provider["provider_file"]
    cfg_env = load_experiment(write(tmp_path, no_provider, "env.json"))
    with pytest.raises(ConfigError):
        run_experiment(cfg_env)
    assert seen[2] is None  # 환경 LLM_PROVIDER_FILE 로 넘긴다(from_env 가 해석)


def test_run_with_injected_model_and_redacted_effective_config(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "super-secret-key-value")
    cfg = load_experiment(write(tmp_path, BASE))
    result = run_experiment(
        cfg, capture_model_exchanges=False, model=Scripted(), out_dir=tmp_path / "override"
    )
    assert result.objective_outcome is ObjectiveOutcome.INCOMPLETE and result.exit_code == 2
    assert result.settlement["reason"] == "criteria_unspecified"
    assert result.run_dir == (tmp_path / "override" / result.run_id).resolve()
    text = result.effective_config_path.read_text(encoding="utf-8")
    assert "super-secret-key-value" not in text and "api_key" not in text
    data = json.loads(text)
    assert data["run_id"] == result.run_id and data["output"]["dir"].endswith("override")
    assert data["provider_selection"]["source"] == "config"
    assert not (tmp_path / "out").exists()  # out_dir 인자가 output.dir 을 덮어쓴다


def test_auto_criteria_flag_adopts_inventory_criteria_before_run(tmp_path):
    cfg = load_experiment(
        write(tmp_path, mutated(objective="Audit {base_url}/", auto_criteria=True))
    )
    assert cfg.auto_criteria is True
    original = cfg.source.read_bytes()
    result = run_experiment(cfg, capture_model_exchanges=False, model=Scripted())
    record = json.loads(result.effective_config_path.read_text("utf-8"))
    assert record["auto_criteria"] is True
    assert record["criteria_approval"] == "auto_proposed:evidence-inventory-v1"
    assert record["criteria"]["rules"][0]["artifact"] == "evidence_inventory"
    archived = RunDB(result.run_dir / "run.sqlite3")
    decision = archived.outcome(result.run_id)
    assert decision["reason"] == "required_evidence_unverified"
    assert decision["validations"] == {"evidence_inventory": "invalid"}
    report = json.loads(archived.report(result.run_id, "json"))
    assert report["objective"]["metadata"]["criteria_approval"] == record["criteria_approval"]
    assert cfg.criteria.rules == ()
    assert cfg.source.read_bytes() == original


@pytest.mark.parametrize("auto_criteria_value", [None, False])
def test_inventory_objective_without_auto_criteria_remains_unset(tmp_path, auto_criteria_value):
    objective = "Produce a nonempty inventory of evidence snapshot IDs for this run."
    data = mutated(objective=objective)
    if auto_criteria_value is not None:
        data["auto_criteria"] = auto_criteria_value
    cfg = load_experiment(write(tmp_path, data))
    result = run_experiment(
        cfg, capture_model_exchanges=False, model=Scripted(), auto_approve_in_scope=True
    )
    record = json.loads(result.effective_config_path.read_text("utf-8"))
    assert "criteria_approval" not in record
    assert "auto_criteria" not in record
    decision = RunDB(result.run_dir / "run.sqlite3").outcome(result.run_id)
    assert decision["reason"] == "criteria_unspecified"


@pytest.mark.parametrize("bad_value", ["true", 1, None, []])
def test_auto_criteria_requires_strict_boolean(tmp_path, bad_value):
    with pytest.raises(ExperimentError, match=r"\$\.auto_criteria"):
        load_experiment(write(tmp_path, mutated(auto_criteria=bad_value)))


def test_auto_criteria_rejects_explicit_criteria_conflict(tmp_path):
    with pytest.raises(ExperimentError, match=r"\$\.auto_criteria"):
        load_experiment(
            write(tmp_path, mutated(auto_criteria=True, criteria={"rules": []}))
        )


@pytest.mark.parametrize("objective,criteria", [
    ("Audit {base_url}/", None),
    ("Produce a nonempty inventory of evidence snapshot IDs for this run.", {}),
    ("Produce a nonempty inventory of evidence snapshot IDs for this run.", {"rules": []}),
    ("Produce a nonempty inventory of evidence snapshot IDs for this run.", {
        "rules": [{"artifact": "operator_receipt", "kind": "csv", "columns": ["item"]}]
    }),
])
def test_auto_approve_does_not_replace_unsupported_or_explicit_criteria(
    tmp_path, objective, criteria
):
    data = mutated(objective=objective)
    if criteria is not None:
        data["criteria"] = criteria
    cfg = load_experiment(write(tmp_path, data))
    result = run_experiment(
        cfg, capture_model_exchanges=False, model=Scripted(), auto_approve_in_scope=True
    )
    record = json.loads(result.effective_config_path.read_text("utf-8"))
    assert "criteria_approval" not in record
    if criteria and criteria.get("rules"):
        assert record["criteria"]["rules"][0]["artifact"] == "operator_receipt"
    assert result.settlement["reason"] == (
        "required_evidence_unverified" if criteria and criteria.get("rules")
        else "criteria_unspecified"
    )


def test_auth_header_is_declarative_across_rounds(tmp_path, monkeypatch):
    declaration = {"name": "Authorization", "value_env": "LAB_AUTH_HEADER"}
    cfg = load_experiment(write(tmp_path, mutated(auth_header=declaration)))
    monkeypatch.setenv("LAB_AUTH_HEADER", "canary-value-never-transmitted")
    rounds = []

    class Observer(Scripted):
        def complete(self, messages, tools):
            for message in messages:
                assert "LAB_AUTH_HEADER" not in message.content
                assert "canary-value-never-transmitted" not in message.content
            try:
                payload = json.loads(messages[-1].content)
            except ValueError:
                payload = None
            if isinstance(payload, dict) and "remaining_budgets" in payload:
                rounds.append((payload["round_index"], payload["metadata"]))
            return super().complete(messages, tools)

    result = run_experiment(
        cfg, capture_model_exchanges=False, model=Observer(), out_dir=tmp_path / "o"
    )
    text = result.effective_config_path.read_text()
    assert json.loads(text)["auth_header"] == declaration
    assert "canary-value-never-transmitted" not in text
    assert [(i, m["declared_auth_header"], m["auth_header_status"]) for i, m in rounds] == [
        (1, "Authorization", "declared_only"), (2, "Authorization", "declared_only")
    ]


def test_auth_header_rejects_inline_secret(tmp_path):
    declaration = {"name": "Authorization", "value": "Bearer private-canary"}
    with pytest.raises(exp.ExperimentError, match="auth_header") as err:
        load_experiment(write(tmp_path, mutated(auth_header=declaration)))
    assert "private-canary" not in str(err.value)


def test_auth_header_requires_a_masked_credential_name(tmp_path):
    with pytest.raises(ExperimentError, match="auth_header.name"):
        load_experiment(write(tmp_path, mutated(auth_header={
            "name": "X-Ordinary-Header", "value_env": "LAB_AUTH_HEADER"
        })))


def test_worker_uses_declared_auth_header_without_exposing_value(tmp_path, monkeypatch):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        cfg = load_experiment(write(tmp_path, mutated(
            target={"base_url": base + "/", "allowed_hosts": [f"127.0.0.1:{server.server_port}"]},
            auth_header={"name": "Authorization", "value_env": "LAB_AUTH_HEADER"},
        )))
        secret = "Bearer private-worker-secret"
        monkeypatch.setenv("LAB_AUTH_HEADER", secret)

        class AuthWorker(Scripted):
            def __init__(self):
                super().__init__(base)
                self.sent = False

            def complete(self, messages, tools):
                assert all(secret not in message.content for message in messages)
                if tools and any("experiment_auth" in message.content for message in messages):
                    if not self.sent:
                        self.sent = True
                        return ModelResponse(Message("assistant", tool_calls=(
                            ToolCall("auth-get", "http_request", {
                                "url": base + "/", "auth_context_id": "experiment_auth"
                            }),
                        )), FinishReason.TOOL_CALLS)
                    return ModelResponse(Message("assistant", "done"), FinishReason.STOP)
                return super().complete(messages, tools)

        result = run_experiment(
            cfg, capture_model_exchanges=False, model=AuthWorker(), out_dir=tmp_path / "out"
        )
        assert seen == [secret]
        assert secret not in result.effective_config_path.read_text()
        assert secret.encode() not in Path(result.events_path).read_bytes()
        assert all(secret not in path.read_text() for path in result.run_dir.rglob("*.jsonl"))
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_auth_header_requires_environment_value_before_run(tmp_path, monkeypatch):
    cfg = load_experiment(write(tmp_path, mutated(
        auth_header={"name": "Authorization", "value_env": "LAB_AUTH_HEADER"}
    )))
    monkeypatch.delenv("LAB_AUTH_HEADER", raising=False)
    with pytest.raises(ExperimentError, match="auth_header.value_env"):
        run_experiment(cfg, capture_model_exchanges=False, model=Scripted())
    assert not (tmp_path / "out").exists()


def test_incomplete_outcome_maps_to_exit_code(tmp_path):
    cfg = load_experiment(
        write(tmp_path, mutated(budgets={"max_rounds": 1, "max_intents_per_round": 1}))
    )
    result = run_experiment(
        cfg, capture_model_exchanges=False, model=Scripted(), out_dir=tmp_path / "o"
    )
    assert result.objective_outcome is not ObjectiveOutcome.ACHIEVED
    assert result.exit_code != 0


@pytest.mark.parametrize(("assessment", "exit_code"), [("achieved", 2), ("incomplete", 2)])
def test_run_cli_reports_settled_outcome_on_step_limit(
    tmp_path, monkeypatch, capsys, assessment, exit_code
):
    config = write(tmp_path, mutated(budgets={"max_total_steps": 3}))

    def run_with_model(cfg, **kwargs):
        return run_experiment(
            cfg, capture_model_exchanges=False, model=Scripted(assessment=assessment), **kwargs
        )

    monkeypatch.setattr(exp, "run_experiment", run_with_model)
    assert exp.main(["run", str(config)]) == exit_code
    output = capsys.readouterr().out
    assert "stop_reason=max_total_steps" in output
    assert f"objective_outcome=incomplete exit_code={exit_code}" in output
    assert "decision_id=" in output


def test_check_cli_needs_no_env_and_no_network(tmp_path):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "base_harness.run_plan",
            "check",
            str(ROOT / "experiments/local-baseline.json"),
        ],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env={**env, "PYTHONPATH": str(ROOT / "src")},
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["provider_selection"]["source"] == "config"
    assert data["target"]["base_url"] == "http://127.0.0.1:8080/"
    bad = subprocess.run(
        [sys.executable, "-m", "base_harness.run_plan", "check", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env={**env, "PYTHONPATH": str(ROOT / "src")},
        timeout=60,
    )
    assert bad.returncode == exp.CONFIG_ERROR_EXIT
    assert "Traceback" not in bad.stderr and "not found" in bad.stderr


def test_omitted_intent_floors_default_within_loop_and_explicit_overflow_fails(tmp_path):
    # Omitted floors use the RunConstraints defaults (8 steps / 16 calls)...
    cfg = load_experiment(write(tmp_path, BASE))
    assert (cfg.constraints.min_intent_steps, cfg.constraints.min_intent_tool_calls) == (8, 16)
    # ...lowered to a smaller per-worker loop instead of rejecting the config.
    small = copy.deepcopy(BASE) | {"loop": {"max_steps": 4, "max_tool_calls": 6}}
    cfg = load_experiment(write(tmp_path, small, "small.json"))
    assert (cfg.constraints.min_intent_steps, cfg.constraints.min_intent_tool_calls) == (4, 6)
    # Explicit values are kept, including an explicit 0 that disables the floor.
    off = copy.deepcopy(BASE)
    off["budgets"] |= {"min_intent_steps": 0, "min_intent_tool_calls": 0}
    cfg = load_experiment(write(tmp_path, off, "off.json"))
    assert (cfg.constraints.min_intent_steps, cfg.constraints.min_intent_tool_calls) == (0, 0)
    # An explicit floor above the loop limit is still a configuration error.
    bad = copy.deepcopy(small)
    bad["budgets"] |= {"min_intent_steps": 5}
    with pytest.raises(ExperimentError, match="min_intent_steps must not exceed loop.max_steps"):
        load_experiment(write(tmp_path, bad, "bad.json"))


def test_run_experiment_closes_harness_even_if_shutdown_raises(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(exp.Harness, "close", lambda self: calls.append("close"))

    def boom(self, *a, **k):
        calls.append("shutdown")
        raise RuntimeError("shutdown failed")

    monkeypatch.setattr(exp.RunManager, "shutdown", boom)
    cfg = load_experiment(write(tmp_path, BASE))
    with pytest.raises(RuntimeError, match="shutdown failed"):
        run_experiment(cfg, capture_model_exchanges=False, model=Scripted(), out_dir=tmp_path / "o")
    assert calls == ["shutdown", "close"]


def test_run_experiment_closes_harness_on_success(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(exp.Harness, "close", lambda self: calls.append("close"))
    cfg = load_experiment(write(tmp_path, BASE))
    run_experiment(cfg, capture_model_exchanges=False, model=Scripted(), out_dir=tmp_path / "o")
    assert calls == ["close"]


class _FromEnvStop(Exception):
    pass


def _capture_from_env(monkeypatch):
    calls: list[dict] = []

    def fake(cls, *a, **k):
        calls.append(k)
        raise ConfigError("stop")

    monkeypatch.setattr(exp.HarnessConfig, "from_env", classmethod(fake))
    return calls


def _role_cfg(tmp_path, name="r.json", **extra):
    data = mutated(**extra)
    if extra.get("provider_file") is None and "provider_file" in extra:
        del data["provider_file"]
    return load_experiment(write(tmp_path, data, name))


def test_role_provider_fields_parse_resolve_and_reject_wrong_type(tmp_path):
    cfg = load_experiment(
        write(tmp_path, mutated(planner_provider_file="a/p.json", worker_provider_file="w.json"))
    )
    assert cfg.planner_provider_file == (tmp_path / "a/p.json").resolve()
    assert cfg.worker_provider_file == (tmp_path / "w.json").resolve()
    assert cfg.to_dict()["planner_provider_file"] == str(cfg.planner_provider_file)
    plain = load_experiment(write(tmp_path, BASE, "plain.json"))
    assert plain.planner_provider_file is None and plain.worker_provider_file is None
    for key in ("planner_provider_file", "worker_provider_file"):
        with pytest.raises(ExperimentError, match=key):
            load_experiment(write(tmp_path, mutated(**{key: 5}), f"bad-{key}.json"))


def test_t1_json_shared_file_beats_env_role_variable(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_PLANNER_PROVIDER_FILE", str(tmp_path / "env-planner.json"))
    cfg = load_experiment(write(tmp_path, BASE))
    calls = _capture_from_env(monkeypatch)
    with pytest.raises(ConfigError):
        run_experiment(cfg)
    assert calls == [{"provider_file": (tmp_path / "prov/p.json").resolve()}]


def test_t2_cli_shared_file_overrides_json_role_fields_with_notice(
    tmp_path, monkeypatch, capsys
):
    cfg = load_experiment(
        write(tmp_path, mutated(planner_provider_file="pl.json", worker_provider_file="wk.json"))
    )
    cli = tmp_path / "x.json"
    effective = exp.effective_config(cfg, provider_file=cli)
    for role in ("planner", "worker"):
        entry = effective["provider_selections"][role]
        assert entry["source"] == "cli" and entry["file"] == str(cli.resolve())
    calls = _capture_from_env(monkeypatch)
    with pytest.raises(ConfigError):
        run_experiment(cfg, provider_file=cli)
    assert calls == [{"provider_file": cli.resolve()}]
    err = capsys.readouterr().err
    assert err.count("--provider-file overrides") == 1
    assert "planner_provider_file" in err and "worker_provider_file" in err
    with pytest.raises(ConfigError):
        run_experiment(cfg)
    assert "overrides" not in capsys.readouterr().err


def test_t3_cli_role_flag_beats_cli_shared_file(tmp_path, monkeypatch):
    cfg = load_experiment(write(tmp_path, BASE))
    x, y = tmp_path / "x.json", tmp_path / "y.json"
    calls = _capture_from_env(monkeypatch)
    with pytest.raises(ConfigError):
        run_experiment(cfg, provider_file=x, planner_provider_file=y)
    assert calls == [
        {"planner_provider_file": y.resolve(), "worker_provider_file": x.resolve()}
    ]
    effective = exp.effective_config(cfg, provider_file=x, planner_provider_file=y)
    assert effective["provider_selections"]["planner"]["file"] == str(y.resolve())
    assert effective["provider_selections"]["worker"]["file"] == str(x.resolve())


def test_t4_json_planner_file_only_leaves_worker_to_env(tmp_path, monkeypatch):
    cfg = _role_cfg(tmp_path, provider_file=None, planner_provider_file="pl.json")
    planner = (tmp_path / "pl.json").resolve()
    calls = _capture_from_env(monkeypatch)
    with pytest.raises(ConfigError):
        run_experiment(cfg)
    assert calls == [{"planner_provider_file": planner, "worker_provider_file": None}]
    effective = exp.effective_config(cfg)
    assert effective["provider_selections"]["planner"]["source"] == "config"
    assert effective["provider_selections"]["planner"]["file"] == str(planner)
    worker = effective["provider_selections"]["worker"]
    assert worker["source"] == "env" and worker["file"] is None
    assert "LLM_WORKER_PROVIDER_FILE" in worker["note"]
    assert effective["provider_selection"] == worker


def test_t6_split_run_adds_no_model_names_to_metadata_or_planner_requests(tmp_path):
    seen: list[str] = []

    class Capturing(Scripted):
        def complete(self, messages, tools):
            seen.extend(item.content for item in messages)
            return super().complete(messages, tools)

    def metadata_keys(cfg, name):
        result = run_experiment(
            cfg, capture_model_exchanges=False, model=Capturing(), out_dir=tmp_path / name
        )
        archived = RunDB(result.run_dir / "run.sqlite3")
        return set(json.loads(archived.report(result.run_id, "json"))["objective"]["metadata"])

    plain = load_experiment(write(tmp_path, BASE, "plain.json"))
    split = _role_cfg(
        tmp_path, "split.json", provider_file=None,
        planner_provider_file="pl.json", worker_provider_file="wk.json",
    )
    plain_keys, split_keys = metadata_keys(plain, "a"), metadata_keys(split, "b")
    assert plain_keys == split_keys
    assert not {"planner_model", "worker_model"} & split_keys
    assert not any("planner_model" in text or "worker_model" in text for text in seen)


def test_t7_effective_config_selections_are_secret_free_and_offline(tmp_path, monkeypatch):
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    (tmp_path / ".env").write_text("LLM_PLANNER_PROVIDER_FILE=/leak\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LLM_API_KEY", "super-secret-key-value")
    cfg = load_experiment(
        write(
            tmp_path,
            mutated(planner_provider_file="broken.json", worker_provider_file="gone.json"),
        )
    )
    data = exp.effective_config(cfg)
    selections = data["provider_selections"]
    assert set(selections) == {"planner", "worker"}
    for entry in selections.values():
        assert set(entry) == {"source", "file", "exists", "note"}
    assert selections["planner"]["exists"] is True and selections["worker"]["exists"] is False
    assert data["provider_selection"] == selections["worker"]
    assert data["provider_selection"] is not selections["worker"]
    assert data["provider_file"] == selections["worker"]["file"]
    assert data["planner_provider_file"] == selections["planner"]["file"]
    text = json.dumps(selections)
    for forbidden in ("base_url", "api_key_env", "api_key", "super-secret-key-value", "/leak"):
        assert forbidden not in text
    unset = exp.effective_config(load_experiment(write(tmp_path, mutated(), "u.json")))
    assert unset["planner_provider_file"] == unset["worker_provider_file"] == unset["provider_file"]
    assert exp.main(["check", str(tmp_path / "exp.json")]) == 0


def test_run_time_models_backfill_both_roles_in_effective_config(tmp_path, monkeypatch):
    planner_file, worker_file = tmp_path / "pl.json", tmp_path / "wk.json"
    base_config = HarnessConfig(
        model=ModelConfig(model="worker-m", provider_file=str(worker_file)),
        planner_model=ModelConfig(model="planner-m", provider_file=str(planner_file)),
    )
    monkeypatch.setattr(
        exp.HarnessConfig, "from_env", classmethod(lambda cls, *a, **k: base_config)
    )

    def stop(*a, **k):
        raise _FromEnvStop

    monkeypatch.setattr(exp, "Harness", stop)
    cfg = _role_cfg(
        tmp_path, provider_file=None,
        planner_provider_file="pl.json", worker_provider_file="wk.json",
    )
    with pytest.raises(_FromEnvStop):
        run_experiment(cfg, out_dir=tmp_path / "o")
    (record_path,) = (tmp_path / "o").glob(f"*/{exp.EFFECTIVE_CONFIG_NAME}")
    record = json.loads(record_path.read_text(encoding="utf-8"))
    selections = record["provider_selections"]
    assert (selections["planner"]["model"], selections["worker"]["model"]) == (
        "planner-m", "worker-m",
    )
    assert selections["planner"]["file"] == str(planner_file)
    assert record["provider_selection"] == selections["worker"]
    assert record["provider_file"] == str(worker_file)
    assert record["planner_provider_file"] == str(planner_file)


# --------------------------------------------------------------------------- 워커 프로필 provider
def _prov_file(path: Path, model: str, key_env: str = "PROF_KEY") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "schema_version": "provider-1",
                "base_url": "https://provider.example.invalid/v1",
                "model": model,
                "api_key_env": key_env,
            }
        ),
        encoding="utf-8",
    )
    return path


def _isolate_env(tmp_path, monkeypatch):
    for name in ("LLM_PROVIDER_FILE", "LLM_PLANNER_PROVIDER_FILE", "LLM_WORKER_PROVIDER_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)


def _profile_cfg(tmp_path, profiles, name="pf.json", **extra):
    data = mutated(worker_profile_provider_files=profiles, **extra)
    return load_experiment(write(tmp_path, data, name))


def test_p2_t6_worker_profile_provider_files_schema(tmp_path):
    cfg = _profile_cfg(tmp_path, {"sqli_proof": "sub/p.json", "general": "/abs/g.json"})
    assert cfg.worker_profile_provider_files["sqli_proof"] == (tmp_path / "sub/p.json").resolve()
    assert cfg.worker_profile_provider_files["general"] == Path("/abs/g.json")
    assert cfg.to_dict()["worker_profile_provider_files"] == {
        "general": "/abs/g.json",
        "sqli_proof": str((tmp_path / "sub/p.json").resolve()),
    }
    empty = _profile_cfg(tmp_path, {}, "empty.json")
    assert not empty.worker_profile_provider_files
    assert "worker_profile_provider_files" not in empty.to_dict()
    too_many = {f"p{i}": "x.json" for i in range(33)}
    long_key = "k" * 100 + "!"
    cases = [
        ([], "must be an object"),
        ("x.json", "must be an object"),
        (too_many, "at most 32"),
        ({"reporting_audit": "x.json"}, "reserved"),
        ({"bad key": "x.json"}, "invalid worker profile id"),
        ({"": "x.json"}, "invalid worker profile id"),
        ({long_key: "x.json"}, "invalid worker profile id"),
        ({"sqli_proof": ""}, "worker_profile_provider_files.sqli_proof"),
        ({"sqli_proof": "   "}, "worker_profile_provider_files.sqli_proof"),
        ({"sqli_proof": 5}, "worker_profile_provider_files.sqli_proof"),
    ]
    for index, (value, needle) in enumerate(cases):
        with pytest.raises(ExperimentError, match=needle) as caught:
            _profile_cfg(tmp_path, value, f"bad{index}.json")
        assert "$.worker_profile_provider_files" in str(caught.value)
        assert long_key not in str(caught.value)


def test_p2_t7_cli_override_invalidates_profile_map_and_never_opens_files(
    tmp_path, monkeypatch, capsys
):
    _isolate_env(tmp_path, monkeypatch)
    monkeypatch.delenv("PROF_KEY", raising=False)
    prof = _prov_file(tmp_path / "prof.json", "prof-m")  # api key env never set
    cfg = _profile_cfg(tmp_path, {"sqli_proof": str(prof)})
    cli = tmp_path / "cli.json"
    for flags, notice in (
        ({"provider_file": cli}, "--provider-file overrides"),
        ({"worker_provider_file": cli}, "--worker-provider-file overrides"),
    ):
        calls = _capture_from_env(monkeypatch)
        with pytest.raises(ConfigError):
            run_experiment(cfg, **flags)
        assert all("worker_profile_provider_files" not in call for call in calls)
        err = capsys.readouterr().err
        assert err.count("worker_profile_provider_files") == 1
        assert notice in err
        record = exp.effective_config(cfg, **flags)
        assert record["worker_profile_provider_files"] == {}
        assert record["worker_profile_provider_overridden_by_cli"] == ["sqli_proof"]
    # 비활성 프로필은 파일을 열지 않고 키도 요구하지 않는다(실제 from_env).
    monkeypatch.undo()
    _isolate_env(tmp_path, monkeypatch)
    monkeypatch.delenv("PROF_KEY", raising=False)
    monkeypatch.setenv("CLI_KEY", "k")
    cli_file = _prov_file(tmp_path / "cli2.json", "cli-m", "CLI_KEY")
    config = exp.harness_config_for_selections(
        exp.resolve_provider_selections(cfg, provider_file=cli_file)
    )
    assert config.model.model == "cli-m" and not config.worker_profile_models


def test_p2_t8_profile_map_without_default_worker_provider_is_role_worker_error(
    tmp_path, monkeypatch
):
    from base_harness.config import RoleProviderConfigError

    _isolate_env(tmp_path, monkeypatch)
    monkeypatch.setenv("PROF_KEY", "k")
    planner = _prov_file(tmp_path / "pl.json", "pl-m")
    prof = _prov_file(tmp_path / "prof.json", "prof-m")
    cfg = load_experiment(
        write(
            tmp_path,
            {
                **{k: v for k, v in mutated().items() if k != "provider_file"},
                "planner_provider_file": str(planner),
                "worker_profile_provider_files": {"sqli_proof": str(prof)},
            },
            "t8.json",
        )
    )
    with pytest.raises(RoleProviderConfigError) as caught:
        run_experiment(cfg, out_dir=tmp_path / "o")
    assert caught.value.role == "worker"
    assert not (tmp_path / "o").exists()


def test_p2_t9_effective_config_is_offline_and_backfills_profile_models(tmp_path, monkeypatch):
    _isolate_env(tmp_path, monkeypatch)
    monkeypatch.setenv("LLM_API_KEY", "super-secret-key-value")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    gone = tmp_path / "gone.json"
    cfg = _profile_cfg(tmp_path, {"sqli_proof": str(broken), "general": str(gone)})
    data = exp.effective_config(cfg)
    entries = data["worker_profile_provider_selections"]
    assert set(entries) == {"general", "sqli_proof"}
    for entry in entries.values():
        assert set(entry) == {"source", "file", "exists", "note"}
    assert entries["sqli_proof"]["exists"] is True and entries["general"]["exists"] is False
    assert data["worker_profile_provider_overridden_by_cli"] == []
    text = json.dumps({k: data[k] for k in data if k.startswith("worker_profile_")})
    for forbidden in ("base_url", "api_key_env", "api_key", "super-secret-key-value"):
        assert forbidden not in text
    assert exp.main(["check", str(tmp_path / "pf.json")]) == 0

    sqli_file = tmp_path / "sqli.json"
    base_config = HarnessConfig(
        model=ModelConfig(model="worker-m", provider_file=str(tmp_path / "w.json")),
        worker_profile_models={
            "sqli_proof": ModelConfig(model="sqli-m", provider_file=str(sqli_file))
        },
    )
    monkeypatch.setattr(
        exp.HarnessConfig, "from_env", classmethod(lambda cls, *a, **k: base_config)
    )

    def stop(*a, **k):
        raise _FromEnvStop

    monkeypatch.setattr(exp, "Harness", stop)
    cfg = _profile_cfg(tmp_path, {"sqli_proof": str(sqli_file)}, "run.json")
    with pytest.raises(_FromEnvStop):
        run_experiment(cfg, out_dir=tmp_path / "o")
    (record_path,) = (tmp_path / "o").glob(f"*/{exp.EFFECTIVE_CONFIG_NAME}")
    record = json.loads(record_path.read_text(encoding="utf-8"))
    assert record["worker_profile_provider_selections"]["sqli_proof"]["model"] == "sqli-m"
    assert record["worker_profile_provider_files"] == {"sqli_proof": str(sqli_file)}


def test_p2_t10_unknown_profile_passes_load_and_check_but_run_is_rejected(
    tmp_path, monkeypatch
):
    cfg = _profile_cfg(tmp_path, {"sqli_prof": str(tmp_path / "x.json")})
    assert exp.main(["check", str(tmp_path / "pf.json")]) == 0
    calls = _capture_from_env(monkeypatch)
    out = tmp_path / "never"
    with pytest.raises(ExperimentError, match="unknown worker profile id.*sqli_prof"):
        run_experiment(cfg, model=Scripted(), out_dir=out)
    with pytest.raises(ExperimentError, match="unknown worker profile id"):
        run_experiment(cfg, out_dir=out)
    assert not out.exists()
    assert calls == []
    code = exp.main(["run", str(tmp_path / "pf.json"), "--out-dir", str(out)])
    assert code == exp.CONFIG_ERROR_EXIT
    assert not out.exists()


def test_p2_t11_profile_models_do_not_leak_into_metadata_or_planner_messages(
    tmp_path, monkeypatch
):
    from base_harness import worker_profiles

    seen: list[str] = []

    class Capturing(Scripted):
        def complete(self, messages, tools):
            seen.extend(item.content for item in messages)
            return super().complete(messages, tools)

    digest_before = worker_profiles.load_snapshot().digest
    secret = _prov_file(tmp_path / "s.json", "secret-model-x")
    cfg = _profile_cfg(tmp_path, {"sqli_proof": str(secret)})
    result = run_experiment(
        cfg, capture_model_exchanges=False, model=Capturing(), out_dir=tmp_path / "o"
    )
    archived = RunDB(result.run_dir / "run.sqlite3")
    metadata = json.loads(archived.report(result.run_id, "json"))["objective"]["metadata"]
    blob = json.dumps(metadata) + "\n".join(seen)
    for needle in ("secret-model-x", "provider.example", "worker_profile_models"):
        assert needle not in blob
    assert worker_profiles.load_snapshot().digest == digest_before


def test_p2_t22_copy_of_worker_provider_file_keeps_its_own_path(tmp_path, monkeypatch):
    _isolate_env(tmp_path, monkeypatch)
    monkeypatch.setenv("PROF_KEY", "k")
    worker = _prov_file(tmp_path / "w.json", "same-m")
    copy_path = tmp_path / "copy.json"
    copy_path.write_bytes(worker.read_bytes())
    cfg = _profile_cfg(tmp_path, {"sqli_proof": str(copy_path)}, provider_file=str(worker))
    base_config = exp.harness_config_for_selections(exp.resolve_provider_selections(cfg))
    assert base_config.worker_profile_models["sqli_proof"].provider_file == str(copy_path)
    record = exp.effective_config(cfg)
    exp.backfill_provider_models(record, base_config)
    assert record["worker_profile_provider_selections"]["sqli_proof"]["file"] == str(copy_path)
    assert record["worker_profile_provider_files"] == {"sqli_proof": str(copy_path)}


def test_p2_t23_typo_profile_with_file_identical_to_worker_is_rejected(tmp_path, monkeypatch):
    _isolate_env(tmp_path, monkeypatch)
    monkeypatch.setenv("PROF_KEY", "k")
    worker = _prov_file(tmp_path / "w.json", "same-m")
    cfg = _profile_cfg(tmp_path, {"sqli_prof": str(worker)}, provider_file=str(worker))
    with pytest.raises(ExperimentError, match="sqli_prof"):
        run_experiment(cfg, model=Scripted(), out_dir=tmp_path / "o")
    assert not (tmp_path / "o").exists()


def test_p2_t26_cli_worker_override_records_overridden_ids(tmp_path, monkeypatch, capsys):
    _isolate_env(tmp_path, monkeypatch)
    cfg = _profile_cfg(
        tmp_path, {"sqli_proof": str(tmp_path / "a.json"), "general": str(tmp_path / "b.json")}
    )
    w = tmp_path / "W.json"
    both = exp.effective_config(cfg, worker_provider_file=w)
    assert both["worker_profile_provider_overridden_by_cli"] == ["general", "sqli_proof"]
    assert both["worker_profile_provider_files"] == {}
    assert str(tmp_path / "a.json") not in json.dumps(both["worker_profile_provider_selections"])
    assert "b.json" not in json.dumps(
        {k: v for k, v in both.items() if k.startswith("worker_profile_provider_")}
    )
    planner_only = exp.effective_config(cfg, planner_provider_file=tmp_path / "P.json")
    assert planner_only["worker_profile_provider_overridden_by_cli"] == []
    assert set(planner_only["worker_profile_provider_files"]) == {"general", "sqli_proof"}
    _capture_from_env(monkeypatch)
    capsys.readouterr()
    with pytest.raises(ConfigError):
        run_experiment(cfg, provider_file=w, worker_provider_file=w)
    err = capsys.readouterr().err
    assert err.count("worker_profile_provider_files") == 1
    assert "--worker-provider-file overrides worker_profile_provider_files" in err


def test_p2_t28_check_warns_on_unknown_profile_without_changing_output(
    tmp_path, monkeypatch, capsys
):
    from base_harness import worker_profiles

    unknown = mutated(worker_profile_provider_files={"sqli_prof": "x.json"})
    cfg_path = write(tmp_path, unknown, "u.json")
    assert exp.main(["check", str(cfg_path)]) == 0
    captured = capsys.readouterr()
    warnings = [line for line in captured.err.splitlines() if line.strip()]
    assert warnings == [
        "run-plan: warning: unknown worker profile id(s): sqli_prof (run will be rejected)"
    ]
    stdout = json.loads(captured.out)
    assert "sqli_prof" in stdout["worker_profile_provider_files"]
    # 프로필 맵이 없으면 스냅샷을 읽지 않는다.
    def boom(**kwargs):
        raise AssertionError("load_snapshot must not be called")

    monkeypatch.setattr(worker_profiles, "load_snapshot", boom)
    assert exp.main(["check", str(write(tmp_path, BASE, "plain.json"))]) == 0
    assert capsys.readouterr().err == ""
    # 스냅샷 로드 실패도 경고만 낸다.
    def broken(**kwargs):
        raise ValueError("bad snapshot")

    monkeypatch.setattr(worker_profiles, "load_snapshot", broken)
    assert exp.main(["check", str(cfg_path)]) == 0
    assert "run-plan: warning: cannot load worker profiles" in capsys.readouterr().err


def test_intent_count_budgets_have_no_code_upper_bound(tmp_path):
    """Intent counts are the experiment author's setting: only >= 1 integers are enforced."""
    cfg = load_experiment(
        write(tmp_path, mutated(budgets={"max_intents_per_round": 200, "max_total_intents": 5000}))
    )
    assert cfg.constraints.max_intents_per_round == 200
    assert cfg.constraints.max_total_intents == 5000
    assert cfg.to_dict()["budgets"]["max_intents_per_round"] == 200
    assert cfg.to_dict()["budgets"]["max_total_intents"] == 5000


@pytest.mark.parametrize("key", ["max_intents_per_round", "max_total_intents"])
@pytest.mark.parametrize(
    ("value", "needle"),
    [
        (0, "out of range"),
        (-1, "out of range"),
        (1.5, "must be an integer"),
        (True, "must be an integer"),
        ("3", "must be an integer"),
        (None, "must be an integer"),
    ],
)
def test_intent_count_budgets_still_reject_non_positive_or_non_integer(
    tmp_path, key, value, needle
):
    with pytest.raises(ExperimentError, match=needle) as caught:
        load_experiment(write(tmp_path, mutated(budgets={key: value})))
    assert f"$.budgets.{key}" in str(caught.value)


def test_other_budget_upper_bounds_are_unchanged(tmp_path):
    with pytest.raises(ExperimentError, match=r"out of range \[1, 16\]"):
        load_experiment(write(tmp_path, mutated(budgets={"max_concurrency": 17})))


def test_planner_guidance_schema_validation_and_propagation(tmp_path):
    cfg = load_experiment(write(tmp_path, mutated(planner_guidance=["sqli", "xss"])))
    assert cfg.planner_guidance == ("sqli", "xss")
    assert cfg.to_dict()["planner_guidance"] == ["sqli", "xss"]

    plain = load_experiment(write(tmp_path, BASE, "plain.json"))
    assert plain.planner_guidance == ()
    assert "planner_guidance" not in plain.to_dict()

    for idx, (bad_value, needle) in enumerate(
        [
            ([], "array of 1..50"),
            ("sqli", "array of 1..50"),
            (["unknown"], "unknown planner guidance"),
            (["sqli", "sqli"], "must not repeat"),
        ]
    ):
        with pytest.raises(ExperimentError, match=needle) as caught:
            load_experiment(write(tmp_path, mutated(planner_guidance=bad_value), f"bad{idx}.json"))
        assert "$.planner_guidance" in str(caught.value)

    # Cross-validation against worker_profiles: general alone no longer permits specialist families.
    with pytest.raises(ExperimentError, match=r"\$\.worker_profiles.*sqli_proof"):
        load_experiment(
            write(
                tmp_path,
                mutated(worker_profiles=["general"], planner_guidance=["sqli"]),
                "gen.json",
            )
        )
    for idx, profiles in enumerate([["xss_proof"], ["general", "sqli_proof"]]):
        with pytest.raises(ExperimentError, match=r"\$\.worker_profiles.*bola_idor"):
            load_experiment(
                write(
                    tmp_path,
                    mutated(worker_profiles=profiles, planner_guidance=["bola"]),
                    f"mismatch{idx}.json",
                )
            )

    from base_harness.types import declared_planner_guidance

    assert declared_planner_guidance({"planner_guidance": "sqli,bogus,bola"}) == frozenset(
        {"sqli", "bola"}
    )

    seen_payloads: list[dict] = []

    class Capturing(Scripted):
        def complete(self, messages, tools):
            try:
                parsed = json.loads(messages[-1].content)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict) and "round_index" in parsed:
                seen_payloads.append(parsed)
            return super().complete(messages, tools)

    neutral = load_experiment(
        write(
            tmp_path,
            mutated(
                objective="Run the configured read-only check on {base_url}/api/items.",
                worker_profiles=["general", "sqli_proof"],
                planner_guidance=["sqli"],
            ),
            "neutral.json",
        )
    )
    result = run_experiment(
        neutral, capture_model_exchanges=False, model=Capturing(), out_dir=tmp_path / "out"
    )
    assert seen_payloads
    assert "sqli_guidance" in seen_payloads[0]
    archived = RunDB(result.run_dir / "run.sqlite3")
    metadata = json.loads(archived.report(result.run_id, "json"))["objective"]["metadata"]
    assert metadata["planner_guidance"] == "sqli"


def test_lab_sqli_one_api_general_uses_planner_guidance_without_sqli_objective_keywords():
    # The objective is never parsed for guidance; the declaration alone requests the pack.
    # The neutral-wording check for shipped experiments lives in the test below.
    for filename in ("lab-sqli-one-api.json",):
        cfg = load_experiment(ROOT / "experiments" / filename)
        assert cfg.planner_guidance == ("sqli",)


# Experiments whose objective used to switch guidance on through keyword matching. The
# objective is no longer read, so each declares the family it exercises.
FORMER_KEYWORD_EXPERIMENTS = {
    "bank-file-download-basalt.json": ("file_download",),
    "bank-file-download-spark.json": ("file_download",),
    "stage-file-download.json": ("file_download",),
    "lab-sqli-branches.json": ("sqli",),
    "stage-sqli.json": ("sqli",),
    "lab-xss-security-tips.json": ("xss",),
    "probe-sol-xss.json": ("xss",),
    "stage-xss.json": ("xss",),
    "bank-skill-checks.json": ("bola", "xss", "sqli", "file_download"),
    "stage-bola.json": ("bola",),
}


def _load_shipped(tmp_path, filename):
    path = ROOT / "experiments" / filename
    raw = json.loads(path.read_text(encoding="utf-8"))
    if "private_tools" in raw:
        private = raw["private_tools"]
        if "sqlmap_sqli_scan" in private:
            stub = tmp_path / "sqlmap.py"
            stub.write_text("# fixture\n", encoding="utf-8")
            private["sqlmap_sqli_scan"]["executable"] = str(stub)
        if "pentest_oracle" in private:
            py_stub = tmp_path / "ptai-python"
            py_stub.write_text("#!/bin/sh\n", encoding="utf-8")
            py_stub.chmod(0o755)
            private["pentest_oracle"]["python"] = str(py_stub)
        path = write(tmp_path, raw, filename)
    return raw, load_experiment(path)


@pytest.mark.parametrize(("filename", "expected"), sorted(FORMER_KEYWORD_EXPERIMENTS.items()))
def test_former_keyword_experiments_declare_the_family_they_exercise(
    tmp_path, filename, expected
):
    _raw, cfg = _load_shipped(tmp_path, filename)
    assert cfg.planner_guidance == expected


@pytest.mark.parametrize(
    "filename",
    sorted(path.name for path in (ROOT / "experiments").glob("*.json")),
)
def test_shipped_experiments_declare_only_families_they_can_dispatch(tmp_path, filename):
    from base_harness.types import PLANNER_GUIDANCE_PROFILE

    raw, cfg = _load_shipped(tmp_path, filename)
    # Compare against the leaf ids the run dispatches: a `group:<id>` selector in the raw list
    # stands for its members, so raw membership would miss them.
    assert ("worker_profiles" in raw) == (cfg.worker_profiles is not None), filename
    profiles = cfg.worker_profiles
    for family in cfg.planner_guidance:
        assert profiles is None or PLANNER_GUIDANCE_PROFILE[family] in profiles, (
            filename, family,
        )


@pytest.mark.parametrize(
    ("filename", "expected_guidance", "forbidden_phrases"),
    [
        # bank-sqli retains real runtime IDs (credential_id sqli, sqli_proof, sqlmap_sqli_scan)
        # while dropping offensive prose and declaring planner_guidance explicitly.
        ("bank-sqli.json", ("sqli",), ("SQL injection", "SQLi probing", "SQL dialect")),
        ("bank-idor-bola.json", ("bola",), ("BOLA", "IDOR")),
        ("bank-idor-bola-coverage.json", ("bola",), ("BOLA", "IDOR")),
        ("bank-file-download.json", ("file_download",), ("path traversal",)),
    ],
)
def test_shipped_experiments_declare_planner_guidance_with_neutral_objectives(
    tmp_path, filename, expected_guidance, forbidden_phrases
):
    path = ROOT / "experiments" / filename
    raw = json.loads(path.read_text(encoding="utf-8"))
    if "private_tools" in raw:
        # Keep the test offline even when ./setup.sh has not installed .local-tools/sqlmap.
        stub = tmp_path / "sqlmap.py"
        stub.write_text("# fixture\n", encoding="utf-8")
        raw["private_tools"]["sqlmap_sqli_scan"]["executable"] = str(stub)
        path = write(tmp_path, raw, filename)
    cfg = load_experiment(path)
    assert cfg.planner_guidance == expected_guidance
    lowered = cfg.objective.lower()
    for phrase in forbidden_phrases:
        assert phrase.lower() not in lowered, (filename, phrase)


def test_run_experiment_always_materializes_report_md(tmp_path):
    cfg = load_experiment(write(tmp_path, BASE, "plain.json"))
    result = run_experiment(
        cfg, capture_model_exchanges=False, model=Scripted(), out_dir=tmp_path / "out"
    )
    report_md = result.run_dir / "report.md"
    assert report_md.is_file()
    assert result.reports.get("markdown") == str(report_md)
    archived_md = RunDB(result.run_dir / "run.sqlite3").report(result.run_id, "markdown")
    assert report_md.read_bytes() == archived_md

    # Symlink target must be rejected fail-closed.
    victim = tmp_path / "victim.md"
    victim.write_text("keep", encoding="utf-8")
    report_md.unlink()
    report_md.symlink_to(victim)
    with pytest.raises(ConfigError, match="symlink"):
        exp._materialize_markdown_report(result.run_dir, result.run_id)
    assert victim.read_text(encoding="utf-8") == "keep"



def test_group_provider_key_routes_selected_leaves_and_leaf_key_wins(tmp_path):
    cfg = _profile_cfg(
        tmp_path,
        {"group:machine_oracle": "oracle.json", "sqli_proof": "sqli.json",
         "group:authz_logic": "authz.json", "bola_idor": "bola.json"},
        worker_profiles=["general", "sqli_proof", "file_download_proof", "bola_idor"],
    )
    # pentest_oracle belongs to machine_oracle but is not selected, so it gets no route.
    assert dict(cfg.worker_profile_provider_files) == {
        "bola_idor": (tmp_path / "bola.json").resolve(),
        "file_download_proof": (tmp_path / "oracle.json").resolve(),
        "sqli_proof": (tmp_path / "sqli.json").resolve(),
    }
    selections = exp.resolve_provider_selections(cfg)
    assert {pid: path for pid, (_, path) in selections.worker_profiles.items()} == dict(
        cfg.worker_profile_provider_files
    )
    # The declaration round-trips with its group keys, and a reload expands it the same way.
    declared = cfg.to_dict()["worker_profile_provider_files"]
    assert declared == {
        "bola_idor": str((tmp_path / "bola.json").resolve()),
        "group:authz_logic": str((tmp_path / "authz.json").resolve()),
        "group:machine_oracle": str((tmp_path / "oracle.json").resolve()),
        "sqli_proof": str((tmp_path / "sqli.json").resolve()),
    }
    again = _profile_cfg(
        tmp_path, declared, name="again.json",
        worker_profiles=["general", "sqli_proof", "file_download_proof", "bola_idor"],
    )
    assert again.worker_profile_provider_files == cfg.worker_profile_provider_files


def test_group_provider_key_without_selection_covers_every_group_leaf(tmp_path):
    from base_harness import worker_profiles

    cfg = _profile_cfg(tmp_path, {"group:evidence_review": "review.json"})
    # Live catalog: the expansion is exactly the group's current members (read from the same
    # snapshot), and the shipped baseline members are a subset, so adding a leaf stays green.
    members = worker_profiles.load_snapshot().group_members("evidence_review")
    assert set(cfg.worker_profile_provider_files) == set(members)
    assert {
        "capture_graph_review", "document_comparison", "document_summary", "sqli_exposure",
    } <= set(cfg.worker_profile_provider_files)
    assert set(cfg.worker_profile_provider_files.values()) == {(tmp_path / "review.json").resolve()}
    # Without a group key the leaf map is the declaration itself (no group bookkeeping).
    plain = _profile_cfg(tmp_path, {"sqli_proof": "p.json"}, name="plain.json")
    assert plain.worker_profile_provider_declared is None


@pytest.mark.parametrize(
    ("declared", "message"),
    [
        ({"group:no_such_group": "x.json"}, r"group:no_such_group: unknown worker group"),
        ({"group:bad id": "x.json"}, r"group:bad id: invalid worker group id"),
        ({"group:authz_logic": ""}, r"group:authz_logic"),
    ],
)
def test_bad_group_provider_keys_are_rejected_at_load(tmp_path, declared, message):
    with pytest.raises(ExperimentError, match=message):
        _profile_cfg(tmp_path, declared)


# ---------------------------------------------------------------- worker_profiles group selectors

BANK_FULL_CHECKLIST = (
    "bank-full-checklist-basalt-qwen4-oracle.json",
    "bank-full-checklist-gpt-6-2-sol-oracle.json",
)
_BANK_GROUP_SELECTION = ["group:recon_auth", "group:machine_oracle", "group:authz_logic"]


@pytest.fixture
def isolated_groups(tmp_path, monkeypatch):
    """A tmp_path catalog shaped like the shipped groups, so exact expansions cannot drift."""
    from base_harness import worker_profiles

    root = tmp_path / "catalog"
    (root / "profiles" / "workers").mkdir(parents=True)
    (root / "profiles" / "groups").mkdir()
    (root / "skills").mkdir()
    for order, group in enumerate(
        ("recon_auth", "machine_oracle", "browser_verify", "authz_logic", "empty_grp"), 1
    ):
        (root / "profiles" / "groups" / f"{group}.json").write_text(json.dumps({
            "schema_version": 1, "id": group, "title": group, "description": "d",
            "display_order": order, "suggested_tier": "balanced",
        }), encoding="utf-8")
    for leaf, group in (
        ("general", "recon_auth"), ("pentest_oracle", "machine_oracle"),
        ("sqli_proof", "machine_oracle"), ("file_download_proof", "machine_oracle"),
        ("xss_proof", "browser_verify"), ("bola_idor", "authz_logic"),
    ):
        (root / "profiles" / "workers" / f"{leaf}.json").write_text(json.dumps({
            "schema_version": 1, "id": leaf, "allowed_tools": None, "skill_paths": [],
            "group": group,
        }), encoding="utf-8")
    monkeypatch.setattr(worker_profiles, "ROOT", root)
    return root


@pytest.mark.parametrize(
    ("group", "selection"),
    [
        ("machine_oracle", {"worker_profiles": ["general"]}),
        ("machine_oracle", {"worker_profiles": ["group:recon_auth", "group:authz_logic"]}),
        ("empty_grp", {}),
    ],
    ids=["leaf-selection", "group-selection", "empty-group-without-selection"],
)
def test_group_provider_key_requires_an_active_member(tmp_path, isolated_groups, group, selection):
    with pytest.raises(
        ExperimentError,
        match=rf"\$\.worker_profile_provider_files: group:{group}: has no active members",
    ):
        _profile_cfg(tmp_path, {f"group:{group}": "provider.json"}, **selection)


def test_group_worker_profiles_expand_and_round_trip_declared(tmp_path, isolated_groups):
    cfg = load_experiment(write(tmp_path, mutated(
        worker_profiles=_BANK_GROUP_SELECTION, planner_guidance=["bola", "sqli"],
    )))
    assert cfg.worker_profiles == (
        "general", "file_download_proof", "pentest_oracle", "sqli_proof", "bola_idor",
    )
    assert cfg.worker_profiles_declared == tuple(_BANK_GROUP_SELECTION)
    # Every leaf-level rule sees the expansion: general is in, so this is not a scan-only run.
    assert cfg.scan_profiles is None
    assert cfg.scan_enabled("bola_idor") and not cfg.scan_enabled("xss_proof")
    # The declaration (not the expansion) is written back, and a reload expands it again.
    dumped = cfg.to_dict()
    assert dumped["worker_profiles"] == _BANK_GROUP_SELECTION
    again = load_experiment(write(tmp_path, {**dumped, "name": "again"}, "again.json"))
    assert again.worker_profiles == cfg.worker_profiles
    assert again.to_dict()["worker_profiles"] == _BANK_GROUP_SELECTION
    # A plain leaf list keeps no separate declaration and writes itself back.
    plain = load_experiment(write(tmp_path, mutated(worker_profiles=["general"]), "plain.json"))
    assert plain.worker_profiles_declared is None
    assert plain.to_dict()["worker_profiles"] == ["general"]


def test_mixed_group_and_leaf_worker_profiles_dedupe_in_order(tmp_path, isolated_groups):
    cfg = load_experiment(write(tmp_path, mutated(
        worker_profiles=["group:machine_oracle", "sqli_proof", "general"],
    )))
    assert cfg.worker_profiles == ("file_download_proof", "pentest_oracle", "sqli_proof", "general")
    assert cfg.to_dict()["worker_profiles"] == ["group:machine_oracle", "sqli_proof", "general"]


@pytest.mark.parametrize(
    ("declared", "message"),
    [
        (["group:nonexistent", "general"],
         r"\$\.worker_profiles: unknown worker group 'nonexistent'"),
        (["group:empty_grp"], r"\$\.worker_profiles: selects no worker profile"),
        (["group:recon_auth", "no_such_leaf"],
         r"\$\.worker_profiles: unknown worker profile id 'no_such_leaf'"),
        (["group:bad id"], r"\$\.worker_profiles\[0\]: must be a worker profile id or group"),
        (["group:recon_auth", "group:recon_auth"], r"must not repeat a profile"),
    ],
)
def test_bad_group_worker_profiles_are_rejected_at_load(
    tmp_path, isolated_groups, declared, message
):
    with pytest.raises(ExperimentError, match=message):
        load_experiment(write(tmp_path, mutated(worker_profiles=declared)))


def test_group_worker_profiles_gate_guidance_and_declarations_on_leaves(tmp_path, isolated_groups):
    # planner_guidance needs the family's leaf, which the group must actually contain.
    with pytest.raises(ExperimentError, match=r"must include bola_idor because planner_guidance"):
        load_experiment(write(tmp_path, mutated(
            worker_profiles=["group:recon_auth", "group:machine_oracle"],
            planner_guidance=["bola"],
        )))
    # An explicit bola_read_attestation is satisfied by bola_idor coming from authz_logic ...
    cfg = load_experiment(write(tmp_path, mutated(
        worker_profiles=["general", "group:authz_logic"], bola_read_attestation=True,
    ), "attest.json"))
    assert cfg.bola_read_attestation and "bola_idor" in cfg.worker_profiles
    # ... and refused when no selected group holds it.
    with pytest.raises(ExperimentError, match=r"requires bola_idor in worker_profiles"):
        load_experiment(write(tmp_path, mutated(
            worker_profiles=["group:recon_auth"], bola_read_attestation=True,
        ), "no-attest.json"))
    # Per-leaf provider routes resolve against the expanded selection.
    routed = load_experiment(write(tmp_path, mutated(
        worker_profiles=["group:recon_auth", "group:machine_oracle"],
        worker_profile_provider_files={"group:machine_oracle": "oracle.json"},
    ), "routed.json"))
    assert set(routed.worker_profile_provider_files) == {
        "file_download_proof", "pentest_oracle", "sqli_proof",
    }


@pytest.mark.parametrize("filename", BANK_FULL_CHECKLIST)
def test_bank_full_checklist_experiments_select_worker_groups(tmp_path, filename):
    from base_harness import worker_profiles

    raw, cfg = _load_shipped(tmp_path, filename)
    declared = raw["worker_profiles"]
    assert declared and all(item.startswith("group:") for item in declared)
    assert cfg.to_dict()["worker_profiles"] == declared
    # Live catalog: the expansion is exactly what the shared helper derives from the same
    # snapshot, and the leaves this run was written for are a subset of it.
    snapshot = worker_profiles.load_snapshot()
    assert cfg.worker_profiles == worker_profiles.expand_worker_profile_selectors(
        declared, snapshot
    )
    expected_subset = {"general"}
    if "group:authz_logic" in declared:
        expected_subset.add("bola_idor")
    if "group:machine_oracle" in declared:
        expected_subset |= {"pentest_oracle", "sqli_proof", "file_download_proof"}
    assert expected_subset <= set(cfg.worker_profiles)
