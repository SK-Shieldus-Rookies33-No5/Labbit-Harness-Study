"""Trust anchor and loop/worker provenance for sqli_verify (design v2 section 5, L0-L6, A2b)."""

import json
from dataclasses import asdict, replace

import httpx
import pytest

from base_harness import app as app_module
from base_harness.app import (
    Harness,
    _LoopIntentWorker,
    _sqli_attestation_records,
    _sqli_trust_anchor,
)
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig, ToolLimits
from base_harness.deadline import Deadline, deadline_scope
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.report.json_reporter import JsonReporter
from base_harness.server.api import _serialize_result
from base_harness.settlement import Criteria
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.sqli import bind_sqli_verifier, probe_urls
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    AttestedSqliReview,
    EngineRunResult,
    EngineStopReason,
    EvidenceRef,
    ExplorationState,
    Finding,
    FinishReason,
    IntentExecutionSummary,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PolicyDecision,
    RunLifecycleStatus,
    RunResult,
    StopReason,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolResult,
    ToolSpec,
    ToolStatus,
    Verdict,
    VerifiedSqliExecution,
    WorkerExecutionArtifact,
)

IDS = [f"h{i}" for i in range(9)]
PASS_CODE = "NO_SQLI_OBSERVED_IN_SCOPE"
FAIL_CODE = "SQLI_REPRODUCED_ERROR_CONTROL"
LIMITS = LoopLimits(max_steps=6, max_tool_calls=40, repeat_call_limit=50)


def _spec(name="sqli_verify"):
    return ToolSpec(name, "d", {"type": "object"}, lambda args, ctx: "x")


ANCHOR = bind_sqli_verifier(TransactionStore()).verify


def _finding(verdict=Verdict.PASS, code=PASS_CODE, ids=IDS, check="sqli", **extra):
    return Finding(
        check=check, verdict=verdict, title="t", target="http://127.0.0.1/items?id=1",
        rationale="r", evidence=tuple(EvidenceRef(i) for i in ids), reason_code=code, **extra,
    )


class _Catalog:
    def get(self, name):
        return None

    def names(self):
        return ["http_request", "sqli_verify"]

    def schemas(self):
        return []


class _Sink:
    def emit(self, event, **data):
        pass


class _StubExecutor:
    """http_request calls succeed; sqli_verify returns the crafted result."""

    def __init__(self, verify_result, http=None):
        self.verify_result = verify_result
        self.http = http or {}

    def execute(self, call, context):
        if call.name == "sqli_verify":
            return self.verify_result(call)
        extra = self.http.get(call.id, {})
        return ToolResult(call.id, call.name, ToolStatus.OK, "ok", **extra)


def _calls(*calls):
    return ModelResponse(Message("assistant", tool_calls=calls), FinishReason.TOOL_CALLS)


def _stop():
    return ModelResponse(Message("assistant", "done"), FinishReason.STOP)


def _attest(
    *, anchor=ANCHOR, dispatched=ANCHOR, finding=None, ids=IDS, parameter="id", args=None,
    name="sqli_verify", content=None, result_kw=None, call_id="v1", findings=None,
    http_names=None, http=None, http_ids=IDS,
):
    finding = finding or _finding()
    if args is None:
        args = {"parameter": parameter, "transaction_ids": list(ids)}

    def verify_result(call):
        kw = {"findings": findings if findings is not None else (finding,),
              "dispatched_spec": dispatched}
        kw.update(result_kw or {})
        body = content if content is not None else json.dumps(asdict(finding))
        return ToolResult(kw.pop("call_id", call.id), kw.pop("name", call.name),
                          kw.pop("status", ToolStatus.OK), body, **kw)

    http_calls = tuple(
        ToolCall(cid, (http_names or {}).get(cid, "http_request"), {"url": f"http://x/{cid}"})
        for cid in http_ids
    )
    model = ScriptedClient([
        _calls(*http_calls), _calls(ToolCall(call_id, name, args)), _stop(),
    ])
    loop = AgentLoop(
        model, _Catalog(), _StubExecutor(verify_result, http), _Sink(), LIMITS,
        trusted_sqli_verifier=anchor,
    )
    return loop.run("verify", run_id="w1")


def _closed(result):
    return result.verified_sqli_executions


def test_control_attests_pass_and_fail():
    result = _attest()
    assert _closed(result) == (VerifiedSqliExecution("v1", 0, "id", tuple(IDS)),)
    assert result.attested_sqli_reviews == ()
    failed = _attest(finding=_finding(Verdict.FAIL, FAIL_CODE))
    assert _closed(failed) == (VerifiedSqliExecution("v1", 0, "id", tuple(IDS)),)


# ---- L0: object identity of the dispatched spec -------------------------------------


@pytest.mark.parametrize("case", ["trusted_none", "other_object", "none"])
def test_l0_requires_the_exact_trusted_object(case):
    kwargs = {
        "trusted_none": {"anchor": None},
        "other_object": {"dispatched": bind_sqli_verifier(TransactionStore()).verify},
        "none": {"dispatched": None},
    }[case]
    result = _attest(**kwargs)
    assert _closed(result) == ()
    assert result.attested_sqli_reviews == ()
    assert len(result.findings) == 1  # the finding itself is still recorded


# ---- L1..L6: each violated condition removes the attestation ------------------------

BAD_ARGS = {
    "wrong_name": {"name": "blind_sqli_verify"},
    "extra_key": {"args": {"parameter": "id", "transaction_ids": IDS, "verdict": "PASS"}},
    "missing_key": {"args": {"transaction_ids": IDS}},
    "empty_parameter": {"parameter": ""},
    "non_string_parameter": {"args": {"parameter": 3, "transaction_ids": IDS}},
}


@pytest.mark.parametrize("case", sorted(BAD_ARGS))
def test_l1_call_shape(case):
    assert _closed(_attest(**BAD_ARGS[case])) == ()


BAD_RESULT = {
    "call_id_mismatch": {"result_kw": {"call_id": "other"}},
    "name_mismatch": {"result_kw": {"name": "other"}},
    "status_error": {"result_kw": {"status": ToolStatus.ERROR}},
    "synthetic": {"result_kw": {"synthetic": True}},
    "truncated": {"result_kw": {"truncated": True}},
    "two_findings": {"findings": (_finding(), _finding())},
    "no_findings": {"findings": ()},
}


@pytest.mark.parametrize("case", sorted(BAD_RESULT))
def test_l2_result_shape(case):
    assert _closed(_attest(**BAD_RESULT[case])) == ()


BAD_FINDING = {
    "other_check": _finding(check="xss"),
    "missing_evidence": _finding(missing_evidence=("body",)),
    "pass_with_fail_code": _finding(Verdict.PASS, FAIL_CODE),
    "fail_with_pass_code": _finding(Verdict.FAIL, PASS_CODE),
    "review_with_pass_code": _finding(Verdict.REVIEW, PASS_CODE),
    "pass_no_code": _finding(Verdict.PASS, ""),
}


@pytest.mark.parametrize("case", sorted(BAD_FINDING))
def test_l3_finding_outcome(case):
    assert _closed(_attest(finding=BAD_FINDING[case])) == ()


@pytest.mark.parametrize(
    "ids",
    [
        IDS[:8],
        IDS + ["h9"],
        IDS[:8] + ["h0"],
    ],
    ids=["eight", "ten", "duplicate"],
)
def test_l4_nine_distinct_ids(ids):
    http_ids = tuple(dict.fromkeys([*IDS, *ids]))
    result = _attest(ids=ids, finding=_finding(ids=ids), http_ids=http_ids)
    assert _closed(result) == ()


def test_l4_order_must_match_finding_evidence():
    swapped = [IDS[1], IDS[0], *IDS[2:]]
    assert _closed(_attest(ids=swapped, finding=_finding(ids=IDS))) == ()
    assert _closed(_attest(ids=IDS, finding=_finding(ids=swapped))) == ()


def test_l5_every_id_is_this_workers_http_evidence_call():
    assert _closed(_attest(http_names={"h4": "read_file"})) == ()
    assert _closed(_attest(http_ids=tuple(IDS[:8]))) == ()  # h8 never ran
    assert _closed(_attest(http_names={"h4": "http_send"})) != ()


def test_l5_truncated_http_results_still_count_as_evidence():
    truncated = {cid: {"truncated": True} for cid in IDS}
    result = _attest(http=truncated)
    assert len(_closed(result)) == 1


@pytest.mark.parametrize("case", ["mismatch", "not_json", "list"])
def test_l6_content_must_equal_the_finding(case):
    other = asdict(_finding(Verdict.FAIL, FAIL_CODE))
    content = {
        "mismatch": json.dumps(other),
        "not_json": "plain text",
        "list": "[]",
    }[case]
    assert _closed(_attest(content=content)) == ()


# ---- REVIEW attestation ---------------------------------------------------------------


@pytest.mark.parametrize("code", ["CONFLICTING", "SUSPECTED_UNCONFIRMED"])
@pytest.mark.parametrize("count", [1, 3, 9])
def test_review_attested_for_reopening_codes(code, count):
    ids = IDS[:count]
    result = _attest(finding=_finding(Verdict.REVIEW, code, ids=ids), ids=ids)
    assert _closed(result) == ()
    assert result.attested_sqli_reviews == (
        AttestedSqliReview("v1", 0, "id", code, tuple(ids)),
    )


@pytest.mark.parametrize("code", ["NOT_OBSERVABLE", "INCOMPLETE_TEST", "", "SQLI_REPRODUCED"])
def test_review_with_other_reason_is_not_attested(code):
    result = _attest(finding=_finding(Verdict.REVIEW, code))
    assert result.attested_sqli_reviews == ()
    assert _closed(result) == ()


REVIEW = _finding(Verdict.REVIEW, "CONFLICTING", ids=IDS[:3])


@pytest.mark.parametrize(
    "kwargs",
    [
        {"anchor": None},
        {"dispatched": None},
        {"dispatched": _spec()},
        {"name": "blind_sqli_verify"},
        {"result_kw": {"truncated": True}},
        {"result_kw": {"synthetic": True}},
        {"finding": _finding(Verdict.REVIEW, "CONFLICTING", ids=IDS[:3], check="blind-sqli")},
        {"content": "{}"},
        {"http_names": {"h1": "read_file"}},
        {"ids": [IDS[2], IDS[1], IDS[0]]},  # order differs from the finding's evidence
        {"ids": IDS[:2]},  # fewer than the finding cites
    ],
    ids=[
        "no_anchor", "no_dispatch", "other_spec", "other_tool", "truncated", "synthetic",
        "other_family", "bad_content", "non_http_evidence", "reordered", "subset",
    ],
)
def test_review_attestation_rejects(kwargs):
    base = {"finding": REVIEW, "ids": IDS[:3]}
    base.update(kwargs)
    if "finding" in kwargs and "ids" not in kwargs:
        base["ids"] = IDS[:3]
    assert _attest(**base).attested_sqli_reviews == ()
    assert _attest(**{"finding": REVIEW, "ids": IDS[:3]}).attested_sqli_reviews != ()


# ---- executor: dispatched_spec -------------------------------------------------------


class _Guard:
    def __init__(self, allowed=True):
        self.allowed = allowed

    def check(self, spec, arguments):
        return PolicyDecision.allow() if self.allowed else PolicyDecision.deny("t", "no")


def _executor(*specs, guard=None, limits=None, extra_secrets=None):
    registry = ToolRegistry()
    registry.register_all(specs)
    return DefaultToolExecutor(
        registry, guard or _Guard(), limits or ToolLimits(timeout_s=2.0),
        extra_secrets=extra_secrets,
    )


def _echo(output="ok", name="echo", **kwargs):
    return ToolSpec(
        name, "d", {"type": "object", "properties": {"n": {"type": "integer"}}},
        lambda args, ctx: output, **kwargs,
    )


def _context():
    return ToolContext("run", "c1")


def test_executor_marks_the_dispatched_spec_on_normal_calls():
    spec = _echo()
    result = _executor(spec).execute(ToolCall("c1", "echo", {}), _context())
    assert result.ok and result.dispatched_spec is spec
    structured = ToolSpec("s", "d", {"type": "object"}, lambda a, c: ToolOutput("body"))
    result = _executor(structured).execute(ToolCall("c1", "s", {}), _context())
    assert result.dispatched_spec is structured


def test_executor_dispatched_spec_survives_truncation_and_secret_masking():
    spec = _echo("x" * 300 + " SECRET")
    executor = _executor(spec, limits=ToolLimits(max_output_chars=100),
                         extra_secrets=lambda: ["SECRET"])
    result = executor.execute(ToolCall("c1", "echo", {}), _context())
    assert result.truncated and "SECRET" not in result.content
    assert result.dispatched_spec is spec


def test_executor_marks_nothing_when_the_handler_did_not_produce_output():
    def boom(args, ctx):
        raise RuntimeError("boom")

    def slow(args, ctx):
        import time

        time.sleep(0.5)
        return "late"

    bad_return = ToolSpec("bad", "d", {"type": "object"}, lambda a, c: 42)
    cases = {
        "unknown": (_executor(_echo()), ToolCall("c1", "nope", {}), ToolStatus.UNKNOWN_TOOL),
        "invalid_args": (_executor(_echo()), ToolCall("c1", "echo", {"n": "x"}),
                         ToolStatus.INVALID_ARGS),
        "policy_block": (_executor(_echo(), guard=_Guard(False)), ToolCall("c1", "echo", {}),
                         ToolStatus.BLOCKED),
        "handler_exception": (
            _executor(ToolSpec("boom", "d", {"type": "object"}, boom)),
            ToolCall("c1", "boom", {}), ToolStatus.ERROR,
        ),
        "handler_timeout": (
            _executor(ToolSpec("slow", "d", {"type": "object"}, slow, timeout_s=0.05)),
            ToolCall("c1", "slow", {}), ToolStatus.TIMEOUT,
        ),
        "invalid_return": (_executor(bad_return), ToolCall("c1", "bad", {}), ToolStatus.ERROR),
    }
    for label, (executor, call, status) in cases.items():
        result = executor.execute(call, _context())
        assert result.status is status, label
        assert result.dispatched_spec is None, label


def test_executor_marks_nothing_when_not_started_for_lack_of_time():
    executor = _executor(_echo())
    with deadline_scope(Deadline(0.0, clock=lambda: 10.0)):
        result = executor.execute(ToolCall("c1", "echo", {}), _context())
    assert result.status is ToolStatus.TIMEOUT and "not started" in result.content
    assert result.dispatched_spec is None


def test_dispatched_spec_is_internal_only():
    result = ToolResult("c", "n", ToolStatus.OK, "x", dispatched_spec=ANCHOR)
    assert "dispatched_spec" not in repr(result)
    assert result == ToolResult("c", "n", ToolStatus.OK, "x")


# ---- binding and composition-root contract -------------------------------------------


def _clean_transport():
    def respond(request):
        mutated = request.url.params["id"].endswith("'")
        doc = {"rows": []} if mutated else {"rows": [[1, "alpha"]]}
        return httpx.Response(200, json=doc, headers={"Cache-Control": "no-store"})

    return httpx.MockTransport(respond)


def _registry(store, binding, *, verify_spec=None):
    registry = ToolRegistry()
    specs = default_tools(
        store, ToolLimits(), transport=_clean_transport(), sqli_binding=binding
    )
    for spec in specs:
        if verify_spec is not None and spec.name == "sqli_verify":
            spec = verify_spec
        registry.register(spec)
    return registry


# main's verifier contract: sqli_verify judges only attempts after this run's immutable plan.
_PLAN_CALL = ToolCall(
    "p0", "sqli_plan", {"url": "http://localhost/items?id=alpha", "parameter": "id"}
)


def _real_run(registry, anchor, store_run_id="w1"):
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits(timeout_s=5.0)
    )
    urls = probe_urls("http://localhost/items?id=alpha", "id")
    http = tuple(ToolCall(f"h{i}", "http_request", {"url": u}) for i, u in enumerate(urls))
    model = ScriptedClient([
        _calls(_PLAN_CALL),
        _calls(*http),
        _calls(ToolCall("v1", "sqli_verify", {"parameter": "id", "transaction_ids": IDS})),
        _stop(),
    ])
    loop = AgentLoop(model, registry, executor, _Sink(), LIMITS, trusted_sqli_verifier=anchor)
    return loop.run("verify", run_id=store_run_id)


def test_binding_uses_one_sqli_tools_call_and_names_the_verifier():
    store = TransactionStore()
    binding = bind_sqli_verifier(store)
    assert binding.store is store
    assert binding.verify.name == "sqli_verify"
    assert any(spec is binding.verify for spec in binding.specs)
    assert [s.name for s in binding.specs] == ["sqli_plan", "sqli_verify"]
    registry = _registry(store, binding)
    assert registry.get("sqli_verify") is binding.verify


def test_default_tools_rejects_a_binding_for_another_store():
    store_a, store_b = TransactionStore(), TransactionStore()
    with pytest.raises(ValueError):
        default_tools(store_a, ToolLimits(), sqli_binding=bind_sqli_verifier(store_b))


def test_worker_rejects_a_binding_for_another_store():
    store_a, store_b = TransactionStore(), TransactionStore()
    with pytest.raises(ValueError):
        _LoopIntentWorker(
            model=None, registry=None, snapshot=None, executor=None, store=store_a,
            config=None, output_guard=None, run_dir=None,
            sqli_binding=bind_sqli_verifier(store_b),
        )


def test_a2b_same_factory_other_store_is_not_attested():
    store_a, store_b = TransactionStore(), TransactionStore()
    bind_a, bind_b = bind_sqli_verifier(store_a), bind_sqli_verifier(store_b)
    assert bind_a.verify.name == bind_b.verify.name
    assert bind_a.verify.handler.__code__ is bind_b.verify.handler.__code__
    assert bind_a.verify is not bind_b.verify
    # B's store holds a clean nine-sample chain; the worker's HTTP calls go to store A.
    specs_b = {s.name: s for s in default_tools(
        store_b, ToolLimits(), transport=_clean_transport(), sqli_binding=bind_b)}
    # B's own immutable plan for the same worker run, taken before its nine samples.
    assert not specs_b["sqli_plan"].handler(
        _PLAN_CALL.arguments, ToolContext("w1", _PLAN_CALL.id)
    ).is_error
    for cid, url in zip(IDS, probe_urls("http://localhost/items?id=alpha", "id"), strict=True):
        assert not specs_b["http_request"].handler({"url": url}, ToolContext("w1", cid)).is_error

    mismatched = _real_run(_registry(store_a, bind_a, verify_spec=bind_b.verify), bind_a.verify)
    assert [f.verdict for f in mismatched.findings] == [Verdict.PASS]
    assert mismatched.verified_sqli_executions == ()

    # Control: registry and anchor are the same exact object (fresh store; ids are per run).
    store_c = TransactionStore()
    bind_c = bind_sqli_verifier(store_c)
    control = _real_run(_registry(store_c, bind_c), bind_c.verify)
    assert [f.verdict for f in control.findings] == [Verdict.PASS]
    assert len(control.verified_sqli_executions) == 1
    chains, reviews = _sqli_attestation_records(store_c, "w1", control)
    assert reviews == () and len(chains) == 1
    assert chains[0].chain_exact and chains[0].bodies_complete
    assert chains[0].origin == "http://localhost" and chains[0].path == "/items"
    assert chains[0].response_statuses == (200,) * 9
    assert all(len(h) == 64 for h in chains[0].request_sha256)


def test_executor_without_dispatch_marker_yields_no_attestation():
    class Unmarked(DefaultToolExecutor):
        def execute(self, call, context):
            return replace(super().execute(call, context), dispatched_spec=None)

    store = TransactionStore()
    binding = bind_sqli_verifier(store)
    registry = _registry(store, binding)
    executor = Unmarked(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits(timeout_s=5.0))
    urls = probe_urls("http://localhost/items?id=alpha", "id")
    http = tuple(ToolCall(f"h{i}", "http_request", {"url": u}) for i, u in enumerate(urls))
    model = ScriptedClient([
        _calls(_PLAN_CALL),
        _calls(*http),
        _calls(ToolCall("v1", "sqli_verify", {"parameter": "id", "transaction_ids": IDS})),
        _stop(),
    ])
    result = AgentLoop(
        model, registry, executor, _Sink(), LIMITS, trusted_sqli_verifier=binding.verify
    ).run("verify", run_id="w1")
    assert len(result.findings) == 1 and result.verified_sqli_executions == ()


def test_trust_anchor_requires_the_registry_to_serve_the_bound_object():
    store = TransactionStore()
    binding = bind_sqli_verifier(store)
    assert _sqli_trust_anchor(_registry(store, binding), binding) is binding.verify
    other = bind_sqli_verifier(TransactionStore())
    assert _sqli_trust_anchor(_registry(store, binding, verify_spec=other.verify), binding) is None
    assert _sqli_trust_anchor(_registry(store, binding), None) is None
    assert _sqli_trust_anchor(_registry(store, binding, verify_spec=_spec()), binding) is None


# ---- Harness assembly (single-run branches) -----------------------------------------


class _RecordingLoop(AgentLoop):
    seen: list = []

    def __init__(self, *args, **kwargs):
        type(self).seen.append(kwargs.get("trusted_sqli_verifier"))
        super().__init__(*args, **kwargs)


@pytest.fixture
def recorded_loops(monkeypatch):
    _RecordingLoop.seen = []
    monkeypatch.setattr(app_module, "AgentLoop", _RecordingLoop)
    return _RecordingLoop.seen


def _text(text="done"):
    return ModelResponse(Message("assistant", text), FinishReason.STOP)


def test_single_run_default_registry_passes_the_bound_spec(tmp_path, recorded_loops):
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=ScriptedClient([_text()]))
    assert harness._sqli_binding is not None
    assert harness._sqli_binding.store is harness._store
    assert harness._registry.get("sqli_verify") is harness._sqli_binding.verify
    harness.run("task")
    assert recorded_loops == [harness._sqli_binding.verify]


def test_single_run_custom_tools_never_passes_an_anchor(tmp_path, recorded_loops):
    store = TransactionStore()
    # A custom tool with the built-in name must never be trusted.
    tools = [
        spec if spec.name != "sqli_verify" else _spec()
        for spec in default_tools(store, ToolLimits())
    ]
    harness = Harness(
        HarnessConfig(log_dir=tmp_path), model=ScriptedClient([_text()]), tools=tools, store=store
    )
    assert harness._sqli_binding is None
    harness.run("task")
    assert recorded_loops == [None]


def test_single_run_swapped_registry_object_gets_no_anchor(tmp_path, recorded_loops):
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=ScriptedClient([_text()]))
    foreign = bind_sqli_verifier(TransactionStore())
    harness._registry._specs["sqli_verify"] = foreign.verify
    harness.run("task")
    assert recorded_loops == [None]


def test_single_run_http_proxy_branch_binds_the_run_store(tmp_path, recorded_loops):
    harness = Harness(
        HarnessConfig(log_dir=tmp_path), model=ScriptedClient([_text()]), use_http_proxy=True
    )
    harness.run("task")
    assert len(recorded_loops) == 1
    anchor = recorded_loops[0]
    assert anchor is not None and anchor is not harness._sqli_binding.verify


COVERAGE_RULE = {
    "rules": [{
        "artifact": "coverage_sqli", "kind": "csv", "required": True, "allow_empty": True,
        "columns": ["unit_id", "state", "reason", "worker_run_id", "verifier_call_id"],
        "producer": "coverage_ledger", "attempts": ["scope:" + "0" * 64],
    }],
}


def _engine(harness, tmp_path):
    return harness._build_engine(
        ObjectiveSpec("o"), tmp_path, planner_model=ScriptedClient([]), revalidator=None,
        exporter=None,
    )


def test_engine_default_registry_worker_gets_the_bound_store_and_spec(tmp_path):
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=ScriptedClient([]))
    worker = _engine(harness, tmp_path)._worker
    binding = worker._sqli_binding
    assert binding is not None
    assert binding.store is worker._store and binding.store is not harness._store
    assert worker._registry.get("sqli_verify") is binding.verify


def test_engine_custom_registry_worker_gets_no_binding(tmp_path):
    store = TransactionStore()
    harness = Harness(
        HarnessConfig(log_dir=tmp_path), model=ScriptedClient([]),
        tools=default_tools(store, ToolLimits()), store=store,
    )
    assert _engine(harness, tmp_path)._worker._sqli_binding is None


def test_engine_rejects_sqli_coverage_with_custom_tools(tmp_path):
    store = TransactionStore()
    harness = Harness(
        HarnessConfig(log_dir=tmp_path), model=ScriptedClient([]),
        tools=default_tools(store, ToolLimits()), store=store,
    )
    declared = ObjectiveSpec("sqli")
    # Bypass the scope-grammar check of the declaration: only the rule's identity matters here.
    object.__setattr__(declared, "criteria", Criteria.parse(COVERAGE_RULE))
    with pytest.raises(ValueError, match="coverage_sqli requires the built-in verifier tools"):
        harness._build_engine(
            declared, tmp_path, planner_model=None, revalidator=None, exporter=None
        )
    undeclared = ObjectiveSpec("sqli")
    try:
        harness._build_engine(
            undeclared, tmp_path, planner_model=None, revalidator=None, exporter=None
        )
    except ValueError as exc:  # other assembly requirements are not under test here
        assert "coverage_sqli" not in str(exc)


# ---- worker-level chain / review records ---------------------------------------------


def _chain_store(*, mutate=None):
    """Nine real captures in a real TransactionStore (run w1) from the sqli plan."""
    store = TransactionStore()
    specs = {s.name: s for s in default_tools(
        store, ToolLimits(), transport=_clean_transport(),
        sqli_binding=bind_sqli_verifier(store))}
    urls = probe_urls("http://localhost/items?id=alpha", "id")
    for cid, url in zip(IDS, urls, strict=True):
        assert not specs["http_request"].handler({"url": url}, ToolContext("w1", cid)).is_error
    if mutate:
        mutate(store)
    return store


def _run_result(finding=None, execution=None, reviews=()):
    finding = finding or _finding()
    return RunResult(
        "w1", "t", StopReason.COMPLETED, "", (finding,), 1, 1, "", "",
        verified_sqli_executions=(execution,) if execution else (),
        attested_sqli_reviews=tuple(reviews),
    )


EXEC = VerifiedSqliExecution("v1", 0, "id", tuple(IDS))


def _records(store, **kwargs):
    return _sqli_attestation_records(store, "w1", _run_result(execution=EXEC, **kwargs))


def test_chain_record_from_unmasked_captures():
    (chain,), reviews = _records(_chain_store())
    assert reviews == ()
    assert chain.verifier_call_id == "v1" and chain.parameter == "id"
    assert chain.transaction_ids == tuple(IDS)
    assert chain.chain_exact and chain.bodies_complete
    assert chain.verdict == "PASS" and chain.reason_code == PASS_CODE


def _set(index, fn):
    def mutate(store):
        fn(store.get("w1", IDS[index]))

    return mutate


@pytest.mark.parametrize(
    "mutation",
    [
        _set(1, lambda r: r["request"].update(url="http://localhost/items?id=other")),
        _set(2, lambda r: r["request"].update(url="http://localhost/items?id=alpha&x=1")),
        _set(3, lambda r: r["request"].update(method="POST")),
        _set(4, lambda r: r["request"].update(body={"state": "captured", "text": "a=1"})),
        _set(5, lambda r: r["request"].update(headers=[["X-Other", "1"]])),
    ],
    ids=["mutation_url", "baseline_url", "method", "body", "headers"],
)
def test_chain_exact_false_when_the_chain_is_not_exact(mutation):
    (chain,), _ = _records(_chain_store(mutate=mutation))
    assert chain.chain_exact is False
    assert chain.bodies_complete is True


def test_chain_exact_false_for_probe_urls_error():
    def mutate(store):
        store.get("w1", IDS[0])["request"]["url"] = "http://localhost/items?x=1"

    (chain,), _ = _records(_chain_store(mutate=mutate))
    assert chain.chain_exact is False


def test_bodies_incomplete_when_truncated_or_missing_response():
    def truncate(store):
        store.get("w1", IDS[7])["response"]["body"]["truncated"] = True

    def drop(store):
        store.get("w1", IDS[8])["response"] = None

    for mutate in (truncate, drop):
        (chain,), _ = _records(_chain_store(mutate=mutate))
        assert chain.bodies_complete is False and chain.chain_exact is True
    (chain,), _ = _records(_chain_store(mutate=drop))
    assert chain.response_statuses[-1] == 0


def test_missing_prepared_request_hash_is_an_empty_string():
    def mutate(store):
        store.get("w1", IDS[0])["execution"].pop("prepared_request_sha256", None)

    (chain,), _ = _records(_chain_store(mutate=mutate))
    assert chain.request_sha256[0] == "" and chain.request_sha256[1] != ""


def test_no_attestation_means_no_record_and_missing_captures_skip():
    store = _chain_store()
    assert _sqli_attestation_records(store, "w1", _run_result()) == ((), ())
    assert _sqli_attestation_records(TransactionStore(), "w1", _run_result(execution=EXEC)) == (
        (), ()
    )


def test_review_record_takes_origin_and_path_from_the_first_cited_transaction():
    review = AttestedSqliReview("v2", 0, "id", "CONFLICTING", ("h3", "h1"))
    finding = _finding(Verdict.REVIEW, "CONFLICTING", ids=["h3", "h1"])
    chains, (record,) = _sqli_attestation_records(
        _chain_store(), "w1", _run_result(finding=finding, reviews=(review,))
    )
    assert chains == ()
    assert (record.verifier_call_id, record.parameter, record.reason_code) == (
        "v2", "id", "CONFLICTING"
    )
    assert (record.origin, record.path) == ("http://localhost", "/items")
    assert record.transaction_ids == ("h3", "h1")


def test_review_record_skipped_without_a_parsable_first_transaction():
    review = AttestedSqliReview("v2", 0, "id", "CONFLICTING", ("gone", "h1"))
    result = _run_result(finding=_finding(Verdict.REVIEW, "CONFLICTING"), reviews=(review,))
    assert _sqli_attestation_records(_chain_store(), "w1", result) == ((), ())

    def mutate(store):
        store.get("w1", "h1")["request"]["url"] = "not a url"

    review = AttestedSqliReview("v2", 0, "id", "CONFLICTING", ("h1",))
    result = _run_result(finding=_finding(Verdict.REVIEW, "CONFLICTING"), reviews=(review,))
    assert _sqli_attestation_records(_chain_store(mutate=mutate), "w1", result) == ((), ())


# ---- public copies omit the internal fields (T-B2) ------------------------------------


def test_public_report_and_api_omit_the_sqli_attestations():
    review = AttestedSqliReview("v2", 0, "id", "CONFLICTING", ("h1",))
    run = _run_result(execution=EXEC, reviews=(review,))
    report = json.loads(JsonReporter().render(run))
    assert "verified_sqli_executions" not in report["run"]
    assert "attested_sqli_reviews" not in report["run"]

    summary = IntentExecutionSummary("i", "w1", 1, "x", "t", StopReason.COMPLETED, "", 1, 1)
    artifact = WorkerExecutionArtifact("i", "w1", run, "", "", summary=summary)
    result = EngineRunResult(
        "r", ObjectiveSpec("o"), RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED, ExplorationState("r"),
        worker_artifacts={"i": artifact},
    )
    published = _serialize_result(result)["worker_artifacts"]["i"]["result"]
    assert "verified_sqli_executions" not in published
    assert "attested_sqli_reviews" not in published
