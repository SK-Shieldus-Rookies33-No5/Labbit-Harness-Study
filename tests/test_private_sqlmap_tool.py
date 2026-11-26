from base_harness.app import _task_tooling
from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.types import ToolCall, ToolContext, ToolSpec, ToolStatus
from base_harness.worker_profiles import load_snapshot


def test_sqlmap_is_private_to_proof_worker_and_keeps_policy_guard():
    public = ToolRegistry()
    public.register(ToolSpec("read_file", "read", {"type": "object"}, lambda *_: "read"))
    private = ToolSpec(
        "sqlmap_sqli_scan", "scan",
        {"type": "object", "properties": {"url": {"type": "string"},
                                          "method": {"type": "string"}}},
        lambda *_: "scan",
        mutating=True, url_params=("url",),
    )
    approval = Approval("test-sqlmap", "sqlmap_sqli_scan", "GET", "https://bank.test/*", 1)
    executor = DefaultToolExecutor(
        public, DefaultPolicyGuard(PolicyConfig(
            allowed_hosts=("bank.test",), approvals=(approval,)
        )), ToolLimits(),
    )
    snapshot = load_snapshot()
    proof_catalog, proof_executor = _task_tooling(
        snapshot, snapshot.profiles["sqli_proof"], ("read_file",), 2, public, executor, private
    )
    general_catalog, _ = _task_tooling(
        snapshot, snapshot.profiles["general"], ("read_file",), 2, public, executor, private
    )
    assert proof_catalog.get(private.name) is private
    assert general_catalog.get(private.name) is None
    context = ToolContext("run", "call")
    out_of_scope = proof_executor.execute(
        ToolCall("a", private.name, {"method": "GET", "url": "https://other.test/p"}),
        context,
    )
    assert out_of_scope.status is ToolStatus.BLOCKED
    allowed = proof_executor.execute(
        ToolCall("b", private.name, {"method": "GET", "url": "https://bank.test/p"}),
        context,
    )
    assert allowed.status is ToolStatus.OK
    exhausted = proof_executor.execute(
        ToolCall("c", private.name, {"method": "GET", "url": "https://bank.test/p"}),
        context,
    )
    assert exhausted.status is ToolStatus.BLOCKED
