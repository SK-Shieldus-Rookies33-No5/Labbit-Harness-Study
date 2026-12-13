"""Observed BOLA POST routes vs. the run's write policy (Iter57a).

Contract: once any worker's ordinary POST to a route is observed, `app_worker` guards that
route in the run's `BolaPostGate` so a BOLA verifier cannot replay it as an unreviewed
cross-account write. Live runs 3d8b3180 / ac1ed2ac showed the guard also refusing every later
non-BOLA `http_send` POST to the same `write_policy.allow` route with
`BOLA_POST_EXACT_GRANT_REQUIRED`, although the write policy had screened and charged it.

Protected here:
- a non-BOLA worker bound as a policy writer sends a write-policy-charged POST to an
  observed route (once on the wire, one ledger charge), and the proxy admits only that
  same prepared request once;
- unbound (BOLA) workers, case routes guarded with `guard_url`, calls without a ledger ticket,
  and write-policy denials (body, deny list, path outside `allow`) stay refused with nothing
  sent and nothing charged.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event
from typing import Any

import httpx
import pytest

from base_harness import worker_profiles
from base_harness.app_worker import _LoopIntentWorker, _observed_post_policy_writer
from base_harness.bola_post_gate import BolaPostGate
from base_harness.config import HarnessConfig, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.safety import PatternOutputGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    FinishReason,
    IntentTask,
    Message,
    ModelResponse,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
    ToolStatus,
)
from tests.test_write_policy import CTX_TEST1, ORIGIN, RUN, WORKER, Run

ROUTE = ORIGIN + "/api/inquiries/new"


class Harness:
    """A real http_send behind the run guard, with the run's observed-route POST gate."""

    def __init__(self, gate: BolaPostGate, run: Run | None = None) -> None:
        self.run = run if run is not None else Run()
        self.gate = gate
        self.sent: list[httpx.Request] = []
        self.traffic = TransactionStore()
        self.traffic.bind_worker(WORKER, RUN)
        registry = ToolRegistry()
        registry.register_all(default_tools(
            self.traffic, ToolLimits(), auth_store=self.run.store,
            transport=httpx.MockTransport(self._target), bola_post_gate=gate,
        ))
        self.executor = DefaultToolExecutor(registry, self.run.guard, ToolLimits())

    def _target(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request)
        return httpx.Response(201, json={"id": "i-2"})

    def bind_writer(self) -> None:
        ledger = self.run.ledger
        self.gate.bind_policy_writer(
            WORKER, lambda call_id, method, url: ledger.holds_ticket(
                WORKER, call_id, method, url,
            ),
        )

    def post(self, call_id: str, *, url: str = ROUTE, body: str = '{"title":"t"}') -> Any:
        arguments = {
            "method": "POST", "url": url, "body": body,
            "headers": {"Content-Type": "application/json"}, "auth_context_id": CTX_TEST1,
        }
        return self.executor.execute(
            ToolCall(call_id, "http_send", arguments), ToolContext(WORKER, call_id),
        )

    def error(self, call_id: str) -> Any:
        record = self.traffic.get(WORKER, call_id)
        return None if record is None else record["execution"]["error"]


def _observed_gate() -> BolaPostGate:
    gate = BolaPostGate(())
    gate.guard_observed_url(ROUTE)
    return gate


def test_bound_non_bola_writer_sends_a_write_policy_post_to_an_observed_route():
    harness = Harness(_observed_gate())
    harness.bind_writer()

    result = harness.post("w-1")

    assert result.status == ToolStatus.OK, result.content
    assert result.approval_ref == "WRITE-POLICY-0"
    assert harness.error("w-1") is None
    assert len(harness.sent) == 1 and harness.sent[0].method == "POST"
    assert harness.run.ledger.usage()["total"] == 1
    assert harness.run.ledger.usage()["pending_tickets"] == 0


def test_unbound_worker_is_still_refused_on_an_observed_route_before_dispatch():
    # The pre-fix behaviour for every worker, kept for BOLA workers (never bound as writers).
    harness = Harness(_observed_gate())

    harness.post("w-1")

    assert harness.error("w-1") == "BOLA_POST_EXACT_GRANT_REQUIRED"
    assert harness.sent == []


def test_case_route_guarded_with_guard_url_keeps_requiring_an_exact_grant():
    gate = BolaPostGate(())
    gate.guard_url(ROUTE)
    gate.guard_observed_url(ROUTE)  # an observation never relaxes a case route
    harness = Harness(gate)
    harness.bind_writer()

    harness.post("w-1")

    assert harness.error("w-1") == "BOLA_POST_EXACT_GRANT_REQUIRED"
    assert harness.sent == []
    constructor_case = Harness(BolaPostGate([ROUTE]))
    constructor_case.bind_writer()
    constructor_case.post("w-2")
    assert constructor_case.error("w-2") == "BOLA_POST_EXACT_GRANT_REQUIRED"
    assert constructor_case.sent == []


def test_write_policy_denials_stay_blocked_for_a_bound_writer():
    harness = Harness(_observed_gate())
    for url in (ORIGIN + "/api/admin/users", ORIGIN + "/api/transfers"):
        harness.gate.guard_observed_url(url)
    harness.bind_writer()

    body_denied = harness.post("w-1", body=json.dumps({"title": "t", "password": "p"}))
    deny_listed = harness.post("w-2", url=ORIGIN + "/api/admin/users")
    outside_allow = harness.post("w-3", url=ORIGIN + "/api/transfers")

    assert body_denied.status == ToolStatus.BLOCKED
    assert "write_policy:WRITE_POLICY_BODY_DENIED" in body_denied.content
    assert deny_listed.status == ToolStatus.BLOCKED
    assert outside_allow.status == ToolStatus.BLOCKED
    assert harness.sent == []
    assert harness.run.ledger.usage()["total"] == 0
    # The paired allow: the same bound worker's in-policy write still reaches the target.
    assert harness.post("w-4").status == ToolStatus.OK
    assert len(harness.sent) == 1


@pytest.mark.parametrize(("case_path", "observed_path"), [
    ("new", "n%65w"),
    ("n%65w", "new"),
    ("café", "caf%c3%a9"),
])
def test_observation_of_an_equivalent_case_path_still_requires_an_exact_grant(
    case_path, observed_path,
):
    collection = ORIGIN + "/api/inquiries/"
    gate = BolaPostGate([collection + case_path])
    gate.guard_observed_url(collection + observed_path)
    harness = Harness(gate)
    harness.bind_writer()

    harness.post("same-case", url=collection + observed_path)

    assert harness.error("same-case") == "BOLA_POST_EXACT_GRANT_REQUIRED"
    assert harness.sent == []
    gate.guard_observed_url(collection + "different")
    assert harness.post("different-case", url=collection + "different").status == ToolStatus.OK
    assert len(harness.sent) == 1


def test_gate_admits_only_a_call_the_ledger_holds_and_the_proxy_only_that_request_once():
    gate = _observed_gate()
    run = Run()
    harness = Harness(gate, run)
    harness.bind_writer()
    headers = [("content-type", "application/json")]
    body = b'{"title":"t"}'

    def tool(call_id: str) -> bool:
        return gate.check(
            channel="tool", run_id=WORKER, call_id=call_id, method="POST", url=ROUTE,
            headers=headers, body=body,
        )

    def proxy(call_id: str, payload: bytes = body) -> bool:
        return gate.check(
            channel="proxy", run_id=WORKER, call_id=call_id, method="POST", url=ROUTE,
            headers=headers, body=payload, reserve_proxy=True,
        )

    assert not tool("no-ticket")  # the guard never charged this call
    assert not proxy("no-ticket")
    assert run.ledger.reserve(WORKER, "c-1", "POST", ROUTE, 0)
    assert not proxy("c-1")  # the proxy cannot open a pass the tool channel did not
    assert tool("c-1")
    assert not tool("c-1")  # one tool-channel use per call
    assert not proxy("c-1", b'{"title":"changed"}')
    assert proxy("c-1")
    assert not proxy("c-1")  # one proxy use per pass
    assert run.ledger.holds_ticket(WORKER, "c-1", "POST", ROUTE)  # read-only, not redeemed
    assert not run.ledger.holds_ticket(WORKER, "c-1", "PUT", ROUTE)
    assert not run.ledger.holds_ticket(WORKER, "c-1", "POST", ROUTE + "x")
    default_port = ROUTE.replace("bank.test", "BANK.TEST:443")
    assert run.ledger.holds_ticket(WORKER, "c-1", "post", default_port)
    assert not run.ledger.holds_ticket(WORKER, "c-1", "POST", ROUTE + "?view=other")
    assert not run.ledger.holds_ticket(WORKER, "c-1", "POST", ROUTE.replace("bank", "user@bank"))
    assert run.ledger.usage()["total"] == 1

    assert run.ledger.reserve(WORKER, "c-2", "POST", ROUTE, 0)
    gate.release_policy_writer(WORKER)
    assert not tool("c-2")  # a released (finished) worker is no longer a policy writer


@pytest.mark.parametrize("change", ["release", "release_and_rebind", "promote_route"])
def test_in_flight_admission_cannot_outlive_its_writer_or_observed_route(change):
    gate = _observed_gate()
    harness = Harness(gate)
    checked, resume = Event(), Event()

    def admitted(call_id: str, method: str, url: str) -> bool:
        live = harness.run.ledger.holds_ticket(WORKER, call_id, method, url)
        checked.set()
        return resume.wait(5) and live

    gate.bind_policy_writer(WORKER, admitted)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(harness.post, "in-flight")
        try:
            assert checked.wait(5)
            if change == "promote_route":
                gate.guard_url(ROUTE)
            else:
                gate.release_policy_writer(WORKER)
                if change == "release_and_rebind":
                    gate.bind_policy_writer(WORKER, admitted)
        finally:
            resume.set()
        pending.result(timeout=5)

    assert harness.error("in-flight") == "BOLA_POST_EXACT_GRANT_REQUIRED"
    assert harness.sent == []
    assert harness.run.ledger.usage()["total"] == 1
    assert harness.run.ledger.usage()["pending_tickets"] == 0


def test_rebinding_a_worker_discards_its_unspent_proxy_pass():
    gate = _observed_gate()
    harness = Harness(gate)
    harness.bind_writer()
    assert harness.run.ledger.reserve(WORKER, "old", "POST", ROUTE, 0)
    request = dict(run_id=WORKER, call_id="old", method="POST", url=ROUTE, headers=(), body=b"")
    assert gate.check(channel="tool", **request)
    harness.bind_writer()
    assert not gate.check(channel="proxy", **request)
    assert harness.post("fresh").status == ToolStatus.OK
    assert len(harness.sent) == 1


def test_only_non_bola_intents_become_policy_writers():
    def intent(**changes: Any) -> IntentTask:
        values: dict[str, Any] = {
            "id": "i", "intent": "x", "task": "x", "instructions": "", "tools": (),
            "max_steps": 1, "max_tool_calls": 1,
        }
        return IntentTask(**{**values, **changes})

    assert _observed_post_policy_writer(intent(profile_id="general"))
    assert _observed_post_policy_writer(intent(profile_id="xss_proof"))
    assert _observed_post_policy_writer(intent(profile_id="file_download_proof"))
    assert not _observed_post_policy_writer(intent(profile_id="bola_idor"))
    assert not _observed_post_policy_writer(
        intent(profile_id="general", bola_candidate_id="bola_0123456789abcdef"),
    )


@pytest.mark.parametrize(("profile_id", "bola_candidate_id", "writer"), [
    ("general", "", True),
    ("bola_idor", "", False),
    ("general", "bola_0123456789abcdef", False),
])
def test_worker_binds_a_policy_writer_only_for_non_bola_intents_and_releases_it(
    tmp_path, profile_id, bola_candidate_id, writer,
):
    """Real intent dispatch: the binding lives exactly as long as a non-BOLA worker."""
    gate = _observed_gate()
    asked: list[tuple[str, str, str, str]] = []
    seen: list[tuple[str, bool]] = []

    def admission(worker_run_id: str, call_id: str, method: str, url: str) -> bool:
        asked.append((worker_run_id, call_id, method, url))
        return True

    def probe(_arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        seen.append((context.run_id, gate.check(
            channel="tool", run_id=context.run_id, call_id=context.call_id, method="POST",
            url=ROUTE, headers=(), body=b"{}",
        )))
        return ToolOutput("probed")

    registry = ToolRegistry()
    registry.register(ToolSpec(
        "probe", "Probe the observed POST gate",
        {"type": "object", "properties": {}, "additionalProperties": False}, probe,
    ))
    snapshot = worker_profiles.load_snapshot()
    snapshot = replace(snapshot, profiles={
        **snapshot.profiles,
        **{name: replace(snapshot.profiles[name], allowed_tools=None)
           for name in ("general", "bola_idor")},
    })
    policy = PolicyConfig(allowed_hosts=("bank.test",))
    config = HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path, policy=policy)
    model = ScriptedClient([
        ModelResponse(
            Message("assistant", tool_calls=(ToolCall("p-1", "probe", {}),)),
            FinishReason.TOOL_CALLS,
        ),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ])
    worker = _LoopIntentWorker(
        model=model, registry=registry, snapshot=snapshot,
        executor=DefaultToolExecutor(registry, DefaultPolicyGuard(policy), config.tools),
        store=TransactionStore(), config=config, system_prompt="mock",
        output_guard=PatternOutputGuard(), run_dir=tmp_path,
        observed_post_gate=gate, observed_post_write_admission=admission,
    )
    worker.execute_intent(IntentTask(
        "i-1", "probe", "probe the gate", "", ("probe",), 4, 2,
        profile_id=profile_id, bola_candidate_id=bola_candidate_id,
    ), run_id=RUN, round_index=1)

    assert len(seen) == 1
    worker_run_id, passed = seen[0]
    assert passed is writer
    assert asked == ([(worker_run_id, "p-1", "POST", ROUTE)] if writer else [])
    # Teardown released the binding: the same worker ID is refused afterwards.
    assert not gate.check(
        channel="tool", run_id=worker_run_id, call_id="late", method="POST", url=ROUTE,
        headers=(), body=b"{}",
    )
