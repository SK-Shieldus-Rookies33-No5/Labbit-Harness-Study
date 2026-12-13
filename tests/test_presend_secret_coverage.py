"""Iter58a: a host refusal before the wire does not poison run-wide secret coverage.

Contract (Astra 6.2 audit of live run 758938ff, traffic seq 25): a credentialed call refused by
`AuthContextStore.inject` ("identity revalidation is unavailable") sent nothing, so its record
is a complete raw capture and must not open `capture_unattested`. Any exchange that injected a
credential, entered the client, prepared a request or read a response and is not attested
still fails closed. The run's first complete -> incomplete transition is reported once, with
enum codes and counters only.
"""

from __future__ import annotations

import json
from pathlib import Path
from threading import Thread
from uuid import NAMESPACE_DNS, uuid5

import httpx
import pytest
from test_pi_compaction import FakeWorker, PiModel, go, spec

from base_harness.app import Harness
from base_harness.config import ToolLimits
from base_harness.engine import ExplorationEngine
from base_harness.engine.checkpoint import RELEASE, TAIL_TABLE
from base_harness.planner import Planner
from base_harness.run_checkpoint import CheckpointSupport
from base_harness.run_notes import RunNotesStore
from base_harness.tools import ToolRegistry
from base_harness.tools.auth import AuthContextError, AuthContextStore, CredentialVariant
from base_harness.tools.builtin.common.api_inventory import secret_coverage_unverified
from base_harness.tools.builtin.common.http import (
    _refused_before_wire,
    _WireProgress,
    http_tools,
    send_recorded,
)
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.secret_index import CoverageGap, GapProducer
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic.store import TrafficStore
from base_harness.types import EngineEventType, ToolContext

ORIGIN = "http://app.test"
RUN = "run"
WORKER = "worker"
SECRET = "Bearer iter58a-presend-credential-value"


def _stores(tmp_path: Path) -> tuple[AuthContextStore, TransactionStore, TrafficStore, list]:
    traffic = TrafficStore(tmp_path / "run.sqlite3")
    store = TransactionStore(durable_sink=traffic)
    store.bind_worker(WORKER, RUN, "intent-1")
    events: list[dict] = []
    store.set_run_secret_gap_listener(RUN, events.append)
    auth = AuthContextStore()
    return auth, store, traffic, events


def _expired_account(auth: AuthContextStore) -> None:
    """An account context whose lease expired after a verified identity, with no revalidation
    requested: `inject` refuses with "identity revalidation is unavailable"."""
    auth.begin_account_login(RUN, ORIGIN, "owner")
    auth.register("owner", origin=ORIGIN, headers={"Authorization": SECRET})
    auth.finish_account_login(RUN, ORIGIN, "owner", "owner")
    auth.inject("owner", ORIGIN + "/api/users/me", {}, identity_proof_id="setup:identity")
    auth.finish_identity_attempt("owner", "setup:identity", complete=True)
    auth.verify_account(
        RUN, ORIGIN, "owner", "owner",
        principal_id=str(uuid5(NAMESPACE_DNS, "owner")),
        proof_id="setup:identity", lease_seconds=0,
    )


def _live_account(auth: AuthContextStore) -> None:
    auth.register("owner", origin=ORIGIN, headers={"Authorization": SECRET})


def _request_tool(store, auth, transport, **kwargs):
    return http_tools(store, ToolLimits(), auth_store=auth, transport=transport, **kwargs)[0]


def _notes(store: TransactionStore) -> RunNotesStore:
    return RunNotesStore(
        coverage_verified=lambda: store.run_secret_coverage(RUN).verified,
        run_secret_check=lambda text: store.run_text_contains_secret(RUN, text),
    )


def _note_written(notes: RunNotesStore, fact: str) -> bool:
    return notes.write(
        round_index=1, producer_intent_id="intent-1", topic="spa_route", fact=fact
    ).written


def test_presend_identity_refusal_keeps_run_coverage_complete(tmp_path: Path) -> None:
    auth, store, traffic, events = _stores(tmp_path)
    _expired_account(auth)
    dispatched: list[str] = []
    tool = _request_tool(store, auth, httpx.MockTransport(
        lambda request: (dispatched.append(str(request.url)), httpx.Response(200))[1]
    ))

    result = tool.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner"},
        ToolContext(WORKER, "refused"),
    )

    assert result.is_error
    assert dispatched == []
    record = store.get(WORKER, "refused")
    assert record["execution"]["error"] == (
        "AuthContextError: identity revalidation is unavailable"
    )
    assert record["response"] is None
    assert "prepared_request_sha256" not in record["execution"]
    assert SECRET not in json.dumps(record)
    # Stored and counted as a raw capture: durable and index counts stay reconciled.
    assert traffic.count(run_id=RUN) == 1
    assert store.run_secret_index_state(WORKER) == (True, 1)
    assert store.run_secret_coverage_gaps(RUN) == {}
    assert store.run_secret_coverage(RUN).verified
    assert events == []
    # The run-wide consumers that the live run lost stay open.
    assert secret_coverage_unverified(store, ToolContext(WORKER, "inventory")) == (False, False)
    notes = _notes(store)
    assert _note_written(notes, "route /#/orders renders a list")
    assert notes.deliverable() == (notes.notes(), 0)


def test_presend_unknown_context_keeps_run_coverage_complete(tmp_path: Path) -> None:
    auth, store, _traffic, events = _stores(tmp_path)
    tool = _request_tool(store, auth, httpx.MockTransport(lambda request: httpx.Response(200)))
    tool.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "missing"},
        ToolContext(WORKER, "unknown"),
    )
    assert store.get(WORKER, "unknown")["execution"]["error"] == (
        "AuthContextError: unknown auth context"
    )
    assert store.run_secret_coverage(RUN).verified and events == []


@pytest.mark.parametrize("variant", [None, CredentialVariant("bearer", "owner")])
def test_injection_failure_after_local_credential_preparation(tmp_path, monkeypatch, variant):
    auth, store, _, events = _stores(tmp_path)
    auth.register("owner", origin=ORIGIN, headers={"Cookie": "sid=private-cookie"})
    prepared = []
    if variant is None:
        original = httpx.Cookies.set_cookie_header

        def fail_after_cookie(self, request):
            original(self, request)
            prepared.append(request.headers["Cookie"])
            raise AuthContextError("private-cookie")

        monkeypatch.setattr(httpx.Cookies, "set_cookie_header", fail_after_cookie)
    else:
        def fail_after_variant(*args, register_secrets, **kwargs):
            prepared.append("derived-private-value")
            register_secrets(prepared)
            raise AuthContextError("credential variant is unavailable")

        monkeypatch.setattr(auth, "inject_variant", fail_after_variant)
    sent = []
    record = send_recorded(
        {"url": ORIGIN + "/", "auth_context_id": "owner"}, None, ToolContext(WORKER, "local"),
        store=store, limits=ToolLimits(), proxy=None, auth_store=auth, credential_variant=variant,
        transport=httpx.MockTransport(lambda request: sent.append(request)),
    )
    assert prepared and not sent and record["response"] is None
    assert "prepared_request_sha256" not in record["execution"]
    assert events == [{
        "gap": "capture_unattested", "producer": "tool_capture", "capture_seq": 1, "traffic_seq": 1,
    }]
    assert not _note_written(_notes(store), "route /#/orders renders a list")


def test_transport_error_after_send_still_fails_closed_with_one_event(tmp_path: Path) -> None:
    auth, store, traffic, events = _stores(tmp_path)
    _live_account(auth)
    sent: list[str] = []

    def timeout(request: httpx.Request) -> httpx.Response:
        sent.append(request.headers.get("authorization", ""))
        raise httpx.ReadTimeout("synthetic timeout")

    tool = _request_tool(store, auth, httpx.MockTransport(timeout))
    for call_id in ("sent-1", "sent-2"):
        tool.handler(
            {"url": ORIGIN + "/api/orders", "auth_context_id": "owner"},
            ToolContext(WORKER, call_id),
        )

    assert sent == [SECRET, SECRET]
    record = store.get(WORKER, "sent-1")
    assert record["response"] is None
    assert record["execution"]["error"] == "ReadTimeout"
    assert "prepared_request_sha256" in record["execution"]
    assert store.run_secret_coverage_gaps(RUN) == {"capture_unattested": 2}
    assert not store.run_secret_coverage(RUN).verified
    assert secret_coverage_unverified(store, ToolContext(WORKER, "inventory"))[0]
    assert not _note_written(_notes(store), "route /#/orders renders a list")
    # Exactly one first-transition event, enum codes and counters only.
    assert events == [{
        "gap": "capture_unattested", "producer": "tool_capture",
        "capture_seq": 1, "traffic_seq": 1,
    }]
    assert traffic.last_seq(RUN) == 2
    rendered = json.dumps(events)
    assert SECRET not in rendered and "iter58a-presend" not in rendered


def test_injected_credential_without_transport_still_fails_closed(tmp_path: Path) -> None:
    """The budget refuses after `inject` returned: the credential reached the wire headers,
    so this exchange is not a pre-send refusal (fail closed, Iter58a invariant)."""
    auth, store, _traffic, events = _stores(tmp_path)
    _live_account(auth)
    budget = NetworkRequestBudget(0)
    tool = _request_tool(
        store, auth, httpx.MockTransport(lambda request: httpx.Response(200)),
        network_budget=budget,
    )
    tool.handler(
        {"url": ORIGIN + "/api/orders", "auth_context_id": "owner"},
        ToolContext(WORKER, "budget"),
    )
    assert store.get(WORKER, "budget")["execution"]["error"] == (
        "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED"
    )
    assert store.run_secret_coverage_gaps(RUN) == {"capture_unattested": 1}
    assert [event["gap"] for event in events] == ["capture_unattested"]


def _refused_record(**execution) -> dict:
    return {"response": None, "execution": {"error": "AuthContextError", **execution}}


@pytest.mark.parametrize(
    ("record", "credential_preparation_started", "transport_attempted", "expected"),
    [
        (_refused_record(), False, False, True),
        (_refused_record(), True, False, False),
        (_refused_record(), False, True, False),
        (_refused_record(prepared_request_sha256="0" * 64), False, False, False),
        ({"response": {"status": 500}, "execution": {"error": "X"}}, False, False, False),
        ({"response": None, "execution": {"error": None}}, False, False, False),
    ],
)
def test_refused_before_wire_needs_every_signal_absent(
    record: dict, credential_preparation_started: bool, transport_attempted: bool, expected: bool
) -> None:
    wire = _WireProgress()
    wire.credential_preparation_started = credential_preparation_started
    wire.transport_attempted = transport_attempted
    assert _refused_before_wire(record, wire) is expected


def test_first_gap_is_reported_once_per_run_with_the_first_reason() -> None:
    store = TransactionStore()
    events: list[dict] = []
    store.set_run_secret_gap_listener(RUN, events.append)
    store.register_run_secrets(RUN, "x" * 40)
    assert events == []
    store.mark_run_secret_coverage_incomplete(RUN, producer=GapProducer.SQLMAP)
    store.mark_run_secret_coverage_incomplete(RUN, CoverageGap.RESUMED)
    store.register_run_secrets(RUN, "")
    assert events == [{
        "gap": "producer_unattested", "producer": "sqlmap", "capture_seq": 0, "traffic_seq": 0,
    }]
    # Another run has its own transition; a listener that raises never reaches the caller.
    store.set_run_secret_gap_listener("other", lambda _data: (_ for _ in ()).throw(OSError()))
    store.mark_run_secret_coverage_incomplete("other", CoverageGap.RESUMED)
    assert store.run_secret_coverage_gaps("other") == {"resumed": 1}
    store.discard(RUN)
    store.mark_run_secret_coverage_incomplete(RUN)
    assert len(events) == 1


def test_first_gap_counters_and_source_survive_interleaved_capture(tmp_path):
    _, store, _, events = _stores(tmp_path)
    record = {
        "transaction_id": "first", "request": {
            "url": ORIGIN, "method": "GET", "headers": [{"name": "Authorization", "value": SECRET}],
        }, "response": None, "execution": {},
    }

    def observer(_forms):
        later = Thread(target=lambda: store.add(WORKER, {**record, "transaction_id": "second"}))
        later.start()
        later.join(2)
        store.register_run_secrets(WORKER, "")

    store.set_run_secret_observer(RUN, observer)
    store.add(WORKER, record, secret_capture_provenance="unattested")
    assert store.run_secret_coverage_gaps(RUN) == {"capture_unattested": 1, "invalid_secret": 1}
    assert store.run_secret_index_state(WORKER) == (False, 2)
    assert events == [{
        "gap": "capture_unattested", "producer": "tool_capture", "capture_seq": 1, "traffic_seq": 1,
    }]


def test_first_gap_drops_untrusted_source_and_noninteger_traffic_sequence():
    class Sink:
        def last_seq(self, run_id):
            return "8877665544332211"

    store = TransactionStore(durable_sink=Sink())
    events = []
    store.set_run_secret_gap_listener(RUN, events.append)
    store.mark_run_secret_coverage_incomplete(RUN, producer=SECRET)
    assert events == [{
        "gap": "producer_unattested", "producer": "unspecified", "capture_seq": 0, "traffic_seq": 0,
    }]


def test_gap_producer_values_and_event_type_are_the_log_contract() -> None:
    assert [producer.value for producer in GapProducer] == [
        "tool_capture", "proxy_capture", "secret_registration", "browser_login", "sqlmap",
        "run_recovery", "unspecified",
    ]
    assert EngineEventType.SECRET_COVERAGE_FIRST_GAP.value == "secret_coverage_first_gap"
    assert TAIL_TABLE[EngineEventType.SECRET_COVERAGE_FIRST_GAP.value] == RELEASE


class _GapWorker(FakeWorker):
    def __init__(self, store: TransactionStore) -> None:
        super().__init__()
        self.store = store

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        for _ in range(2):
            self.store.mark_run_secret_coverage_incomplete(
                RUN, producer=GapProducer.BROWSER_LOGIN
            )
        return super().execute_intent(intent, run_id=run_id, round_index=round_index, **kwargs)


def test_engine_emits_the_first_gap_event_once() -> None:
    store = TransactionStore()
    store.register_run_secrets(RUN, SECRET)
    engine = ExplorationEngine(Planner(PiModel([go(1), go(2)]), ToolRegistry()), _GapWorker(store))
    engine.checkpoint_support = CheckpointSupport(
        store, RUN,
        set_gap_listener=lambda callback: store.set_run_secret_gap_listener(RUN, callback),
    )
    seen = []
    engine.run(spec(max_rounds=2), run_id=RUN, on_event=seen.append)
    gaps = [event for event in seen if event.event == "secret_coverage_first_gap"]
    assert len(gaps) == 1
    assert gaps[0].data == {
        "gap": "producer_unattested", "producer": "browser_login",
        "capture_seq": 0, "traffic_seq": 0,
    }
    assert "iter58a-presend" not in json.dumps(gaps[0].data)


def test_first_gap_during_event_callback_does_not_block_capture():
    store = TransactionStore()
    engine = ExplorationEngine(Planner(PiModel([go(1)]), ToolRegistry()), FakeWorker())
    engine.checkpoint_support = CheckpointSupport(
        store, RUN, set_gap_listener=lambda cb: store.set_run_secret_gap_listener(RUN, cb),
    )
    completed = []
    seen = []

    def on_event(event):
        seen.append(event.event)
        if event.event == "engine_run_started":
            worker = Thread(target=lambda: store.mark_run_secret_coverage_incomplete(RUN))
            worker.start()
            worker.join(2)
            completed.append(not worker.is_alive())

    engine.run(spec(max_rounds=1), run_id=RUN, on_event=on_event)
    assert completed == [True]
    assert seen[:2] == ["engine_run_started", "secret_coverage_first_gap"]


def test_engine_reports_gap_opened_by_credential_seeding_before_start():
    store = TransactionStore()
    # The application registers objective credentials while it constructs CheckpointSupport.
    class Seed:
        _objective_secrets = ("",)

    engine = ExplorationEngine(Planner(PiModel([go(1)]), ToolRegistry()), FakeWorker())
    engine.checkpoint_support = Harness._checkpoint_support(Seed(), store, RUN)
    seen = []
    engine.run(spec(max_rounds=1), run_id=RUN, on_event=seen.append)
    assert seen[0].event == "engine_run_started"
    assert [event.data for event in seen if event.event == "secret_coverage_first_gap"] == [{
        "gap": "invalid_secret", "producer": "secret_registration", "capture_seq": 0,
        "traffic_seq": 0,
    }]
