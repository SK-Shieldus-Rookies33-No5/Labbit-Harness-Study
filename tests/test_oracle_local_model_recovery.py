"""BUG-21: a local model's `pentest_oracle` arguments that named the right record the wrong way.

Contract owner: tools/builtin/oracle/baseline.py (`_reference`, `_missing_target_detail`) and
adapter.py (the AUTH_CONTEXT_UNAVAILABLE details). If it breaks, a worker whose planner handed
it an earlier recording loops through other transaction IDs or gives up, and the oracle
verdict for that parameter is never recorded (live: run 27b5430f, Qwen 65 calls, 26 errors).

Every case is a pattern from the worker event logs of runs 27b5430f, 660f5810 and 19751271:
  * `source_worker_run_id` given the capturing worker's intent label ("sqli_terms_r11"), not
    its run ID: 20 of the 26 errors in 27b5430f; each transaction existed under that intent.
  * a real worker run ID of a different worker (19751271).
  * a worker run ID passed as `baseline_call_id` (27b5430f, oracle_faqunion_ssti30c).
  * a baseline recorded without the parameter (`GET /api/terms` for `context`,
    `.../stats` for `groupBy`, `/api/notices?size=20` for `keyword`).
  * an authenticated baseline of another worker named without its auth context.

Each refusal is paired with the allowed call, so an implementation that resolves nothing (or
everything) fails, and the cross-worker invariants (same run, objective scope, masking,
ambiguity, the auth context binding) are checked to hold for the label form too.
Real here: the sending path over a mock transport, TransactionStore, TrafficStore.
"""

from __future__ import annotations

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.tools.builtin.common.http import send_recorded
from base_harness.tools.builtin.oracle.baseline import (
    BaselineError,
    BaselineRequest,
    resolve_baseline,
)
from base_harness.tools.builtin.oracle.catalog import ORACLE_KINDS
from base_harness.tools.transactions import REFERENCE_KEY, TransactionStore
from base_harness.traffic import TrafficStore
from base_harness.types import ToolContext

ORIGIN = "http://127.0.0.1:18080"
APPROVAL = f"{ORIGIN}/api/*"
SPEC = ORACLE_KINDS["sqli"]
RUN = "run-27b5430f"
# Worker run IDs are 32 hex digits; intents are the planner's labels.
SRC = "a2bb5a8e0000000000000000a2bb5a8e"
SRC_INTENT = "sqli_terms_r11"
OTHER = "509c7f48a1fe4705bc0954c6867fe4d1"
OTHER_INTENT = "r14_catalog_domains_unvisited"
ORACLE = "f08e60dbd41f4f1d82a8111078307255"
TERMS = "call_2egI4Nj82o7B7KaWuO5HVxCqIBfru7ZK"


def _respond(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"items": []})


def _record(store: TransactionStore, worker: str, call_id: str, url: str) -> None:
    send_recorded(
        {"method": "GET", "url": url, "headers": {"Accept": "application/json"}},
        None, ToolContext(worker, call_id, timeout_s=1.0),
        store=store, limits=ToolLimits(), transport=httpx.MockTransport(_respond),
        proxy=None, auth_store=None,
    )


def _in_scope(url: str) -> tuple[bool, str]:
    return (url.startswith(ORIGIN + "/api/"), "outside the objective")


def _resolve(store: TransactionStore, call_id: str = TERMS, param: str = "context", *,
             worker: str = ORACLE, **arguments):
    return resolve_baseline(
        store, ToolContext(worker, "call_oracle"),
        {"baseline_call_id": call_id, "target_param": param, "location": "query",
         "oracle_kind": "sqli", **arguments},
        SPEC, approval_url=APPROVAL,
    )


@pytest.fixture
def shared() -> TransactionStore:
    """Two earlier workers of one run, each under its own intent, then discarded locally."""
    store = TransactionStore(durable_sink=TrafficStore(":memory:"))
    with store.worker_binding(SRC, RUN, SRC_INTENT, _in_scope):
        _record(store, SRC, TERMS, f"{ORIGIN}/api/terms?context=main")
        _record(store, SRC, "call_terms_bare", f"{ORIGIN}/api/terms")
        _record(store, SRC, "call_outside", f"{ORIGIN}/admin/terms?context=main")
    store.discard(SRC)
    with store.worker_binding(OTHER, RUN, OTHER_INTENT, _in_scope):
        _record(store, OTHER, "call_hours", f"{ORIGIN}/api/hours?query=banking")
    store.discard(OTHER)
    return store


# --------------------------------------------------------------------------- the selector


def test_intent_label_selects_the_recording_that_intent_captured(shared) -> None:
    """27b5430f orctermsor38a: nine calls, each `source_worker_run_id="sqli_terms_r11"`."""
    with shared.worker_binding(ORACLE, RUN, "orctermsor38a", _in_scope):
        by_label = _resolve(shared, source_worker_run_id=SRC_INTENT)
        assert isinstance(by_label, BaselineRequest), by_label
        assert (by_label.owned, by_label.call_id, by_label.path, by_label.query) == (
            False, TERMS, "/api/terms", (("context", "main"),))
        # The provenance is the capturing worker run, never the label.
        reference, _ = shared.resolve_reference(ORACLE, TERMS, None)  # the cached copy
        assert reference[REFERENCE_KEY]["source_worker_run_id"] == SRC
        assert reference[REFERENCE_KEY]["source_intent_id"] == SRC_INTENT
        # The same baseline by run ID, by label again (now cached) and without a selector.
        assert _resolve(shared, source_worker_run_id=SRC) == by_label
        assert _resolve(shared, source_worker_run_id=SRC_INTENT) == by_label
        assert _resolve(shared) == by_label


def test_run_id_first_then_label_still_resolves(shared) -> None:
    """The store pins a reference to its first source; a later label for it is not a re-point."""
    with shared.worker_binding(ORACLE, RUN, "orc", _in_scope):
        first = _resolve(shared, source_worker_run_id=SRC)
        assert isinstance(first, BaselineRequest)
        assert _resolve(shared, source_worker_run_id=SRC_INTENT) == first


@pytest.mark.parametrize("selector", [OTHER, OTHER_INTENT, "sqli_faq_union_r17"])
def test_selector_of_another_worker_is_refused_with_the_one_to_use(shared, selector) -> None:
    """19751271: a real run ID of a worker that did not capture the transaction; also an
    intent that did not capture it, and a label no worker ran as. Never re-pointed."""
    with shared.worker_binding(ORACLE, RUN, "orc", _in_scope):
        refused = _resolve(shared, source_worker_run_id=selector)
        assert isinstance(refused, BaselineError) and refused.code == "BASELINE_NOT_FOUND"
        assert f"worker run '{SRC}'" in refused.detail
        assert f"intent '{SRC_INTENT}'" in refused.detail
        assert f"pass source_worker_run_id '{SRC}' or leave it out" in refused.detail
        # Following the detail resolves it.
        assert isinstance(_resolve(shared, source_worker_run_id=SRC), BaselineRequest)
        # Refused again after the reference is cached: the cache does not widen the selector.
        assert _resolve(shared, source_worker_run_id=selector).code == "BASELINE_NOT_FOUND"


def test_label_keeps_the_scope_run_and_ambiguity_checks(shared) -> None:
    with shared.worker_binding(ORACLE, RUN, "orc", _in_scope):
        # Objective scope: the store's check, through the label too.
        outside = _resolve(shared, "call_outside", source_worker_run_id=SRC_INTENT)
        assert outside.code == "BASELINE_OUT_OF_SCOPE"
    # A worker with no objective scope bound reads no other worker's record, by any selector.
    with shared.worker_binding("c" * 32, RUN, "no-scope", None):
        for selector in (SRC_INTENT, SRC, None):
            got = _resolve(shared, worker="c" * 32, source_worker_run_id=selector) \
                if selector else _resolve(shared, worker="c" * 32)
            assert got.code == "BASELINE_NOT_FOUND"
    # Another run's worker never sees this run's traffic.
    with shared.worker_binding("d" * 32, "run-other", "orc", _in_scope):
        got = _resolve(shared, worker="d" * 32, source_worker_run_id=SRC_INTENT)
        assert got.code == "BASELINE_NOT_FOUND"


def test_a_transaction_two_workers_captured_stays_ambiguous_by_label() -> None:
    store = TransactionStore(durable_sink=TrafficStore(":memory:"))
    for worker, intent in ((SRC, SRC_INTENT), (OTHER, OTHER_INTENT)):
        with store.worker_binding(worker, RUN, intent, _in_scope):
            _record(store, worker, "disc_000000000000", f"{ORIGIN}/api/terms?context=main")
        store.discard(worker)
    with store.worker_binding(ORACLE, RUN, "orc", _in_scope):
        got = _resolve(store, "disc_000000000000", source_worker_run_id=SRC_INTENT)
        assert got.code == "BASELINE_AMBIGUOUS"
        # Paired: the run ID chooses one.
        assert isinstance(
            _resolve(store, "disc_000000000000", source_worker_run_id=SRC), BaselineRequest)


def test_not_found_says_what_each_argument_is(shared) -> None:
    """27b5430f oracle_faqunion_ssti30c passed a worker run ID as baseline_call_id."""
    with shared.worker_binding(ORACLE, RUN, "orc", _in_scope):
        got = _resolve(shared, SRC, source_worker_run_id=SRC_INTENT)
        assert got.code == "BASELINE_NOT_FOUND"
        assert got.detail.startswith(f"unknown transaction_id '{SRC}'")
        assert "baseline_call_id is the transaction_id a recording tool printed" in got.detail
        assert "never a worker run ID" in got.detail
        assert "intent label" in got.detail


# --------------------------------------------------------------------------- the parameter


@pytest.mark.parametrize(("url", "param", "names", "near"), [
    (f"{ORIGIN}/api/terms", "context", "none", None),                        # 27b5430f r12
    (f"{ORIGIN}/api/notices?size=20", "keyword", "size", None),              # 27b5430f 29b
    (f"{ORIGIN}/api/stats?groupby=type&page=1", "groupBy", "groupby, page", "groupby"),
])
def test_missing_parameter_names_what_the_baseline_holds(url, param, names, near) -> None:
    store = TransactionStore()
    _record(store, ORACLE, "call_base", url)
    got = _resolve(store, "call_base", param)
    assert isinstance(got, BaselineError) and got.code == "TARGET_PARAM_NOT_FOUND"
    assert got.detail.startswith("target_param is not a query parameter of the baseline GET")
    assert f"(its recorded query parameters: {names})" in got.detail
    assert ("did you mean" in got.detail) is (near is not None)
    if near:
        assert f"did you mean '{near}'?" in got.detail
    assert "record one first with verifier_baseline or http_request" in got.detail
    # Names only: no recorded value is listed.
    for value in ("20", "type"):
        assert value not in got.detail
    # Paired: the same record with the parameter it holds resolves.
    held = url.partition("?")[2].partition("=")[0]
    if held:
        assert isinstance(_resolve(store, "call_base", held), BaselineRequest)


def test_missing_parameter_of_a_reference_copy_lists_names_not_masked_values() -> None:
    store = TransactionStore(durable_sink=TrafficStore(":memory:"))
    with store.worker_binding(SRC, RUN, SRC_INTENT, _in_scope):
        _record(store, SRC, "call_tok", f"{ORIGIN}/api/notices?access_token=tok-9f8e7d6c5b&page=1")
    store.discard(SRC)
    with store.worker_binding(ORACLE, RUN, "orc", _in_scope):
        got = _resolve(store, "call_tok", "keyword", source_worker_run_id=SRC_INTENT)
        assert got.code == "TARGET_PARAM_NOT_FOUND"
        assert "access_token, page" in got.detail
        assert "tok-9f8e7d6c5b" not in got.detail


def test_many_names_are_bounded() -> None:
    store = TransactionStore()
    query = "&".join(f"p{i}=v" for i in range(30))
    _record(store, ORACLE, "call_many", f"{ORIGIN}/api/x?{query}")
    got = _resolve(store, "call_many", "q")
    assert "p19, ..." in got.detail and "p20" not in got.detail


# --------------------------------------------------------------------------- end to end


def _kit_on(shared: TransactionStore, tmp_path, monkeypatch, target, **kwargs):
    import oracle_support

    monkeypatch.setattr(oracle_support, "TransactionStore", lambda: shared)
    return oracle_support.Kit(tmp_path, target, baseline=None, **kwargs)


def test_label_selected_baseline_runs_the_oracle_once_under_its_approval(
    tmp_path, monkeypatch,
) -> None:
    from oracle_support import BASE, WORKER, Target, vulnerable

    from base_harness.types import Verdict

    shared = TransactionStore(durable_sink=TrafficStore(":memory:"))
    with Target(vulnerable) as target:
        kit = _kit_on(shared, tmp_path, monkeypatch, target)

        def allow(_url):
            return True, ""

        with shared.worker_binding("w-src", "run-1", "sqli_search_r5", allow):
            kit.record("/search?q=books&page=2", BASE, worker="w-src")
        shared.discard("w-src")
        seeded = len(target.requests)
        with shared.worker_binding(WORKER, "run-1", "oracle_search_r9", allow):
            # Refused first (a label of no capturing intent): nothing sent, nothing spent.
            refused = kit.call("reflection", call_id="o-wrong", source_worker_run_id="sqli_r4")
            assert refused.is_error and refused.content.startswith("BASELINE_NOT_FOUND: ")
            assert "pass source_worker_run_id 'w-src'" in refused.content
            assert len(target.requests) == seeded and kit.authorized == []
            # The planner's label: the oracle runs on the earlier worker's recording.
            output = kit.call("reflection", source_worker_run_id="sqli_search_r5")
            assert not output.is_error, output.content
            assert output.findings[0].verdict is Verdict.FAIL
            assert [(m, d.allowed) for m, _u, _w, d in kit.authorized] == [("GET", True)]
            assert output.approval_ref == "EXPERIMENT-ORACLE-GET"


def test_auth_refusals_name_the_recovery_but_not_the_recorded_context(
    tmp_path, monkeypatch,
) -> None:
    """27b5430f oracle_stats_ssti28a and 660f5810 oracle-limits-acct-r26."""
    from oracle_support import BASE, WORKER, Target, vulnerable

    from base_harness.tools.auth import AuthContextStore

    shared = TransactionStore(durable_sink=TrafficStore(":memory:"))
    with Target(vulnerable) as target:
        auth = AuthContextStore()
        for context_id in ("ctx", "other"):
            auth.register(context_id, operator_static=True, origin=target.url,
                          headers={"Authorization": f"Bearer {context_id}-token-0123456789"})
        kit = _kit_on(shared, tmp_path, monkeypatch, target, auth_store=auth)

        def allow(_url):
            return True, ""

        with shared.worker_binding("w-src", "run-1", "authz_baseline_r12", allow):
            send_recorded(
                {"method": "GET", "url": target.url + "/search?q=books&page=2",
                 "headers": {"Accept": "text/html"}, "auth_context_id": "ctx"},
                None, ToolContext("w-src", BASE, timeout_s=5.0),
                store=shared, limits=ToolLimits(), transport=None, proxy=None, auth_store=auth,
            )
        shared.discard("w-src")
        seeded = len(target.requests)
        with shared.worker_binding(WORKER, "run-1", "oracle_stats_ssti28a", allow):
            details = {}
            for name, extra in (
                ("omitted", {}),
                ("other", {"auth_context_id": "other"}),
                ("unknown", {"auth_context_id": "nobody"}),
            ):
                output = kit.call("reflection", call_id=f"o-{name}",
                                  source_worker_run_id="authz_baseline_r12", **extra)
                assert output.is_error
                assert output.content.startswith("AUTH_CONTEXT_UNAVAILABLE: "), output.content
                assert "'ctx'" not in output.content and "ctx-token" not in output.content
                details[name] = output.content
            assert "record the baseline again in this worker" in details["omitted"]
            assert "record the baseline again in this worker" in details["other"]
            assert "auth_context_handoff returned" in details["unknown"]
            assert len(target.requests) == seeded and kit.authorized == []
            # Paired allow: the recorded context, through the label, replays it.
            output = kit.call("reflection", source_worker_run_id="authz_baseline_r12",
                              auth_context_id="ctx")
            assert not output.is_error, output.content
            assert kit.authorized and kit.authorized[0][3].allowed
