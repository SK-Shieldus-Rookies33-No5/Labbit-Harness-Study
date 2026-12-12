"""Slice 0. A complete in-memory index can still miss a durable capture."""

from contextlib import closing

import pytest

from base_harness.tools.transactions import SecretCoverage, TransactionStore
from base_harness.traffic.store import TrafficStore
from tests.test_run_api_inventory import _record


@pytest.mark.parametrize("unindexed", [False, True])
def test_durable_captures_reconciled_across_workers_excluding_references(tmp_path, unindexed):
    with closing(TrafficStore(tmp_path / "run.sqlite3")) as sink:
        store = TransactionStore(durable_sink=sink)
        store.bind_worker("worker", "run", "intent")
        store.add("worker", _record("one", "worker", "https://test.example/", "{}"))
        sink.append(
            run_id="run", intent_id="other", worker_run_id="other",
            record=_record("two", "other", "https://test.example/", "{}"),
            source="proxy" if unindexed else "reference", context_scope="other",
        )
        assert store.run_secret_index_state("worker") == (True, 1)
        expected = SecretCoverage(not unindexed, True, "count_mismatch" if unindexed else "")
        assert store.run_secret_coverage("run") == expected
        assert store.run_secret_coverage("worker") == expected
        assert store.run_secret_coverage("empty") == SecretCoverage(True, False, "")
        assert sink.count(run_id="run") == 2


def test_gap_and_unreadable_counts_do_not_certify_coverage(tmp_path):
    with closing(TrafficStore(tmp_path / "run.sqlite3")) as sink:
        store = TransactionStore(durable_sink=sink)
        store.register_run_secrets("run", "dummy-value")
        assert store.run_secret_coverage("run") == SecretCoverage(True, True, "")
    assert store.run_secret_coverage("run") == SecretCoverage(False, True, "count_failed")
    store.set_durable_sink(None)
    assert store.run_secret_coverage("run") == SecretCoverage(True, True, "")
    store.mark_run_secret_coverage_incomplete("run")
    assert store.run_secret_coverage("run") == SecretCoverage(False, True, "index_gap")


def test_missing_index_does_not_certify_nonempty_storage(tmp_path):
    with closing(TrafficStore(tmp_path / "run.sqlite3")) as sink:
        store = TransactionStore(durable_sink=sink)
        sink.append(
            run_id="run", intent_id="other", worker_run_id="other",
            record=_record("one", "other", "https://test.example/", "{}"),
            source="proxy", context_scope="other",
        )
        assert store.run_secret_coverage("run") == SecretCoverage(False, False, "count_mismatch")
