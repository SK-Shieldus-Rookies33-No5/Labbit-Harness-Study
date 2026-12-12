"""Run-secret index coverage: reason-coded gaps, anchors, capacity and the lineage probe.

Expected values come from the Iteration 1 contract (CoverageGap strings, W = 32, cap 65,536,
"known match beats unknown coverage" for run_text_contains_secret only).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from base_harness.tools import secret_index
from base_harness.tools.transactions import (
    CoverageGap,
    TransactionStore,
    _ProxySecretCapture,
    _RunSecretIndex,
)
from base_harness.traffic.store import TrafficStore

RUN = "run-1"
WORKER = "worker-1"


def _secret(seed: int, length: int) -> str:
    """Deterministic high-entropy value of an exact length (no accidental cross-matches)."""
    out = ""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).hexdigest()
        counter += 1
    return out[:length]


def _record(tx_id: str, cookie: str) -> dict:
    return {
        "schema_version": "1",
        "transaction_id": tx_id,
        "run_id": WORKER,
        "request": {
            "method": "GET",
            "url": "https://app.example/api/me",
            "headers": [{"name": "Cookie", "value": f"sid={cookie}"}],
            "query": [],
            "body": {"state": "captured", "text": "", "truncated": False},
        },
        "response": {
            "status": 200,
            "reason": "OK",
            "headers": [],
            "body": {"state": "captured", "text": "{}", "bytes": 2, "truncated": False},
        },
        "timing": {"duration_ms": 1},
        "execution": {"sent_at": "", "redirects": [], "error": None, "timeout": False},
    }


def _store() -> TransactionStore:
    store = TransactionStore()
    store.bind_worker(WORKER, RUN, "intent-1")
    return store


def test_coverage_gap_values_are_the_log_contract() -> None:
    assert [reason.value for reason in CoverageGap] == [
        "capacity",
        "harvest_error",
        "capture_sanitized",
        "capture_unattested",
        "proxy_identity_mismatch",
        "proxy_capture_partial",
        "producer_unattested",
        "invalid_secret",
        "resumed",
    ]


def test_transactions_reexports_the_extracted_index_types() -> None:
    assert CoverageGap is secret_index.CoverageGap
    assert _RunSecretIndex is secret_index._RunSecretIndex
    assert _ProxySecretCapture is secret_index._ProxySecretCapture


def test_complete_is_a_read_only_view_of_reason_coded_gaps() -> None:
    index = _RunSecretIndex()
    assert index.complete is True and index.gaps == {}
    assert index.record_gap(CoverageGap.CAPTURE_SANITIZED) is True
    assert index.record_gap(CoverageGap.CAPTURE_SANITIZED) is False
    assert index.complete is False
    assert index.gaps == {CoverageGap.CAPTURE_SANITIZED: 2}
    with pytest.raises(AttributeError):
        index.complete = True  # type: ignore[misc]


def test_p0_6_many_lengths_stay_complete_and_long_secrets_match_by_anchor() -> None:
    store = _store()
    secrets = [_secret(i, 4 + i % 200) for i in range(500)]
    assert len({len(secret) for secret in secrets}) == 200
    store.register_run_secrets(WORKER, *secrets)

    assert store.run_secret_index_state(WORKER)[0] is True
    assert store.run_secret_coverage_gaps(RUN) == {}
    assert store.run_secret_index_state(WORKER) == (True, 0)  # registration adds no capture
    index = store._run_secret_indices[RUN]
    assert index.lengths <= set(range(4, 33))
    for secret in secrets:
        assert store.run_text_contains_secret(RUN, f"<{secret}>") is True

    long_secret = _secret(10_000, 300)
    store.register_run_secrets(WORKER, long_secret)
    assert store.run_text_contains_secret(RUN, f"id={long_secret};") is True
    assert store.run_text_contains_secret(RUN, f"x{long_secret[:32]}x") is True
    # Documents the bound: only the first 32 characters are indexed.
    assert store.run_text_contains_secret(RUN, long_secret[-100:]) is False
    assert store.run_secret_index_state(WORKER)[0] is True


def test_anchor_boundary_at_w() -> None:
    store = _store()
    whole = _secret(1, 32)
    longer = _secret(2, 33)
    store.register_run_secrets(WORKER, whole, longer)
    assert store.run_text_contains_secret(RUN, whole) is True
    assert store.run_text_contains_secret(RUN, whole[:31]) is False
    assert store.run_text_contains_secret(RUN, longer[:32]) is True
    assert store.run_text_contains_secret(RUN, longer[1:]) is False


def test_p0_7_overflow_indexes_what_fits_and_records_capacity_once() -> None:
    cap = secret_index._MAX_INDEXED_SECRETS
    assert cap == 65536
    store = _store()
    filler = [f"fill{i:08d}" for i in range(cap - 1)]
    store.register_run_secrets(WORKER, *filler)
    assert store.run_secret_epoch(RUN) == (cap - 1, True)

    # Duplicates already indexed are not charged against the cap.
    store.register_run_secrets(WORKER, *filler[:1000])
    assert store.run_secret_epoch(RUN) == (cap - 1, True)

    fits, dropped_a, dropped_b = _secret(1, 20), _secret(2, 20), _secret(3, 20)
    store.register_run_secrets(WORKER, filler[0], fits, fits, dropped_a, dropped_b)
    assert store.run_secret_epoch(RUN) == (cap, False)
    assert store.run_secret_coverage_gaps(RUN) == {"capacity": 1}
    # A known positive survives the gap; an unindexed value is unknown, not absent.
    assert store.run_text_contains_secret(RUN, f"a{fits}b") is True
    assert store.run_text_contains_secret(RUN, filler[-1]) is True
    assert store.run_text_contains_secret(RUN, dropped_a) is None
    assert store.run_text_contains_secret(RUN, dropped_b) is None


def test_run_text_probe_known_match_unknown_and_certified_absence() -> None:
    store = TransactionStore()
    assert store.run_text_contains_secret(RUN, "anything") is False  # no index
    store.bind_worker(WORKER, RUN)
    known = _secret(7, 24)
    store.register_run_secrets(WORKER, known)
    assert store.run_text_contains_secret(RUN, f"x{known}x") is True
    assert store.run_text_contains_secret(RUN, "plain-intent-id") is False
    assert store.run_text_contains_secret(RUN, "a" * 8193) is None
    assert store.run_text_contains_secret(RUN, 42) is None  # type: ignore[arg-type]

    store.mark_run_secret_coverage_incomplete(WORKER)
    assert store.run_text_contains_secret(RUN, f"x{known}x") is True
    assert store.run_text_contains_secret(RUN, "plain-intent-id") is None
    assert store.run_text_contains_secret(RUN, f"{known}" + "a" * 8192) is None


def test_p0_12_candidate_probe_keeps_unknown_under_a_gap() -> None:
    store = _store()
    known = _secret(8, 16)
    store.register_run_secrets(WORKER, known)
    assert store.candidate_contains_run_secret(WORKER, f"/u/{known}") is True
    assert store.candidate_contains_run_secret(WORKER, "/u/plain") is False
    store.mark_run_secret_coverage_incomplete(WORKER)
    assert store.candidate_contains_run_secret(WORKER, f"/u/{known}") is None
    assert store.candidate_contains_run_secret(WORKER, "/u/plain") is None


def test_mark_incomplete_defaults_to_producer_unattested_and_keeps_first_reason_first() -> None:
    store = _store()
    store.mark_run_secret_coverage_incomplete(WORKER, reason=CoverageGap.HARVEST_ERROR)
    store.mark_run_secret_coverage_incomplete(WORKER)
    store.mark_run_secret_coverage_incomplete(WORKER)
    assert store.run_secret_coverage_gaps(RUN) == {"harvest_error": 1, "producer_unattested": 2}
    assert list(store.run_secret_coverage_gaps(RUN)) == ["harvest_error", "producer_unattested"]
    assert store.run_secret_index_state(WORKER) == (False, 0)
    with pytest.raises(ValueError):
        store.mark_run_secret_coverage_incomplete(WORKER, reason="bogus")  # type: ignore[arg-type]


def test_invalid_registered_secret_is_reason_coded() -> None:
    store = _store()
    store.register_run_secrets(WORKER, "")
    assert store.run_secret_coverage_gaps(RUN) == {"invalid_secret": 1}
    store.register_run_secrets(WORKER, "\ud800bad")  # unencodable surrogate
    assert store.run_secret_coverage_gaps(RUN) == {"invalid_secret": 2}


@pytest.mark.parametrize(
    ("provenance", "gaps", "indexed"),
    [
        ("raw", {}, True),
        ("pre_attested", {}, False),
        ("sanitized", {"capture_sanitized": 1}, True),
        ("unattested", {"capture_unattested": 1}, True),
    ],
)
def test_add_provenance_gaps(provenance: str, gaps: dict[str, int], indexed: bool) -> None:
    store = _store()
    cookie = _secret(9, 24)
    store.add(WORKER, _record("tx-1", cookie), secret_capture_provenance=provenance)  # type: ignore[arg-type]
    assert store.run_secret_coverage_gaps(RUN) == gaps
    assert store.run_secret_index_state(WORKER) == (not gaps, 1)
    assert store.run_text_contains_secret(RUN, cookie) is indexed


def test_add_rejects_unknown_provenance_without_side_effects() -> None:
    store = _store()
    with pytest.raises(ValueError):
        store.add(WORKER, _record("tx-1", "abcdabcd"), secret_capture_provenance="trusted")  # type: ignore[arg-type]
    assert store.get(WORKER, "tx-1") is None
    assert store.run_secret_index_state(WORKER) == (True, 0)


def test_pre_attested_capture_keeps_durable_count_aligned_with_index(tmp_path: Path) -> None:
    traffic = TrafficStore(tmp_path / "run.sqlite3")
    store = TransactionStore(durable_sink=traffic)
    store.bind_worker(WORKER, RUN, "intent-sqli")
    attested = _secret(11, 40)
    store.register_run_secrets(WORKER, attested)
    store.add(WORKER, _record("tx-1", "masked-value"), secret_capture_provenance="pre_attested")
    assert traffic.count(run_id=RUN) == 1
    assert store.run_secret_index_state(WORKER) == (True, 1)
    assert store.run_secret_coverage_gaps(RUN) == {}
    assert store.run_text_contains_secret(RUN, attested) is True
