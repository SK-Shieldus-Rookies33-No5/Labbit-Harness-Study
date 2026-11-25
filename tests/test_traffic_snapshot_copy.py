"""Offline resource bounds for the audit snapshot copier, before SQLite retries."""

import os
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from base_harness import sqlite_snapshot
from base_harness.errors import TrafficStoreBusy
from base_harness.traffic import store

# Distinct regions expose truncation, duplication and reading into an appended suffix.
PAYLOAD = b"A" * (1024 * 1024) + b"B" * (1024 * 1024) + b"original tail"


def observe_reads(monkeypatch, clock, after_first_read):
    """Record the copier's actual stream reads, backed by an ordinary source file."""
    reads = []
    fdopen = os.fdopen

    @contextmanager
    def open_observed(fd, mode):
        with fdopen(fd, mode) as stream:

            def read(size=-1):
                started = clock()
                offset = stream.tell()
                data = stream.read(size)
                reads.append((started, offset, len(data)))
                if len(reads) == 1:
                    after_first_read()
                return data

            yield SimpleNamespace(fileno=stream.fileno, read=read)

    monkeypatch.setattr(sqlite_snapshot.os, "fdopen", open_observed)
    monkeypatch.setattr(sqlite_snapshot, "time", SimpleNamespace(monotonic=clock))
    return reads


@pytest.mark.parametrize("next_time", [9, 10, 11], ids=["before", "at", "past"])
def test_copy_starts_no_read_at_or_after_deadline(tmp_path, monkeypatch, next_time):
    source, target = tmp_path / "source", tmp_path / "copy"
    source.write_bytes(PAYLOAD)
    deadline = 10
    now = 0

    def advance():
        nonlocal now
        now = next_time

    reads = observe_reads(monkeypatch, lambda: now, advance)
    busy = False
    try:
        store.TrafficStore._copy_snapshot_file(source, target, len(PAYLOAD), deadline)
    except TrafficStoreBusy:
        busy = True

    assert reads and 0 < reads[0][2] < len(PAYLOAD)
    assert [r for r in reads if r[0] >= deadline] == []
    allowed = PAYLOAD if next_time < deadline else PAYLOAD[: reads[0][2]]
    assert sum(length for _, _, length in reads) == len(allowed)
    assert target.read_bytes() == allowed
    assert source.read_bytes() == PAYLOAD
    assert busy == (next_time >= deadline)


def test_copy_reads_only_initial_extent_while_source_grows(tmp_path, monkeypatch):
    source, target = tmp_path / "source", tmp_path / "copy"
    source.write_bytes(PAYLOAD)
    initial_size = source.stat().st_size
    suffix = b"committed after size capture"

    def append_suffix():
        with source.open("ab") as writer:
            writer.write(suffix)

    reads = observe_reads(monkeypatch, lambda: 0, append_suffix)
    store.TrafficStore._copy_snapshot_file(source, target, initial_size, deadline=10)

    assert source.read_bytes() == PAYLOAD + suffix
    assert len(reads) >= 2 and reads[0][2] < initial_size
    assert all(offset + length <= initial_size for _, offset, length in reads)
    assert sum(length for _, _, length in reads) == initial_size
    assert target.read_bytes() == PAYLOAD
