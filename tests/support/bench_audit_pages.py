"""Offline measurement. Run explicitly with pytest -s and PYTHONPATH=tests:src."""

import hashlib
import json
import math
import sqlite3
import statistics
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing

from test_reporter_workflow import stack  # noqa: F401

from base_harness.traffic import TrafficStore


def test_stable_wal_pages(stack, monkeypatch):  # noqa: F811
    manager, client, root = stack
    local = threading.local()
    samples = {}
    calls = defaultdict(list)
    batches = defaultdict(list)
    digest = hashlib.sha256()
    original_read = manager._search_traffic_page

    def read(run_id, run_dir, **filters):
        result = local.sample = defaultdict(float)
        try:
            return original_read(run_id, run_dir, **filters)
        finally:
            samples[run_id, filters["offset"]] = dict(result)
            del local.sample

    monkeypatch.setattr(manager, "_search_traffic_page", read)
    for name in ("_open_connection", "_private_wal_snapshot", "count", "last_seq", "search"):
        original = getattr(TrafficStore, name)

        def measured(*args, _op=original, _name=name, **kwargs):
            start = time.perf_counter()
            try:
                return _op(*args, **kwargs)
            finally:
                if hasattr(local, "sample"):
                    local.sample[_name] += (time.perf_counter() - start) * 1000
                    if _name == "_private_wal_snapshot":
                        local.sample["copies"] += 1

        monkeypatch.setattr(TrafficStore, name, measured)

    import base_harness.traffic.store as storage

    if hasattr(storage, "_PrivateTrafficReader"):
        private_open = storage._PrivateTrafficReader._open_connection

        def open_reader(*args, **kwargs):
            start = time.perf_counter()
            try:
                return private_open(*args, **kwargs)
            finally:
                local.sample["_open_connection"] += (time.perf_counter() - start) * 1000

        monkeypatch.setattr(storage._PrivateTrafficReader, "_open_connection", open_reader)

    original_copy = TrafficStore._copy_snapshot_file

    def copy(source, target, size, deadline):
        start = time.perf_counter()
        value = original_copy(source, target, size, deadline)
        local.sample["copy_ms"] += (time.perf_counter() - start) * 1000
        local.sample["bytes"] += size
        return value

    monkeypatch.setattr(TrafficStore, "_copy_snapshot_file", staticmethod(copy))
    # Tracks follower waits only, without adding coordination to the baseline.
    try:
        import base_harness.traffic.page_snapshot as pages
    except ModuleNotFoundError:
        pages = None
    if pages is not None:

        class MeasuredEvent(threading.Event):
            def wait(self, timeout=None):
                start = time.perf_counter()
                try:
                    return super().wait(timeout)
                finally:
                    local.sample["join_ms"] += (time.perf_counter() - start) * 1000

        monkeypatch.setattr(pages, "Event", MeasuredEvent)

    with ExitStack() as cleanup, ThreadPoolExecutor(10) as pool:
        writers = []
        for run in ("run_one", "run_two"):
            db = root.parent / run / "traffic.sqlite3"
            writer = cleanup.enter_context(closing(sqlite3.connect(db)))
            writers.append(writer)
            writer.execute("PRAGMA wal_autocheckpoint=0")
            record = json.dumps({"payload": "x" * 4096})
            writer.executemany(
                "INSERT INTO traffic_entries (run_id,intent_id,worker_run_id,source,created_at,"
                "method,url,status_code,transaction_id,record_json) "
                "VALUES (?,'i','page','tool','fixture','GET','/fixture',200,?,?)",
                ((run, f"p{i}", record) for i in range(6000)),
            )
            writer.commit()
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            writer.execute("UPDATE traffic_entries SET url='/latest' WHERE transaction_id='p0'")
            writer.commit()

        def batch(label, tasks):
            barrier = threading.Barrier(len(tasks) + 1)

            def request(task):
                run, offset, pin = task
                params = dict(limit=1, offset=offset, worker_run_id="page")
                if pin is not None:
                    params["as_of_seq"] = pin
                barrier.wait()
                start = time.perf_counter()
                response = client.get(f"/runs/{run}/traffic", params=params)
                elapsed = (time.perf_counter() - start) * 1000
                return elapsed, response

            futures = [pool.submit(request, task) for task in tasks]
            start = time.perf_counter()
            barrier.wait()
            responses = [f.result() for f in futures]
            batches[label].append((time.perf_counter() - start) * 1000)
            for (run, offset, _), (wall, response) in zip(tasks, responses, strict=True):
                assert response.status_code == 200, response.text
                parsed = response.json()
                assert parsed["run_id"] == run and parsed["matched_total"] == 6000
                assert parsed["entries"][0]["transaction_id"] == f"p{offset}"
                digest.update(response.content)
                m = samples.pop((run, offset))
                calls[label].append(
                    [
                        wall,
                        m.get("_open_connection", 0),
                        m.get("copy_ms", 0),
                        sum(m.get(k, 0) for k in ("count", "last_seq", "search")),
                        m.get("join_ms", 0),
                        m.get("copies", 0),
                        m.get("bytes", 0),
                    ]
                )
            return parsed["search"]["as_of_seq"]

        for repeat in range(5):
            for scenario in ("sequential", "same", "mixed"):
                for writer in writers:
                    writer.execute(
                        "UPDATE traffic_entries SET created_at=? WHERE transaction_id='p0'",
                        (f"{repeat}-{scenario}",),
                    )
                    writer.commit()
                if scenario == "sequential":
                    pin = batch("single-cold", [("run_one", 0, None)])
                    for offset in range(1, 6):
                        batch("page-warm", [("run_one", offset, pin)])
                else:
                    tasks = [
                        ("run_two" if scenario == "mixed" and i >= 5 else "run_one", i, None)
                        for i in range(10)
                    ]
                    batch(scenario + "-cold", tasks)
                    batch(scenario + "-warm", tasks)

    def pair(values):
        return [
            round(statistics.median(values), 3),
            round(sorted(values)[math.ceil(len(values) * 0.95) - 1], 3),
        ]

    print("RAW", json.dumps({"calls": calls, "batches": batches}, separators=(",", ":")))
    for label, rows in calls.items():
        fields = list(zip(*rows, strict=True))
        print(
            "MEASURE",
            label,
            len(rows),
            "request/prep/copy/sql/join p50,p95",
            [pair(v) for v in fields[:5]],
            "batch",
            pair(batches[label]),
            "copies/bytes",
            [int(sum(v)) for v in fields[5:]],
        )
    print("RESPONSE_SHA256", digest.hexdigest())
