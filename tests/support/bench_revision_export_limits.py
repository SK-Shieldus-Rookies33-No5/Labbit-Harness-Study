"""Offline 4,000-snapshot benchmark. Columns are format, status, attachment bytes,
read sizes, JSON parse sizes, peak Python allocation bytes, and elapsed seconds.
"""

import contextlib
import gc
import json
import os
import tempfile
import time
import tracemalloc
from pathlib import Path
from unittest.mock import patch

from base_harness.report import revision_export, revision_view


def fixture(tmp_path):

    run = tmp_path / "run_m"
    (run / "revisions").mkdir(parents=True)
    big = "q" * 2000
    snaps = [
        {
            "run_id": "run_m",
            "worker_run_id": "w",
            "intent_id": "i",
            "snapshot_id": f"s{i}",
            "transaction_id": f"t{i}",
            "field": "/response/body/text",
            "quote": "qq",
            "quote_span": {"start": 0, "end": 2, "unit": "codepoint", "source": "explicit"},
            "masked_transaction": {"run_id": "run_m", "response": {"body": {"text": big}}},
        }
        for i in range(4000)
    ]
    vulns = [
        {
            "vulnerability_id": "v1",
            "run_id": "run_m",
            "worker_run_id": "w",
            "intent_id": "i",
            "snapshot_ids": [s["snapshot_id"] for s in snaps],
            "finding": {"check": "c", "verdict": "fail", "target": "http://127.0.0.1/"},
        }
    ]
    name = "run-report-rev-0001.json"
    (run / "revisions" / name).write_text(
        json.dumps(
            {
                "schema_version": "base-harness-report-rev-1",
                "run_id": "run_m",
                "revision": 1,
                "vulnerabilities": vulns,
                "evidence_snapshots": snaps,
            }
        )
    )
    (run / "revisions/report.history.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "run_id": "run_m",
                "revisions": [{"run_id": "run_m", "revision": 1, "json_path": "revisions/" + name}],
            }
        )
    )

    return run


def measure(run, fmt, limit):
    fdopen = os.fdopen
    decode = revision_view._decode_json
    reads = []
    parses = []

    @contextlib.contextmanager
    def metered(fd, *args, **kwargs):
        with fdopen(fd, *args, **kwargs) as f:

            class Stream:
                def __getattr__(self, name):
                    return getattr(f, name)

                def read(self, *args):
                    value = f.read(*args)
                    reads.append(len(value))
                    return value

            yield Stream()

    def parser(data):
        parses.append(len(data))
        return decode(data)

    gc.collect()
    with patch.object(os, "fdopen", metered), patch.object(revision_view, "_decode_json", parser):
        tracemalloc.start()
        start = time.monotonic()
        try:
            out = revision_export.export_report_revision(run, "run_m", 1, fmt, limit, False)
            status = 200
            n = len(out)
        except revision_export.RevisionReadError as e:
            status = e.status
            n = 0
        elapsed = time.monotonic() - start
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
    print(fmt, status, n, reads, parses, peak, round(elapsed, 3), flush=True)
    return status, peak, reads, parses


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        run = fixture(Path(folder))
        history_size = (run / "revisions/report.history.json").stat().st_size
        body_size = (run / "revisions/run-report-rev-0001.json").stat().st_size
        status, peak, reads, parses = measure(run, "json", 1024)
        assert status == 413 and reads == parses == [history_size] and peak < 512 * 1024
        status, peak, reads, parses = measure(run, "evidence_zip", 64 * 2**20)
        assert (
            status == 200 and reads == parses == [history_size, body_size] and peak < 8 * body_size
        )
