"""Measure first and repeated stored-revision list reads on 200 synthetic archives.

Columns are revision (None for list), milliseconds, read bytes / parses / parsed bytes and digest.
"""

import hashlib
import json
import tempfile
import time
from contextlib import contextmanager
from io import FileIO
from pathlib import Path
from unittest.mock import patch

from base_harness.report.revision_view import load_revision_view


def bench(tmp_path: Path) -> None:

    folder = tmp_path / "run_big/revisions"
    folder.mkdir(parents=True)
    body_text = "z" * 2000
    snaps = [
        {
            "run_id": "run_big",
            "worker_run_id": "w",
            "intent_id": "i",
            "snapshot_id": f"s{i}",
            "transaction_id": f"t{i}",
            "field": "/response/body/text",
            "quote": "zz",
            "quote_span": {"start": 0, "end": 2, "unit": "codepoint"},
            "masked_transaction": {"run_id": "run_big", "response": {"body": {"text": body_text}}},
        }
        for i in range(100)
    ]
    vulns = [
        {
            "vulnerability_id": "v1",
            "run_id": "run_big",
            "worker_run_id": "w",
            "intent_id": "i",
            "snapshot_ids": [s["snapshot_id"] for s in snaps],
            "finding": {"check": "c", "verdict": "fail", "target": "http://127.0.0.1/"},
        }
    ]
    metas = []
    for n in range(1, 201):
        name = f"run-report-rev-{n:04d}.json"
        (folder / name).write_text(
            json.dumps(
                {
                    "schema_version": "base-harness-report-rev-1",
                    "run_id": "run_big",
                    "revision": n,
                    "vulnerabilities": vulns,
                    "evidence_snapshots": snaps,
                }
            )
        )
        metas.append({"run_id": "run_big", "revision": n, "json_path": f"revisions/{name}"})
    (folder / "report.history.json").write_text(
        json.dumps({"schema_version": 1, "run_id": "run_big", "revisions": metas})
    )

    rawloads = json.loads

    @contextmanager
    def meter(fd, mode, closefd=False):
        with FileIO(fd, mode, closefd=closefd) as f:

            class Reader:
                def read(self):
                    value = f.read()
                    counts[0] += len(value)
                    return value

            yield Reader()

    def loads(data, **kw):
        counts[1] += 1
        counts[2] += len(data)  # All fixture bytes are ASCII.
        return rawloads(data, **kw)

    with patch("os.fdopen", meter), patch("json.loads", loads):
        for rev in [None, None, None, None, 200]:
            counts = [0, 0, 0]
            t = time.perf_counter()
            result = load_revision_view(tmp_path / "run_big", "run_big", rev, None, False)
            elapsed_ms = round((time.perf_counter() - t) * 1000, 1)
            if rev is None:
                rows = result["revisions"]
                assert [r["revision"] for r in rows] == list(range(1, 201))
                assert all(r["run_id"] == "run_big" for r in rows)
                # Compare the common response fields with the measured pre-change fixture.
                legacy = {**result, "revisions": [dict(row) for row in rows]}
                for row in legacy["revisions"]:
                    if "registered" in row:
                        assert row.pop("registered") and row["readable"] is None
                        row["readable"] = True  # All 200 synthetic archive files are valid.
                digest = hashlib.sha256(json.dumps(legacy, sort_keys=True).encode()).hexdigest()
                assert digest.startswith("99d1aea05e937a1e")
            print(
                rev,
                elapsed_ms,
                counts,
                hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()[:16],
                flush=True,
            )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        bench(Path(folder))
