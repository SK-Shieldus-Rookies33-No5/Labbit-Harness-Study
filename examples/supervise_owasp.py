"""Watch an already-started pilot, refresh reports, then stop only owned app processes."""

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path

from summarize_owasp import summarize


def command(pid):
    result = subprocess.run(["ps", "-p", str(pid), "-o", "args="], capture_output=True, text=True)
    return result.stdout.strip()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("experiment", type=Path)
    p.add_argument("--runner", type=int, required=True)
    p.add_argument("--owned", type=int, nargs="+", required=True)
    args = p.parse_args()
    root = args.experiment.resolve()
    runner_command = command(args.runner)
    if "examples/run_owasp.py" not in runner_command:
        raise RuntimeError("Expected benchmark runner is not running")
    owned = {pid: command(pid) for pid in args.owned}
    if any("/day3/BenchmarkJava" not in cmd for cmd in owned.values()):
        raise RuntimeError("Owned process must identify this BenchmarkJava checkout")
    (root / "processes.json").write_text(
        json.dumps(
            {
                "runner": {"pid": args.runner, "command": runner_command},
                "owned_app_processes": owned,
            },
            indent=2,
        )
    )
    while command(args.runner) == runner_command:
        try:
            metrics = summarize(root)
            print(datetime.now(UTC).isoformat(), metrics["results"], "of 60", flush=True)
        except Exception as exc:
            print("Live summary deferred:", str(exc), flush=True)
        time.sleep(30)
    metrics = summarize(root, finished=True)
    cleanup = []
    for pid, original in owned.items():
        if command(pid) == original:
            os.kill(pid, signal.SIGTERM)
            cleanup.append({"pid": pid, "action": "SIGTERM", "matched_original_command": True})
    time.sleep(5)
    for row in cleanup:
        row["still_same_process"] = command(row["pid"]) == owned[row["pid"]]
    (root / "reports/cleanup.json").write_text(json.dumps(cleanup, indent=2))
    source_logs = root.parents[1] / "BenchmarkJava/target/log"
    if source_logs.exists():
        shutil.copytree(source_logs, root / "server-logs", dirs_exist_ok=True)
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest.update(
        status="execution_finished" if metrics["results"] == 60 else "execution_interrupted",
        finished_at=datetime.now(UTC).isoformat(),
        results=metrics["results"],
    )
    manifest_path.write_text(json.dumps(manifest, indent=2))
    hashes = {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*")
        if path.is_file()
        and path.name not in {"sha256.json", "supervisor.log"}
        and path.suffix != ".p12"
    }
    (root / "sha256.json").write_text(json.dumps(hashes, indent=2))
    print("Finalized", metrics["results"], "results; evidence review remains separate.", flush=True)


if __name__ == "__main__":
    main()
