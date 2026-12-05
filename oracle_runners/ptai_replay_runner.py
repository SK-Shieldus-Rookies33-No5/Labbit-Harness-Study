"""Oracle runner: replays one host-built recipe with ptai and prints one result line.

Owned by base-harness and executed by the ptai interpreter (`python -I -B`), never imported
by the base_harness package. It reads one job from standard input and writes one JSON object
as the last line of standard output. It reads no argument, no file and no variable of its
process: everything it may use is in the job.

Job (`base-harness-oracle-job-1`): expected_ptai_version, intensity, allowed_hosts, finding.
Result (`base-harness-oracle-result-1`): ok true with ptai_version, receipt and capsule, or ok
false with an error name and a detail of at most 300 characters. The exit code is 0 whenever a
result line was written.
"""

from __future__ import annotations

import asyncio
import json
import sys

JOB_SCHEMA = "base-harness-oracle-job-1"
RESULT_SCHEMA = "base-harness-oracle-result-1"
INTENSITIES = ("safe", "normal")


def _fail(error: str, detail: str = "") -> dict:
    return {"schema": RESULT_SCHEMA, "ok": False, "error": error, "detail": detail[:300]}


async def _replay(job: dict) -> dict:
    from engine.http_identity import package_version

    version = package_version()
    if version != job["expected_ptai_version"]:
        return _fail("VERSION_MISMATCH", f"installed ptai is {version}")

    from engine.capsule import build_capsule, replay_capsule
    from engine.exec_context import current_scan_safety
    from engine.http_client import client_session

    # No program identity headers and no automatic authentication: the host adds what the
    # target needs on its side of the gateway.
    current_scan_safety.set({"program": "base-harness", "auto_auth": False})
    finding = job["finding"]
    async with client_session() as session:
        receipt = await replay_capsule(
            {"finding": finding}, session, job["intensity"], job["allowed_hosts"]
        )
    if receipt is None:
        return _fail("NOT_REPLAYABLE", "ptai built no oracle for this recipe")
    capsule = build_capsule(finding, receipt, ptai_version=version, created_at=None)
    return {
        "schema": RESULT_SCHEMA,
        "ok": True,
        "ptai_version": version,
        "receipt": capsule["receipt"],
        "capsule": capsule,
    }


def main() -> int:
    try:
        job = json.loads(sys.stdin.read())
        if (
            not isinstance(job, dict)
            or job.get("schema") != JOB_SCHEMA
            or job.get("intensity") not in INTENSITIES
            or job.get("forbid_signup") is not True
            or not isinstance(job.get("finding"), dict)
            or not isinstance(job.get("allowed_hosts"), list)
            or not isinstance(job.get("expected_ptai_version"), str)
        ):
            raise ValueError("job does not match " + JOB_SCHEMA)
        result = asyncio.run(_replay(job))
    except Exception as exc:  # every failure becomes one result line
        result = _fail(type(exc).__name__, str(exc))
    sys.stdout.write("\n" + json.dumps(result, ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
