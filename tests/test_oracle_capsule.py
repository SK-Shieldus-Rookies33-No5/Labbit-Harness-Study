"""The runner's result, the child process and the runner script.

Contract owners: tools/builtin/oracle/capsule.py (the result is untrusted input, design 5.6),
runner_process.py (fixed environment, bounded output, no process left behind) and
oracle_runners/ptai_replay_runner.py (the job/result protocol). The runner script is run here
against a stand-in `engine` package, so its protocol is covered and ptai itself is not.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest
from oracle_records import baseline

from base_harness.tools.builtin.oracle import runner_process
from base_harness.tools.builtin.oracle.adapter import default_runner
from base_harness.tools.builtin.oracle.capsule import (
    OracleOutputInvalid,
    capsule_integrity,
    portable_capsule,
    validate_result,
)
from base_harness.tools.builtin.oracle.catalog import ORACLE_KINDS
from base_harness.tools.builtin.oracle.runner_process import (
    OracleProcesses,
    build_job,
    child_environment,
    finding_id,
    run_ptai,
)

SPEC = ORACLE_KINDS["reflection"]
GATEWAY = "http://127.0.0.1:45123"
JOB = build_job(SPEC, baseline(), GATEWAY, "q", call_id="o1", intensity="normal",
                ptai_version="1.6.2")


def _result(verdict: str = "verified", successes: int = 3) -> dict:
    receipt = {
        "schema_version": 1, "finding_id": JOB["finding"]["id"], "verdict": verdict,
        "oracle_kind": "unescaped_reflection" if verdict == "verified" else None,
        "evidence": {"request": None, "response": None, "canary": None, "diff": "3/3",
                     "artifacts": []},
        "replay": {"curl": None, "har": None, "successes": successes, "attempts": 3},
        "created_at": None,
    }
    capsule = {"capsule_schema_version": 1, "ptai_version": "1.6.2", "created_at": None,
               "finding": copy.deepcopy(JOB["finding"]), "receipt": copy.deepcopy(receipt)}
    capsule["integrity_sha256"] = capsule_integrity(capsule)
    return {"schema": "base-harness-oracle-result-1", "ok": True, "ptai_version": "1.6.2",
            "receipt": receipt, "capsule": capsule}


def _resealed(result: dict) -> dict:
    result["capsule"]["integrity_sha256"] = capsule_integrity(result["capsule"])
    return result


# --------------------------------------------------------------------------- job


def test_job_tells_the_child_the_gateway_and_one_parameter() -> None:
    assert {
        "schema": "base-harness-oracle-job-1", "expected_ptai_version": "1.6.2",
        "intensity": "normal", "allowed_hosts": ["127.0.0.1"], "forbid_signup": True,
        "finding": {
            "id": finding_id("o1"), "title": "base-harness oracle candidate",
            "target": f"{GATEWAY}/search?q=books", "severity": "info",
            "bug_class": "reflection", "evidence": "",
            "verification_recipe": {"oracle": "http_reflect", "param": "q"},
        },
    } == JOB
    assert finding_id("o1").startswith("bh-") and len(finding_id("o1")) == 19
    assert finding_id("o1") != finding_id("o2")
    # Neither the real host nor the other query value is in it.
    assert "shop.example" not in json.dumps(JOB) and '"2"' not in json.dumps(JOB)


# --------------------------------------------------------------------------- result


def test_integrity_is_ptais_algorithm() -> None:
    """Golden value computed with engine/capsule.py of ptai 1.6.2 (b51ec6e) for this input."""
    capsule = {
        "capsule_schema_version": 1, "ptai_version": "1.6.2", "created_at": None,
        "finding": {"id": "bh-0", "title": "t", "target": "http://127.0.0.1:1/search?q=books",
                    "severity": "info", "bug_class": "reflection", "evidence": "",
                    "verification_recipe": {"oracle": "http_reflect", "param": "q"}},
        "receipt": {"schema_version": 1, "finding_id": "bh-0", "verdict": "verified",
                    "oracle_kind": "unescaped_reflection",
                    "evidence": {"request": None, "response": None, "canary": None,
                                 "diff": "d\u00e9", "artifacts": []},
                    "replay": {"curl": None, "har": None, "successes": 3, "attempts": 3},
                    "created_at": None},
    }
    golden = "58ec7528a90fb153209269ba1fe74d1814fc6695b1cac52934d544e5a3ff7979"
    assert capsule_integrity(capsule) == golden
    assert capsule_integrity({**capsule, "integrity_sha256": "anything"}) == golden
    assert capsule_integrity({**capsule, "created_at": "2026-01-01"}) != golden


def test_well_formed_results_are_accepted() -> None:
    for verdict, successes in (("verified", 3), ("candidate", 0), ("candidate", 2),
                               ("refuted", 0)):
        got = validate_result(_result(verdict, successes), job=JOB, spec=SPEC, n=3)
        assert got.ok and got.receipt["verdict"] == verdict and got.ptai_version == "1.6.2"
    failed = validate_result(
        {"schema": "base-harness-oracle-result-1", "ok": False, "error": "NOT_REPLAYABLE",
         "detail": "no oracle"}, job=JOB, spec=SPEC, n=3)
    assert (failed.ok, failed.error, failed.receipt) == (False, "NOT_REPLAYABLE", None)


def _set(path: str, value):
    def change(result: dict) -> dict:
        node = result
        *parents, last = path.split(".")
        for key in parents:
            node = node[key]
        node[last] = value
        return result
    return change


def _drop(path: str):
    def change(result: dict) -> dict:
        node = result
        *parents, last = path.split(".")
        for key in parents:
            node = node[key]
        del node[last]
        return result
    return change


def _both(path: str, value):
    """The same change in the receipt and in the capsule's copy, sealed again."""
    def change(result: dict) -> dict:
        _set(f"receipt.{path}", value)(result)
        _set(f"capsule.receipt.{path}", value)(result)
        return _resealed(result)
    return change


INVALID = {
    "not an object": lambda result: ["list"],
    "schema": _set("schema", "base-harness-oracle-result-2"),
    "ok not a boolean": _set("ok", 1),
    "extra key": _set("note", "x"),
    "missing capsule": _drop("capsule"),
    "version": _set("ptai_version", "1.6.3"),
    "receipt extra key": _both("extra", 1),
    "receipt schema": _both("schema_version", 2),
    "receipt schema bool": _both("schema_version", True),
    "finding id": _both("finding_id", "bh-other"),
    "verdict": _both("verdict", "confirmed"),
    "verified kind": _both("oracle_kind", "idempotent_replay"),
    "verified without kind": _both("oracle_kind", None),
    "attempts": _both("replay.attempts", 2),
    "successes above attempts": _both("replay.successes", 4),
    "successes negative": _both("replay.successes", -1),
    "successes not an integer": _both("replay.successes", "3"),
    "evidence key": _both("evidence.note", "x"),
    "evidence artifacts": _both("evidence.artifacts", [1]),
    "evidence text": _both("evidence.response", {"body": "x"}),
    "capsule extra key": lambda r: _resealed(_set("capsule.signature", "x")(r)),
    "capsule schema": lambda r: _resealed(_set("capsule.capsule_schema_version", 2)(r)),
    "capsule version": lambda r: _resealed(_set("capsule.ptai_version", "1.6.3")(r)),
    "capsule finding": lambda r: _resealed(
        _set("capsule.finding.target", "http://evil.example/")(r)),
    "capsule recipe": lambda r: _resealed(
        _set("capsule.finding.verification_recipe.param", "other")(r)),
    "capsule receipt differs": lambda r: _resealed(
        _set("capsule.receipt.replay.successes", 0)(r)),
    "capsule integrity": _set("capsule.integrity_sha256", "0" * 64),
    "capsule edited after sealing": _set("capsule.created_at", "2026-01-01T00:00:00Z"),
    "error result with extra key": lambda r: {
        "schema": r["schema"], "ok": False, "error": "X", "detail": "", "receipt": {}},
    "error detail too long": lambda r: {
        "schema": r["schema"], "ok": False, "error": "X", "detail": "d" * 301},
    "error name empty": lambda r: {
        "schema": r["schema"], "ok": False, "error": "", "detail": ""},
}


@pytest.mark.parametrize("name", sorted(INVALID))
def test_result_that_does_not_match_the_job_is_invalid(name: str) -> None:
    result = INVALID[name](_result())
    with pytest.raises(OracleOutputInvalid):
        validate_result(result, job=JOB, spec=SPEC, n=3)


def test_portable_copy_names_the_real_origin_and_is_sealed_again() -> None:
    capsule = _result()["capsule"]
    portable = portable_capsule(capsule, baseline(), GATEWAY + "/",
                                replayable_without_harness=True)
    assert portable["finding"]["target"] == "https://shop.example/search?q=books"
    assert GATEWAY not in json.dumps(portable)
    assert portable["integrity_sha256"] == capsule_integrity(portable)
    assert portable["integrity_sha256"] != capsule["integrity_sha256"]
    assert "replayable_without_harness" not in portable
    assert capsule["finding"]["target"].startswith(GATEWAY)  # the input is not changed
    needs_host = portable_capsule(capsule, baseline(), GATEWAY, replayable_without_harness=False)
    assert needs_host["replayable_without_harness"] is False
    assert needs_host["integrity_sha256"] == capsule_integrity(needs_host)


# --------------------------------------------------------------------------- child process


def _script(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "runner.py"
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return path


def _scratch(tmp_path: Path) -> Path:
    scratch = tmp_path / f"scratch-{len(list(tmp_path.glob('scratch-*')))}"
    scratch.mkdir()
    return scratch


def _dead(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z"
    except OSError:
        return True


def test_child_gets_the_fixed_environment_an_empty_directory_and_the_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Host variables that must not reach the child.
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("OPENAI_API_KEY", "host-secret-key")
    monkeypatch.setenv("PYTHONPATH", "/somewhere")
    runner = _script(tmp_path, """
        import json, os, stat, sys
        print("noise before the result")
        print(json.dumps({
            "argv": sys.argv, "flags": [sys.flags.isolated, sys.flags.dont_write_bytecode],
            "env": dict(os.environ), "cwd": os.getcwd(), "files": os.listdir("."),
            "mode": stat.S_IMODE(os.stat(".").st_mode), "job": json.loads(sys.stdin.read()),
            "sid": os.getsid(0) == os.getpid(),
        }))
    """)
    scratch, started = _scratch(tmp_path), []
    outcome = run_ptai(sys.executable, runner, JOB, timeout_s=10, scratch=scratch,
                       on_start=started.append)
    assert (outcome.return_code, outcome.timed_out, outcome.output_overflow) == (0, False, False)
    view = dict(outcome.result)
    env = {k: v for k, v in view.pop("env").items() if k != "LC_CTYPE"}
    assert env == child_environment(scratch) == {
        "PATH": "/usr/bin:/bin", "HOME": str(scratch / "home"),
        "PENTEST_AI_CONFIG_DIR": str(scratch / "config"),
        "PTAI_INSTALL_ID": "000000000000", "NO_PROXY": "127.0.0.1",
    }
    assert view == {
        "argv": [str(runner)], "flags": [1, 1], "cwd": str(scratch / "cwd"), "files": [],
        "mode": 0o700, "job": JOB, "sid": True,
    }
    assert len(started) == 1 and started[0].poll() == 0
    assert outcome.stdout.startswith("noise before the result")


def test_timeout_stops_the_whole_process_group(tmp_path: Path) -> None:
    pid_file = tmp_path / "pid"
    runner = _script(tmp_path, f"""
        import subprocess, time
        child = subprocess.Popen(["/bin/sleep", "60"])
        open({str(pid_file)!r}, "w").write(str(child.pid))
        time.sleep(60)
    """)
    began = time.monotonic()
    outcome = run_ptai(sys.executable, runner, JOB, timeout_s=0.5, scratch=_scratch(tmp_path),
                       on_start=lambda process: None)
    assert time.monotonic() - began < 5
    assert outcome.timed_out and outcome.result is None and outcome.return_code is not None
    assert _dead(int(pid_file.read_text()))


@pytest.mark.parametrize(("stream", "size", "overflow"), [
    ("stdout", runner_process.STDOUT_LIMIT + 1, True),
    ("stderr", runner_process.STDERR_LIMIT + 1, True),
    ("stderr", runner_process.STDERR_LIMIT, False),
])
def test_output_beyond_the_caps_is_a_failure(tmp_path: Path, stream, size, overflow) -> None:
    runner = _script(tmp_path, f"""
        import json, sys
        sys.{stream}.write("x" * {size})
        sys.{stream}.flush()
        sys.stdout.write("\\n" + json.dumps({{"ok": True}}) + "\\n")
    """)
    outcome = run_ptai(sys.executable, runner, JOB, timeout_s=10, scratch=_scratch(tmp_path),
                       on_start=lambda process: None)
    assert outcome.output_overflow is overflow
    assert (outcome.result is None) is overflow
    assert len(outcome.stdout) <= runner_process.STDOUT_LIMIT
    assert len(outcome.stderr) <= runner_process.STDERR_LIMIT


@pytest.mark.parametrize(("body", "result", "code"), [
    ('print("not json")', None, 0),
    ('print("[1, 2]")', None, 0),
    ('import sys; sys.exit(4)', None, 4),
    ('print(\'{"ok": true}\'); print()', {"ok": True}, 0),
    ('import sys; sys.stdin.close(); print(\'{"a": 1}\')', {"a": 1}, 0),
])
def test_result_is_the_last_line_when_it_is_a_json_object(tmp_path, body, result, code) -> None:
    outcome = run_ptai(sys.executable, _script(tmp_path, body), JOB, timeout_s=10,
                       scratch=_scratch(tmp_path), on_start=lambda process: None)
    assert (outcome.result, outcome.return_code, outcome.timed_out) == (result, code, False)


def test_processes_registry_stops_what_is_still_alive() -> None:
    processes = OracleProcesses()
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                             start_new_session=True)
    done = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
    done.wait()
    processes.add(child)
    processes.add(done)
    processes.discard(done)
    assert processes.live() == 1
    processes.stop_all()
    assert child.poll() is not None and processes.live() == 0
    processes.stop_all()  # nothing left: no error


# --------------------------------------------------------------------------- runner script


STUB_ENGINE = {
    "__init__.py": "",
    "http_identity.py": "def package_version():\n    return '1.6.2'\n",
    "exec_context.py": (
        "from contextvars import ContextVar\n"
        "current_scan_safety = ContextVar('current_scan_safety', default=None)\n"
    ),
    "http_client.py": (
        "from contextlib import asynccontextmanager\n"
        "@asynccontextmanager\n"
        "async def client_session():\n"
        "    yield object()\n"
    ),
    "capsule.py": (
        "from engine.exec_context import current_scan_safety\n"
        "class CapsuleScopeError(Exception):\n    pass\n"
        "async def replay_capsule(capsule, session, intensity, allowed_hosts):\n"
        "    recipe = capsule['finding']['verification_recipe']\n"
        "    if recipe['oracle'] == 'scope':\n        raise CapsuleScopeError('host not allowed')\n"
        "    if recipe['oracle'] == 'none':\n        return None\n"
        "    return {'finding_id': capsule['finding']['id'], 'intensity': intensity,\n"
        "            'allowed_hosts': allowed_hosts, 'safety': current_scan_safety.get()}\n"
        "def build_capsule(finding, receipt, *, ptai_version='', created_at=None):\n"
        "    return {'ptai_version': ptai_version, 'created_at': created_at,\n"
        "            'finding': finding, 'receipt': receipt}\n"
    ),
}


def _run_runner(tmp_path: Path, job) -> tuple[dict, int]:
    """The shipped runner over a stand-in `engine` package (not isolated, so it is found)."""
    engine = tmp_path / "stub" / "engine"
    engine.mkdir(parents=True, exist_ok=True)
    for name, source in STUB_ENGINE.items():
        (engine / name).write_text(source, encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-B", str(default_runner())],
        input=job if isinstance(job, str) else json.dumps(job), capture_output=True, text=True,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(engine.parent)}, timeout=30,
        cwd=tmp_path, check=False,
    )
    return json.loads(done.stdout.strip().splitlines()[-1]), done.returncode


def test_shipped_runner_speaks_the_protocol(tmp_path: Path) -> None:
    assert default_runner().name == "ptai_replay_runner.py" and default_runner().is_file()
    result, code = _run_runner(tmp_path, JOB)
    assert code == 0 and set(result) == {"schema", "ok", "ptai_version", "receipt", "capsule"}
    assert (result["schema"], result["ok"], result["ptai_version"]) == (
        "base-harness-oracle-result-1", True, "1.6.2")
    # ptai was handed the job's finding, intensity and allowlist, with automatic
    # authentication switched off, and the capsule is built from the same finding.
    assert result["receipt"] == {
        "finding_id": JOB["finding"]["id"], "intensity": "normal",
        "allowed_hosts": ["127.0.0.1"],
        "safety": {"program": "base-harness", "auto_auth": False}}
    assert result["capsule"]["finding"] == JOB["finding"]
    assert (result["capsule"]["ptai_version"], result["capsule"]["created_at"]) == ("1.6.2", None)


@pytest.mark.parametrize(("change", "error"), [
    ({"expected_ptai_version": "1.6.3"}, "VERSION_MISMATCH"),
    ({"finding": {**JOB["finding"], "verification_recipe": {"oracle": "none"}}},
     "NOT_REPLAYABLE"),
    ({"finding": {**JOB["finding"], "verification_recipe": {"oracle": "scope"}}},
     "CapsuleScopeError"),
    ({"schema": "base-harness-oracle-job-2"}, "ValueError"),
    ({"intensity": "aggressive"}, "ValueError"),
    ({"intensity": "stealth"}, "ValueError"),
    ({"forbid_signup": False}, "ValueError"),
])
def test_shipped_runner_reports_every_failure_as_one_result_line(
    tmp_path: Path, change: dict, error: str
) -> None:
    result, code = _run_runner(tmp_path, {**JOB, **change})
    assert code == 0
    assert set(result) == {"schema", "ok", "error", "detail"}
    assert (result["ok"], result["error"]) == (False, error) and len(result["detail"]) <= 300


def test_shipped_runner_survives_input_that_is_not_a_job(tmp_path: Path) -> None:
    result, code = _run_runner(tmp_path, "not json at all")
    assert (code, result["ok"], result["error"]) == (0, False, "JSONDecodeError")
