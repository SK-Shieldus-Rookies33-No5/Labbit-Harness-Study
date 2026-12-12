"""ENH-06 entry points: `run-plan` binds its runs, `--resume-check` writes nothing, and the jobs
server's recovery routes answer with refusal codes only.

Contracts (RFC revision 5, 3.6, 5.3, 5.4 row 1): a CLI run carries the digest of the effective
record it wrote, so it gets a checkpoint store that closes at loop exit; `--resume-check` runs
the preflight and leaves the run directory unchanged; the server never recovers a CLI run
(`cli_run_read_only`), and a server run without a binding has no store. Scripted model only.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from base_harness import private_files, run_plan
from base_harness.ui_jobs import UiJobApiError
from tests.test_ui_cli_runs import _service

pytestmark = pytest.mark.skipif(
    not private_files.platform_supported(), reason="needs Linux /proc/self/fd and flock"
)


def _tree(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*")) if p.is_file()
    }


def test_cli_run_is_bound_and_resume_check_writes_nothing(tmp_path: Path) -> None:
    from tests.test_ui_existing_jobs import _ScriptedModel, _write_cli_job

    job = _write_cli_job(tmp_path / "experiments", name="enh06-exp")
    cfg = run_plan.load_experiment(job)
    result = run_plan.run_experiment(
        cfg, model=_ScriptedModel(), out_dir=tmp_path / "runs", capture_model_exchanges=False,
    )
    run_dir = Path(result.run_dir)
    # The fixture's planner reply ends the run in round 1; it reached the loop, so its bound
    # store was committed and then closed at loop exit.
    assert _closed_reasons(run_dir) == ["loop_exit"]
    assert not (run_dir / "private" / "run_checkpoint.sqlite3").exists()

    tree = _tree(run_dir)
    check = run_plan.run_experiment(
        cfg, model=_ScriptedModel(), out_dir=tmp_path / "runs",
        resume_run=result.run_id, resume_check=True,
    )
    assert check.recovery == {"recoverable": False, "code": "run_settled"}
    assert check.exit_code != 0 and check.status == "recovery_check"
    assert _tree(run_dir) == tree

    with pytest.raises(run_plan.ExperimentError, match="recovery refused: run_settled"):
        run_plan.run_experiment(
            cfg, model=_ScriptedModel(), out_dir=tmp_path / "runs", resume_run=result.run_id,
        )
    assert _tree(run_dir) == tree

    service = _service(tmp_path, cli_runs_dir=tmp_path / "runs")
    try:
        status = service.recovery_status("local", result.run_id)
        with pytest.raises(UiJobApiError) as refused:
            service.recover_run("local", result.run_id)
    finally:
        service.close()
    assert status == {
        "run_id": result.run_id, "state": "unavailable", "recoverable": False,
        "code": "cli_run_read_only",
    }
    assert refused.value.status == 409 and refused.value.code == "cli_run_read_only"
    assert _tree(run_dir) == tree


def _closed_reasons(run_dir: Path) -> list[str]:
    with closing(sqlite3.connect(run_dir / "run.sqlite3")) as db:
        return [
            json.loads(body)["data"]["reason"]
            for (body,) in db.execute(
                "SELECT body FROM public_events WHERE event='checkpoint_closed' ORDER BY seq"
            )
        ]


def test_run_already_failing_at_the_first_commit_closes_its_store(tmp_path: Path) -> None:
    """A run whose settlement decision is taken before round 1 (here the model capture fails)
    is not quiescent: the first commit refuses it and the store is removed (fail closed)."""
    from tests.test_ui_existing_jobs import _ScriptedModel, _write_cli_job

    cfg = run_plan.load_experiment(_write_cli_job(tmp_path / "experiments", name="enh06-fail"))
    result = run_plan.run_experiment(cfg, model=_ScriptedModel(), out_dir=tmp_path / "runs")
    assert (result.status, result.stop_reason) == ("failed", "model_exchange_capture_failed")
    assert _closed_reasons(Path(result.run_dir)) == ["state_not_quiescent"]
    assert not (Path(result.run_dir) / "private" / "run_checkpoint.sqlite3").exists()


def test_resume_flags_are_validated_before_any_work(tmp_path: Path) -> None:
    from tests.test_ui_existing_jobs import _ScriptedModel, _write_cli_job

    cfg = run_plan.load_experiment(_write_cli_job(tmp_path / "experiments", name="enh06-flags"))
    with pytest.raises(run_plan.ExperimentError, match="--resume-check needs --resume-run"):
        run_plan.run_experiment(cfg, model=_ScriptedModel(), resume_check=True)
    with pytest.raises(run_plan.ExperimentError, match="needs a run identifier"):
        run_plan.run_experiment(cfg, model=_ScriptedModel(), resume_run="../escape")
    with pytest.raises(run_plan.ExperimentError, match="no run directory"):
        run_plan.run_experiment(
            cfg, model=_ScriptedModel(), out_dir=tmp_path / "runs", resume_run="never-ran",
        )
    assert not (tmp_path / "runs" / "never-ran").exists()
    parser = run_plan.build_parser()
    args = parser.parse_args(["run", "x.json", "--resume-run", "r1", "--resume-check"])
    assert args.resume_run == "r1" and args.resume_check is True


@pytest.mark.parametrize(
    ("template", "expected"),
    [
        (
            "Audit {{ENV:TEST_AUDIT_USER}} with {{ENV:TEST_AUDIT_PIN}}.",
            "Audit [masked] with [masked].",
        ),
        ("Audit account pre{{ENV:TEST_AUDIT_PIN}}post.", "Audit account pre[masked]post."),
        ("Audit account preQ7zpost.", "Audit account preQ7zpost."),
    ],
)
def test_cli_objective_public_redaction(tmp_path, monkeypatch, template, expected):
    from base_harness.run_db import RunDB, verified_revision_decision
    from tests.test_ui_existing_jobs import _ScriptedModel, _write_cli_job

    monkeypatch.setenv("TEST_AUDIT_USER", "private-fixture-user")
    monkeypatch.setenv("TEST_AUDIT_PIN", "Q7z")
    job = _write_cli_job(tmp_path / "experiments", objective=template)
    result = run_plan.run_experiment(
        run_plan.load_experiment(job), model=_ScriptedModel(), out_dir=tmp_path / "runs",
        capture_model_exchanges=False,
    )
    archive = result.run_dir / "run.sqlite3"
    with closing(sqlite3.connect(archive)) as db:
        (body,) = db.execute(
            "SELECT body FROM public_events WHERE event='engine_run_started'"
        ).fetchone()
        markdown, raw = db.execute(
            "SELECT markdown, json FROM public_reports WHERE revision=0"
        ).fetchone()
    assert json.loads(body)["data"]["objective"] == expected
    doc = json.loads(raw)
    assert doc["objective"]["objective"] == expected
    run = doc["run_id"]
    with RunDB(archive).revision_snapshot(run) as (db, ruleset, head):
        decision = verified_revision_decision(
            db, run, 0, head, ruleset, doc, embedded_required=True,
        )
    assert decision is not None
    report = (result.run_dir / "report.md").read_bytes()
    assert expected.encode() in report
    assert expected.encode() in markdown
    if "{{ENV:" in template:
        for payload in (report, markdown, raw, archive.read_bytes()):
            assert b"private-fixture-user" not in payload
            assert b"Q7z" not in payload


@pytest.mark.parametrize("value", ["private-fixture-user", "Q7z"])
def test_cli_checkpoint_refuses_objective_env_in_summary(tmp_path, monkeypatch, value):
    from base_harness.run_checkpoint import CheckpointWriter, CloseReason
    from tests.test_enh06_checkpoint_contract import _export
    from tests.test_ui_existing_jobs import _ScriptedModel, _write_cli_job

    monkeypatch.setenv("TEST_AUDIT_USER", value)
    job = _write_cli_job(tmp_path / "experiments", objective="Audit {{ENV:TEST_AUDIT_USER}}.")
    commit = CheckpointWriter.commit_round
    attempts = []

    def inject_summary(writer, round_index, export, *, first=False):
        support = writer.support
        assert value in support.credentials()
        assert support.proof_source.run_text_contains_secret(support.index_run_id, value) is True
        reason = commit(writer, round_index, _export(f"Observed {value}."), first=first)
        attempts.append((reason, writer.head_generation))
        return reason

    monkeypatch.setattr(CheckpointWriter, "commit_round", inject_summary)
    result = run_plan.run_experiment(
        run_plan.load_experiment(job), model=_ScriptedModel(), out_dir=tmp_path / "runs",
        capture_model_exchanges=False,
    )
    assert attempts == [(CloseReason.UNPROVEN_TEXT, 0)]
    assert _closed_reasons(result.run_dir) == ["unproven_text"]
    assert not (result.run_dir / "private" / "run_checkpoint.sqlite3").exists()
