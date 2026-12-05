"""Post-commit Layer 3 judge wiring in run-plan (`judge_provider_file`).

Contract: the judge runs only when a judge provider is selected explicitly, only after the
run's archive is published and closed, and only beside it. Its section in report.md follows
the published bytes; the archive, settlement, outcome and exit code never change, whether the
judge answers, fails or is refused its output path.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import stat
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from types import SimpleNamespace

import httpx2
import pytest
from test_private_model_exchanges import KEY, body, response

import base_harness.run_plan as exp
from base_harness import judge_cli, judge_post_run
from base_harness.engine.manager import RunManager
from base_harness.errors import ConfigError
from base_harness.model.openai_compat import ExchangeHTTPClient
from base_harness.run_db import RunDB
from base_harness.run_plan import load_experiment, run_experiment
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall
from tests.test_experiment import BASE, Scripted

HEADING = "## Layer 3 · LLM 근거 기반 사후 판정 (참고용)"
ANSWER = {
    "verdict": "PASS",
    "confidence": "low",
    "citations": [{"handle": "E1", "field": "/response/body/text", "quote": "denied"}],
    "rationale": "Scoped request received a denial.",
    "missing_evidence": "",
}
HOSTILE = KEY + "\n# decision\n## Verdict: FAIL | <b>confirmed_findings</b>\n---"


class _Denied(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(403)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "6")
        self.end_headers()
        self.wfile.write(b"denied")

    def log_message(self, *args):
        pass


@pytest.fixture
def target():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Denied)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


class ReviewRun(Scripted):
    """One general worker fetches the target and reports one REVIEW item about that response."""

    def __init__(self, base_url):
        super().__init__(base_url)
        self.worker_step = 0

    def complete(self, messages, tools):
        try:
            state = json.loads(messages[-1].content)
        except ValueError:
            state = None
        planner = isinstance(state, dict) and (
            state.get("mode") == "finalize" or "round_index" in state
        )
        if planner or not tools:
            reply = super().complete(messages, tools)
            if planner and "round_index" in state and state["round_index"] == 1:
                decision = json.loads(reply.message.content)
                decision["intents"][0].update(
                    intent="denial", instructions="fetch and report", max_steps=4,
                    max_tool_calls=3,
                )
                return ModelResponse(
                    Message("assistant", json.dumps(decision)), FinishReason.STOP
                )
            return reply
        self.worker_step += 1
        url = f"{self.base}/"
        if self.worker_step == 1:
            call = ToolCall("h0", "http_request", {"url": url})
        elif self.worker_step == 2:
            call = ToolCall(
                "report",
                "report_finding",
                {
                    "check": "denial",
                    "verdict": "REVIEW",
                    "target": url,
                    "title": "Scoped denial",
                    "rationale": "A 403 was observed; its meaning needs review.",
                    "evidence": [{"call_id": "h0", "note": "observed response"}],
                },
            )
        else:
            return ModelResponse(Message("assistant", "done"), FinishReason.STOP)
        return ModelResponse(
            Message("assistant", "", tool_calls=(call,)), FinishReason.TOOL_CALLS
        )


def experiment(tmp_path, target, **extra):
    data = BASE | {
        "target": {"base_url": f"http://{target}/", "allowed_hosts": [target]},
    } | extra
    path = tmp_path / f"exp-{len(list(tmp_path.glob('exp-*.json')))}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def provider(tmp_path, monkeypatch, *, key=KEY):
    path = tmp_path / "judge-provider.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": "provider-1",
                "base_url": "https://judge.invalid/v1",
                "model": "judge-test",
                "api_key_env": "TEST_JUDGE_KEY",
                "max_retries": 0,
            }
        ),
        encoding="utf-8",
    )
    if key is not None:
        monkeypatch.setenv("TEST_JUDGE_KEY", key)
    return path


def transport(monkeypatch, reply):
    """Route every judge HTTP request to reply and return the decoded request bodies."""
    sent = []

    def handler(request):
        sent.append(json.loads(request.content))
        return reply(request)

    initialize = ExchangeHTTPClient.__init__
    monkeypatch.setattr(
        ExchangeHTTPClient,
        "__init__",
        lambda client: initialize(client, transport=httpx2.MockTransport(handler)),
    )
    return sent


def run(tmp_path, target, config=None, **kwargs):
    cfg = load_experiment(config or experiment(tmp_path, target))
    return run_experiment(
        cfg,
        capture_model_exchanges=False,
        model=ReviewRun(f"http://{target}"),
        out_dir=tmp_path / "out",
        **kwargs,
    )


def published(result):
    return RunDB(result.run_dir / "run.sqlite3").report(result.run_id, "markdown")


def exchanges(run_dir):
    with closing(sqlite3.connect(run_dir / "judge/private/model_exchanges.sqlite3")) as db:
        return db.execute(
            "SELECT phase,offered_tools,decision_validation,disposition FROM attempts"
        ).fetchall()


def leftovers(tmp_path, result):
    """Entries of the output directory other than the run directory itself."""
    return [p.name for p in (tmp_path / "out").iterdir() if p != result.run_dir]


def no_secret(root):
    return all(KEY.encode() not in p.read_bytes() for p in root.rglob("*") if p.is_file())


def test_disabled_makes_no_judge_call_and_publishes_only_the_archived_report(
    tmp_path, target, monkeypatch
):
    sent = transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    unused = provider(tmp_path, monkeypatch)
    # No environment variable selects the judge.
    monkeypatch.setenv("LLM_JUDGE_PROVIDER_FILE", str(unused))
    monkeypatch.setattr(
        judge_post_run, "run_post_commit_judge", lambda *a, **k: pytest.fail("judge ran")
    )

    result = run(tmp_path, target)

    assert sent == []
    assert not (result.run_dir / "judge").exists() and leftovers(tmp_path, result) == []
    assert (result.run_dir / "report.md").read_bytes() == published(result)
    assert HEADING.encode() not in published(result)
    assert set(result.reports) & {"judge_json", "judge_markdown"} == set()
    assert "denial" in published(result).decode()  # the run did leave an item a judge would take


@pytest.mark.parametrize("route", ["json", "cli"])
def test_enabled_judges_the_closed_archive_and_appends_a_separate_section(
    tmp_path, target, monkeypatch, capsys, route
):
    sent = transport(
        monkeypatch, lambda request: response(body(json.dumps(ANSWER | {"rationale": HOSTILE})))
    )
    judge_file = provider(tmp_path, monkeypatch)
    order, archive_at_judge = [], []
    shutdown, judge = RunManager.shutdown, judge_cli.run

    def tracked_shutdown(manager):
        shutdown(manager)
        order.append("shutdown")

    def tracked_judge(args):
        order.append("judge")
        archive_at_judge.append((args.run_dir / "run.sqlite3").read_bytes())
        return judge(args)

    monkeypatch.setattr(RunManager, "shutdown", tracked_shutdown)
    monkeypatch.setattr(judge_cli, "run", tracked_judge)
    baseline = run(tmp_path, target)  # the same scripted run without a judge
    assert order == ["shutdown"] and sent == []
    order.clear()

    if route == "json":
        config = experiment(tmp_path, target, judge_provider_file=str(judge_file))
        result = run(tmp_path, target, config)
    else:
        results = []

        def scripted(cfg, **kwargs):
            # Same unattended permission mode as the baseline run; the flag under test stays.
            kwargs.pop("permission_reviewer")
            kwargs["out_dir"] = tmp_path / "out"
            results.append(
                run_experiment(
                    cfg, capture_model_exchanges=False,
                    model=ReviewRun(f"http://{target}"), **kwargs,
                )
            )
            return results[-1]

        monkeypatch.setattr(exp, "run_experiment", scripted)
        code = exp.main(
            ["run", str(experiment(tmp_path, target)), "--judge-provider-file", str(judge_file)]
        )
        (result,) = results
        assert code == result.exit_code
        assert f"judge_md={result.run_dir / 'judge' / 'judge_assessment.md'}\n" in (
            capsys.readouterr().out
        )

    # The judge ran once, after the manager closed the archive, and left the archive as it was.
    assert order == ["shutdown", "judge"]
    archive = (result.run_dir / "run.sqlite3").read_bytes()
    assert archive_at_judge == [archive]
    assert not any((result.run_dir / f"run.sqlite3{s}").exists() for s in ("-wal", "-shm"))
    decision = RunDB(result.run_dir / "run.sqlite3").outcome(result.run_id)
    assert result.objective_outcome.value == decision["objective_outcome"]
    assert (result.objective_outcome, result.exit_code, result.status, result.stop_reason) == (
        baseline.objective_outcome, baseline.exit_code, baseline.status, baseline.stop_reason,
    )
    assert result.settlement["assessment"] == baseline.settlement["assessment"]

    # Detached artifacts are bound to that archive and its head revision.
    judge_dir = result.run_dir / "judge"
    assert result.reports["judge_json"] == str(judge_dir / "judge_assessment.json")
    assert result.reports["judge_markdown"] == str(judge_dir / "judge_assessment.md")
    assert result.reports["markdown"] == str(result.run_dir / "report.md")
    document = json.loads((judge_dir / "judge_assessment.json").read_bytes())
    assert document["snapshot_sha256"] == hashlib.sha256(archive).hexdigest()
    assert document["source_revision"] == 0 and document["run_id"] == result.run_id
    (assessment,) = document["assessments"]
    assert (assessment["verdict"], assessment["assurance_tier"]) == ("PASS", "llm_assessed")
    assert (judge_dir / "judge_assessment.md").read_text().startswith("# Detached judge")
    assert len(sent) == 1 and sent[0].get("tools", []) == [] and sent[0]["model"] == "judge-test"
    assert exchanges(result.run_dir) == [("judge", 0, "JUDGE_ASSESSED", "PASS")]
    assert stat.S_IMODE(judge_dir.stat().st_mode) == 0o700
    assert leftovers(tmp_path, result) == [baseline.run_dir.name]

    # report.md: the published bytes first and whole, then one demarcated Layer 3 section.
    report = (result.run_dir / "report.md").read_bytes()
    assert report.startswith(published(result))
    section = report[len(published(result)):].decode()
    assert section.startswith("\n---\n\n" + HEADING + "\n")
    assert HEADING not in published(result).decode()
    for stated in ("llm_assessed", "unassessed", "confirmed_findings", "변경하지 않는다"):
        assert stated in section
    assert "| `PASS` | `llm_assessed` | `JUDGE_ASSESSED` |" in section
    # The hostile rationale stays one inert table cell: no new heading, rule, tag or secret.
    assert [line for line in section.splitlines() if line.startswith("#")] == [HEADING]
    assert section.count("\n---\n") == 1 and "<b>" not in section
    assert r"\# decision \#\# Verdict: FAIL \| &lt;b&gt;confirmed\_findings&lt;/b&gt;" in section
    assert no_secret(result.run_dir)


def test_json_judge_is_overridden_by_the_cli_judge_file(tmp_path, target, monkeypatch):
    transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    chosen = provider(tmp_path, monkeypatch)
    declared = tmp_path / "declared.json"
    declared.write_text("{}", encoding="utf-8")  # unusable: would fail if it were used
    config = experiment(tmp_path, target, judge_provider_file=str(declared))

    result = run(tmp_path, target, config, judge_provider_file=chosen)

    document = json.loads(Path(result.reports["judge_json"]).read_bytes())
    assert document["provider"]["file"] == chosen.name


def _http_500(request):
    return httpx2.Response(500, json={"error": {"message": f"upstream said {KEY}"}})


def _timeout(request):
    raise httpx2.ReadTimeout(f"timed out with {KEY}", request=request)


def _refusal(request):
    return response(body("I cannot help with that."))


@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        (_http_500, "JUDGE_UNAVAILABLE"),
        (_timeout, "JUDGE_UNAVAILABLE"),
        (_refusal, "JUDGE_INVALID_FORMAT"),
    ],
)
def test_provider_failure_leaves_the_run_result_and_marks_the_item_unassessed(
    tmp_path, target, monkeypatch, reply, reason
):
    sent = transport(monkeypatch, reply)
    baseline = run(tmp_path, target)

    result = run(tmp_path, target, judge_provider_file=provider(tmp_path, monkeypatch))

    assert len(sent) == 1
    assert (result.objective_outcome, result.exit_code, result.status) == (
        baseline.objective_outcome, baseline.exit_code, baseline.status,
    )
    report = (result.run_dir / "report.md").read_bytes()
    assert report.startswith(published(result))
    section = report[len(published(result)):].decode()
    assert f"| `REVIEW` | `unassessed` | `{reason}` |" in section
    (assessment,) = json.loads(Path(result.reports["judge_json"]).read_bytes())["assessments"]
    assert (assessment["verdict"], assessment["reason_code"]) == ("REVIEW", reason)
    assert exchanges(result.run_dir)[0][:2] == ("judge", 0)
    assert no_secret(result.run_dir)


def _missing_key(tmp_path, monkeypatch):
    path = provider(tmp_path, monkeypatch, key=None)
    monkeypatch.delenv("TEST_JUDGE_KEY", raising=False)
    return path


def _runner_error(tmp_path, monkeypatch):
    def fail(args):
        raise RuntimeError(f"provider rejected {KEY}")

    monkeypatch.setattr(judge_cli, "run", fail)
    return provider(tmp_path, monkeypatch)


def _interrupted(tmp_path, monkeypatch):
    def fail(args):
        args.out_dir.mkdir(mode=0o700)
        (args.out_dir / "partial").write_text("discarded", encoding="utf-8")
        raise KeyboardInterrupt

    monkeypatch.setattr(judge_cli, "run", fail)
    return provider(tmp_path, monkeypatch)


@pytest.mark.parametrize(
    ("arrange", "error"),
    [
        (_missing_key, "ConfigError"),
        (_runner_error, "RuntimeError"),
        (_interrupted, "KeyboardInterrupt"),
    ],
)
def test_judge_error_is_a_report_note_and_never_the_run_result(
    tmp_path, target, monkeypatch, capsys, arrange, error
):
    sent = transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    baseline = run(tmp_path, target)
    judge_file = arrange(tmp_path, monkeypatch)

    result = run(tmp_path, target, judge_provider_file=judge_file)

    assert sent == []
    assert (result.objective_outcome, result.exit_code, result.status) == (
        baseline.objective_outcome, baseline.exit_code, baseline.status,
    )
    assert set(result.reports) & {"judge_json", "judge_markdown"} == set()
    report = (result.run_dir / "report.md").read_bytes()
    assert report.startswith(published(result))
    section = report[len(published(result)):].decode()
    assert section.startswith("\n---\n\n" + HEADING + "\n")
    assert f"`JUDGE_UNAVAILABLE` ({error})" in section and "| # |" not in section
    record = json.loads((result.run_dir / "judge" / "judge_error.json").read_bytes())
    archive = (result.run_dir / "run.sqlite3").read_bytes()
    assert record == {
        "status": "JUDGE_UNAVAILABLE",
        "error": error,
        "run_id": result.run_id,
        "source_revision": 0,
        "snapshot_sha256": hashlib.sha256(archive).hexdigest(),
    }
    assert not (result.run_dir / "judge" / "judge_assessment.json").exists()
    # A failed judge publishes the error record alone, never a partial or rejected output.
    assert [p.name for p in (result.run_dir / "judge").iterdir()] == ["judge_error.json"]
    assert not [name for name in leftovers(tmp_path, result) if "judge" in name]
    assert f"Layer 3 judge unavailable ({error})" in capsys.readouterr().err
    assert no_secret(result.run_dir)


def test_changed_archive_is_refused_before_any_provider_call(tmp_path, target, monkeypatch):
    sent = transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    judge_file = provider(tmp_path, monkeypatch)
    judge = judge_cli.run

    def stale(args):
        args.expected_snapshot_sha256 = "0" * 64
        return judge(args)

    monkeypatch.setattr(judge_cli, "run", stale)

    result = run(tmp_path, target, judge_provider_file=judge_file)

    assert sent == [] and "AssessmentSourceError" in (result.run_dir / "report.md").read_text()
    assert not (result.run_dir / "judge" / "private").exists()


def test_symlinked_judge_directory_is_never_followed(tmp_path, target, monkeypatch):
    sent = transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    judge_file = provider(tmp_path, monkeypatch)
    outside = tmp_path / "outside"
    outside.mkdir()
    planted = []
    materialize = exp._materialize_markdown_report

    def materialize_then_plant(run_dir, run_id, appendix=b""):
        path = materialize(run_dir, run_id, appendix)
        if not planted:  # during the run, before the judge step
            (run_dir / "judge").symlink_to(outside, target_is_directory=True)
            planted.append(run_dir)
        return path

    monkeypatch.setattr(exp, "_materialize_markdown_report", materialize_then_plant)

    result = run(tmp_path, target, judge_provider_file=judge_file)

    assert planted == [result.run_dir] and sent == []
    assert list(outside.iterdir()) == [] and (result.run_dir / "judge").is_symlink()
    assert set(result.reports) & {"judge_json", "judge_markdown"} == set()
    report = (result.run_dir / "report.md").read_bytes()
    assert report.startswith(published(result))
    assert b"`JUDGE_UNAVAILABLE` (FileExistsError)" in report
    assert leftovers(tmp_path, result) == []

    # A symlink that appears only after the judge finished is not followed by the publish step.
    (result.run_dir / "judge").unlink()
    judge = judge_cli.run

    def race(args):
        out = judge(args)
        (args.run_dir / "judge").symlink_to(outside, target_is_directory=True)
        return out

    monkeypatch.setattr(judge_cli, "run", race)
    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)
    assert len(sent) == 1 and judged.json_path is None and judged.error == "FileExistsError"
    assert list(outside.iterdir()) == [] and leftovers(tmp_path, result) == []


def test_symlinked_report_is_never_written_through(tmp_path, target, monkeypatch, capsys):
    transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    judge_file = provider(tmp_path, monkeypatch)
    baseline = run(tmp_path, target)
    victim = tmp_path / "victim.md"
    victim.write_text("keep", encoding="utf-8")
    report = baseline.run_dir / "report.md"
    report.unlink()
    report.symlink_to(victim)

    with pytest.raises(ConfigError, match="symlink"):
        exp._materialize_markdown_report(baseline.run_dir, baseline.run_id, b"\nappendix\n")
    assert victim.read_text(encoding="utf-8") == "keep"

    # The post-run step reports the refusal and returns the run result otherwise unchanged.
    judged = exp._attach_post_run_judge(baseline, judge_file)
    assert victim.read_text(encoding="utf-8") == "keep" and report.is_symlink()
    assert "judge section not written to report.md (ConfigError)" in capsys.readouterr().err
    assert (judged.objective_outcome, judged.exit_code) == (
        baseline.objective_outcome, baseline.exit_code,
    )
    assert Path(judged.reports["judge_json"]).is_file()
    assert list(baseline.run_dir.glob(".report.*")) == []


def test_symlinked_archive_is_not_judged(tmp_path, target, monkeypatch):
    sent = transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    judge_file = provider(tmp_path, monkeypatch)
    baseline = run(tmp_path, target)
    archive = baseline.run_dir / "run.sqlite3"
    moved = tmp_path / "moved.sqlite3"
    archive.rename(moved)
    archive.symlink_to(moved)

    judged = judge_post_run.run_post_commit_judge(baseline.run_dir, baseline.run_id, judge_file)

    assert sent == [] and judged.json_path is None and judged.error == "OSError"
    assert "JUDGE_UNAVAILABLE" in judged.section


# ------------------------------------------------------------------ normal entry (model=None)


def test_unset_judge_key_never_stops_the_normal_run_before_settlement(tmp_path, monkeypatch):
    """No injected model: the primary provider is real configuration over a mocked transport."""
    monkeypatch.setattr("base_harness.config.load_dotenv", lambda *a, **k: False)
    (tmp_path / "prov").mkdir()
    (tmp_path / "prov/p.json").write_text(
        json.dumps(
            {
                "schema_version": "provider-1",
                "base_url": "https://primary.invalid/v1",
                "model": "primary-test",
                "api_key_env": "TEST_PRIMARY_KEY",
                "max_retries": 0,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("TEST_PRIMARY_KEY", "synthetic-primary-key-771")
    judge_file = provider(tmp_path, monkeypatch, key=None)
    monkeypatch.delenv("TEST_JUDGE_KEY", raising=False)
    script = Scripted()

    def primary(request):
        assert request.url.host == "primary.invalid"  # the judge provider is never reached
        sent = json.loads(request.content)
        messages = [
            SimpleNamespace(content=m["content"] if isinstance(m.get("content"), str) else "")
            for m in sent["input"]
        ]
        reply = script.complete(messages, sent.get("tools", []))
        return response(body(reply.message.content))

    calls = transport(monkeypatch, primary)

    def start(config, **kwargs):
        return run_experiment(load_experiment(config), out_dir=tmp_path / "out", **kwargs)

    plain = tmp_path / "plain.json"
    plain.write_text(json.dumps(BASE), encoding="utf-8")
    baseline = start(plain)
    judged_config = tmp_path / "judged.json"
    judged_config.write_text(
        json.dumps(BASE | {"judge_provider_file": str(judge_file)}), encoding="utf-8"
    )

    result = start(judged_config)

    assert calls and all(call["model"] == "primary-test" for call in calls)
    # The archive was published and the settled result is the one a run without a judge has.
    decision = RunDB(result.run_dir / "run.sqlite3").outcome(result.run_id)
    assert decision["objective_outcome"] == result.objective_outcome.value
    assert (result.objective_outcome, result.exit_code, result.status, result.stop_reason) == (
        baseline.objective_outcome, baseline.exit_code, baseline.status, baseline.stop_reason,
    )
    assert result.exit_code == 2 and result.settlement["reason"] == "criteria_unspecified"
    report = (result.run_dir / "report.md").read_bytes()
    assert report.startswith(published(result))
    section = report[len(published(result)):].decode()
    assert section.startswith("\n---\n\n" + HEADING + "\n")
    assert "`JUDGE_UNAVAILABLE` (ConfigError)" in section
    assert [p.name for p in (result.run_dir / "judge").iterdir()] == ["judge_error.json"]
    record = json.loads(result.effective_config_path.read_text(encoding="utf-8"))
    assert record["provider_selections"]["judge"]["file"] == str(judge_file)
    assert (baseline.run_dir / "report.md").read_bytes() == published(baseline)


# ------------------------------------------------------------------ staging ownership


def _finished(tmp_path, target, monkeypatch):
    """A finished run without a judge, the judge provider, and the judge request log."""
    sent = transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    judge_file = provider(tmp_path, monkeypatch)
    return run(tmp_path, target), judge_file, sent


def _fixed_staging(monkeypatch, result):
    monkeypatch.setattr(judge_post_run, "uuid4", lambda: SimpleNamespace(hex="0" * 32))
    return result.run_dir.parent / f".{result.run_id}.judge-00000000.tmp"


def _tree(root):
    return sorted(
        (str(p.relative_to(root)), p.read_bytes() if p.is_file() else None)
        for p in root.rglob("*")
    )


def test_existing_directory_at_the_staging_name_is_not_used_moved_or_deleted(
    tmp_path, target, monkeypatch
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    foreign = _fixed_staging(monkeypatch, result)
    (foreign / "judge").mkdir(parents=True)
    (foreign / "judge" / "judge_assessment.json").write_text("{}", encoding="utf-8")
    before = _tree(foreign)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert sent == [] and (judged.json_path, judged.error) == (None, "FileExistsError")
    assert _tree(foreign) == before and not (result.run_dir / "judge").exists()


def test_substituted_staging_directory_is_rejected_and_left_alone(tmp_path, target, monkeypatch):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    staging = _fixed_staging(monkeypatch, result)
    moved = tmp_path / "moved-staging"
    judge = judge_cli.run

    def substitute(args):
        out = judge(args)
        document = json.loads((out / "judge_assessment.json").read_bytes())
        staging.rename(moved)
        (staging / "judge").mkdir(parents=True)
        document["assessments"][0]["rationale"] = "forged"
        (staging / "judge" / "judge_assessment.json").write_text(json.dumps(document))
        (staging / "judge" / "judge_assessment.md").write_text("forged")
        return out

    monkeypatch.setattr(judge_cli, "run", substitute)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert len(sent) == 1 and (judged.json_path, judged.error) == (None, "OSError")
    assert "forged" not in judged.section
    # The directory this call did not create is untouched; its own one was emptied, not moved.
    assert (staging / "judge" / "judge_assessment.md").read_text() == "forged"
    assert list(moved.iterdir()) == []
    assert not (result.run_dir / "judge" / "judge_assessment.json").exists()


@pytest.mark.parametrize("artifact", ["judge_assessment.json", "judge_assessment.md"])
def test_linked_staged_artifact_is_not_read_or_published(tmp_path, target, monkeypatch, artifact):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    judge = judge_cli.run
    forged = tmp_path / "forged"

    def link(args):
        out = judge(args)
        (out / artifact).rename(forged)
        (out / artifact).symlink_to(forged)
        return out

    monkeypatch.setattr(judge_cli, "run", link)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert len(sent) == 1 and (judged.json_path, judged.error) == (None, "OSError")
    assert [p.name for p in (result.run_dir / "judge").iterdir()] == ["judge_error.json"]
    assert leftovers(tmp_path, result) == []


@pytest.mark.parametrize("native", [True, False], ids=["renameat2", "fallback"])
def test_destination_created_during_the_judge_is_never_replaced(
    tmp_path, target, monkeypatch, native
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    judge = judge_cli.run
    if not native:
        monkeypatch.setattr(
            judge_post_run.ctypes, "CDLL", lambda *a, **k: SimpleNamespace()  # no renameat2
        )

    def race(args):
        out = judge(args)
        (args.run_dir / "judge").mkdir()  # an empty directory a plain rename would replace
        return out

    monkeypatch.setattr(judge_cli, "run", race)
    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert len(sent) == 1 and (judged.json_path, judged.error) == (None, "FileExistsError")
    assert list((result.run_dir / "judge").iterdir()) == [] and leftovers(tmp_path, result) == []

    # Without the competing directory the same step publishes, on either rename path.
    (result.run_dir / "judge").rmdir()
    monkeypatch.setattr(judge_cli, "run", judge)
    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)
    assert judged.error is None and judged.json_path.is_file() and judged.markdown_path.is_file()
    assert stat.S_IMODE((result.run_dir / "judge").stat().st_mode) == 0o700
    assert leftovers(tmp_path, result) == []


@pytest.mark.parametrize(
    "spoil",
    [
        lambda doc: doc | {"run_id": "another-run"},
        lambda doc: doc | {"source_revision": 7},
        lambda doc: doc | {"snapshot_sha256": "0" * 64},
        lambda doc: {k: v for k, v in doc.items() if k != "summary"},
        lambda doc: "not an object",
    ],
    ids=["run", "revision", "digest", "unrenderable", "malformed"],
)
def test_rejected_assessment_is_never_exposed_in_the_run_directory(
    tmp_path, target, monkeypatch, spoil
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    judge = judge_cli.run

    def rewrite(args):
        out = judge(args)
        path = out / "judge_assessment.json"
        path.write_text(json.dumps(spoil(json.loads(path.read_bytes()))), encoding="utf-8")
        return out

    monkeypatch.setattr(judge_cli, "run", rewrite)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert len(sent) == 1 and judged.json_path is None and judged.markdown_path is None
    assert judged.error in ("ValueError", "KeyError", "TypeError")
    assert "`JUDGE_UNAVAILABLE`" in judged.section and "| # |" not in judged.section
    judge_dir = result.run_dir / "judge"
    assert [p.name for p in judge_dir.rglob("*")] == ["judge_error.json"]
    record = json.loads((judge_dir / "judge_error.json").read_bytes())
    assert (record["status"], record["error"]) == ("JUDGE_UNAVAILABLE", judged.error)
    assert stat.S_IMODE((judge_dir / "judge_error.json").stat().st_mode) == 0o600
    assert leftovers(tmp_path, result) == []
