"""Post-commit Layer 3 judge wiring in run-plan (`judge_provider_file`).

Contract: the judge runs only when a judge provider is selected explicitly, only after the
run's archive is published and closed, and only beside it. Its section in report.md follows
the published bytes; the archive, settlement, outcome and exit code never change, whether the
judge answers, fails or is refused its output path.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import sqlite3
import stat
import sys
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Lock, Thread
from types import SimpleNamespace

import httpx2
import pytest
from test_private_model_exchanges import KEY, body, response

import base_harness.app as app
import base_harness.run_plan as exp
from base_harness import judge, judge_cli, judge_post_run, ui_jobs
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
    # judge-policy-5: a PASS stands only with claim_kind control_held.
    "claim_kind": "control_held",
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

    def __init__(self, base_url, *, abort_round=None, finding=None):
        super().__init__(base_url)
        self.worker_step = 0
        self.abort_round = abort_round
        self.finding = finding or {
            "check": "denial", "title": "Scoped denial",
            "rationale": "A 403 was observed; its meaning needs review.",
        }

    def complete(self, messages, tools):
        try:
            state = json.loads(messages[-1].content)
        except ValueError:
            state = None
        planner = isinstance(state, dict) and (
            state.get("mode") == "finalize" or "round_index" in state
        )
        if planner and self.abort_round and state.get("round_index") == self.abort_round:
            decision = {
                "action": "abort", "proposed_outcome": "incomplete",
                "summary": "partial run", "intents": [],
            }
            return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)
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
                    **self.finding,
                    "verdict": "REVIEW",
                    "target": url,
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


@pytest.mark.parametrize(("stop", "abort_round", "enabled", "status", "calls"), [
    ("planner_completed", None, True, "completed", 1),
    ("max_rounds", None, True, "completed", 1),
    ("max_total_intents", None, True, "completed", 1),
    ("planner_aborted", 2, True, "failed", 1),
    ("planner_aborted", 1, True, "failed", 0),
    ("planner_aborted", 2, False, "failed", 0),
    ("planner_completed", None, False, "completed", 0),
    ("cancelled", None, True, "cancelled", 0),
])
def test_ui_judge_at_terminal_boundaries(
    tmp_path, target, monkeypatch, stop, abort_round, enabled, status, calls,
):
    # Simulate the model grades, exercising real publication, archive validation and UI reads.
    answer = ANSWER | {
        "verdict": "FAIL", "claim_kind": "weakness",
        "rationale": "The sample lacks a content-type protection header.",
        "citations": [{"handle": "E1", "field": "/response/headers", "quote": ""}],
    }
    sent = transport(monkeypatch, lambda request: response(body(json.dumps(answer))))
    judge_file = provider(tmp_path, monkeypatch, key=None)
    monkeypatch.delenv("TEST_JUDGE_KEY", raising=False)
    monkeypatch.setenv("HARNESS_CAPTURE_MODEL_EXCHANGES", "0")
    limits = {stop: 1} if stop in {"max_rounds", "max_total_intents"} else {}
    config = experiment(
        tmp_path, target, provider_file=judge_file.name, budgets=BASE["budgets"] | limits,
        **({"judge_provider_file": judge_file.name} if enabled else {}),
    )
    real_harness = ui_jobs.Harness
    worker_finished, resume_planner = Event(), Event()

    def scripted(config, *, model, **kwargs):
        header = {
            "check": "security_headers", "title": "Content type protection",
            "rationale": "Review the captured response for X-Content-Type-Options.",
        }
        worker = ReviewRun(f"http://{target}", abort_round=abort_round, finding=header)
        if stop == "cancelled":
            complete = worker.complete

            def wait_for_cancellation(messages, tools):
                if worker.worker_step == 3:
                    worker_finished.set()
                    assert resume_planner.wait(10)
                return complete(messages, tools)

            monkeypatch.setattr(worker, "complete", wait_for_cancellation)
        return real_harness(config, model=worker, **kwargs)

    monkeypatch.setattr(ui_jobs, "Harness", scripted)
    service = ui_jobs.UiJobService(experiments_dir=tmp_path, out_dir=tmp_path / "out")
    try:
        http_status, started = service.start_job(
            "owner", config.stem, "req-judge-0000001", api_key=KEY,
        )
        assert http_status == 201
        run_id = started["run_id"]
        if stop == "cancelled":
            assert worker_finished.wait(10)
            service.cancel_run("owner", run_id)
            resume_planner.set()
        snapshot = service.wait_run(run_id)
        assert (snapshot.status.value, snapshot.stop_reason.value) == (status, stop)
        archive = RunDB(tmp_path / "out" / run_id / "run.sqlite3")
        report = json.loads(archive.report(run_id, "json"))
        settlement = report["settlement"]
        assert (settlement["status"], settlement["stop_reason"]) == (status, stop)
        if status in {"failed", "cancelled"}:
            assert snapshot.objective_outcome.value == settlement["objective_outcome"] == status
        if stop == "cancelled":
            worker_summary, = report["state"]["summaries"]
            assert worker_summary["transaction_ids"] == ["h0"]
        summary = service.get_judge_summary("owner", run_id)
        assert len(sent) == calls
        if calls:
            assert summary["status"] == "available"
            assert summary["verdicts"]["FAIL"] == 1
            assert summary["items"][0]["check"] == "security_headers"
            markdown = (archive.path.parent / "report.md").read_bytes()
            initial = archive.report(run_id, "markdown")
            assert markdown.startswith(initial)
            assert b"| `FAIL` | `llm_assessed` |" in markdown[len(initial):]
        else:
            assert summary["status"] == "absent"
            assert not (archive.path.parent / "judge").exists()
    finally:
        resume_planner.set()
        service.close()


@pytest.mark.parametrize(("abort_round", "limits", "stop", "expected_calls"), [
    (1, {}, "planner_aborted", 0),
    (2, {}, "planner_aborted", 1),
    (None, {}, "planner_completed", 1),
    (None, {"max_rounds": 1}, "max_rounds", 1),
    (None, {"max_total_intents": 1}, "max_total_intents", 1),
])
def test_run_plan_judge_at_terminal_boundaries(
    tmp_path, target, monkeypatch, abort_round, limits, stop, expected_calls,
):
    sent = transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    config = experiment(tmp_path, target, budgets=BASE["budgets"] | limits)
    result = run_experiment(
        load_experiment(config), model=ReviewRun(f"http://{target}", abort_round=abort_round),
        out_dir=tmp_path / "out", capture_model_exchanges=False,
        judge_provider_file=provider(tmp_path, monkeypatch),
    )
    assert result.stop_reason == result.settlement["stop_reason"] == stop
    assert result.status == ("failed" if abort_round else "completed")
    assert len(sent) == expected_calls
    assert (result.run_dir / "judge").exists() == bool(expected_calls)
    if abort_round:
        assert result.objective_outcome.value == "failed" and result.exit_code == 1


def test_run_plan_cancellation_after_worker_evidence_skips_judge(tmp_path, target, monkeypatch):
    model = ReviewRun(f"http://{target}")
    lifecycle = exp._run_lifecycle

    def cancel_at_next_planner_call(manager, spec, run_id, *args):
        complete = model.complete

        def complete_or_cancel(messages, tools):
            if model.worker_step == 3:  # The worker already returned its final summary.
                manager.cancel_run(run_id, reason="operator cancelled")
            return complete(messages, tools)

        monkeypatch.setattr(model, "complete", complete_or_cancel)
        return lifecycle(manager, spec, run_id, *args)

    monkeypatch.setattr(exp, "_run_lifecycle", cancel_at_next_planner_call)
    monkeypatch.setattr(
        judge_post_run, "run_post_commit_judge", lambda *args: pytest.fail("judge ran"),
    )
    result = run_experiment(
        load_experiment(experiment(tmp_path, target)), model=model, out_dir=tmp_path / "out",
        capture_model_exchanges=False, judge_provider_file=provider(tmp_path, monkeypatch),
    )
    assert (result.status, result.stop_reason, result.exit_code) == ("cancelled", "cancelled", 130)
    archived = json.loads(RunDB(result.run_dir / "run.sqlite3").report(result.run_id, "json"))
    summary, = archived["state"]["summaries"]
    assert summary["transaction_ids"] == ["h0"] and summary["findings"][0]["verdict"] == "REVIEW"
    assert not (result.run_dir / "judge").exists()


def test_run_plan_report_failure_after_worker_evidence_skips_judge(tmp_path, target, monkeypatch):
    transactions = []

    def fail_report(result, *args, **kwargs):
        transactions.extend(result.state.summaries[0].transaction_ids)
        raise OSError("report publication failed")

    monkeypatch.setattr(app, "_write_engine_reports", fail_report)
    monkeypatch.setattr(
        judge_post_run, "run_post_commit_judge", lambda *args: pytest.fail("judge ran"),
    )
    result = run(tmp_path, target, judge_provider_file=provider(tmp_path, monkeypatch))
    assert transactions == ["h0"]
    assert (result.status, result.stop_reason) == ("failed", "planner_aborted")
    assert not (result.run_dir / "judge").exists()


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
    # judge_assessment.md opens with the verdict counts and a table; the hostile rationale
    # stays one inert cell there, so the only headings are the ones the renderer writes.
    detached = (judge_dir / "judge_assessment.md").read_text()
    head = detached[: detached.index("\n## Source\n")]
    assert (
        "- **Judge 판정 요약:** FAIL 0건 · REVIEW 0건 · PASS 1건 (적격 1건 · 상한 제외 0건)\n"
        in head
    )
    assert "| `PASS` | `low` | `JUDGE_ASSESSED` | " in head
    assert [line for line in detached.splitlines() if line.startswith("#")] == JUDGE_MD_HEADINGS
    assert "<b>" not in head and KEY not in detached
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

    # ENH-07: an answer the strict parser rejects gets exactly one format-repair retry.
    assert len(sent) == (2 if reason == "JUDGE_INVALID_FORMAT" else 1)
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


FALLBACK_KEY = "fb-judge-" + "5f1c0d9e7a3b4c2d8e6f"


class _DeniedEchoingFallbackKey(_Denied):
    def do_GET(self):
        text = f"denied {FALLBACK_KEY}".encode()
        self.send_response(403)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)


def test_fallback_judge_key_is_masked_in_the_evidence_sent_and_the_published_assessment(
    tmp_path, monkeypatch
):
    # ENH-11 review P1: only the primary judge key was declared to the projection and the
    # published-assessment redactor. Here the archived target response carries the fallback
    # provider's key, the primary answers 500 so the fallback serves the item, and the
    # fallback's answer echoes its own key back in the rationale.
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DeniedEchoingFallbackKey)
    Thread(target=server.serve_forever, daemon=True).start()
    echoing = f"127.0.0.1:{server.server_address[1]}"
    sent = {}

    def reply(request):
        sent.setdefault(request.url.host, []).append(request.content.decode())
        if request.url.host == "judge.invalid":
            return httpx2.Response(500, json={"error": {"message": "overloaded"}})
        return response(body(json.dumps(ANSWER | {"rationale": f"echo {FALLBACK_KEY}"})))

    transport(monkeypatch, reply)
    primary = provider(tmp_path, monkeypatch)
    document = json.loads(primary.read_text(encoding="utf-8"))
    document["fallback_provider_files"] = ["judge-fallback.json"]
    primary.write_text(json.dumps(document), encoding="utf-8")
    (tmp_path / "judge-fallback.json").write_text(
        json.dumps(
            {
                "schema_version": "provider-1",
                "base_url": "https://judge-fallback.invalid/v1",
                "model": "judge-fallback",
                "api_key_env": "TEST_JUDGE_FALLBACK_KEY",
                "max_retries": 0,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("TEST_JUDGE_FALLBACK_KEY", FALLBACK_KEY)
    try:
        result = run(tmp_path, echoing, judge_provider_file=primary)
    finally:
        server.shutdown()
        server.server_close()

    # The run itself archived the raw response, so the key is in the evidence the judge read.
    assert FALLBACK_KEY.encode() in (result.run_dir / "run.sqlite3").read_bytes()
    # The primary failed and the fallback served; neither request carried the fallback key,
    # while the evidence itself (masked) did reach the model.
    assert [len(sent.get(host, [])) for host in ("judge.invalid", "judge-fallback.invalid")] == [
        1, 1,
    ]
    for requests in sent.values():
        (request,) = requests
        assert FALLBACK_KEY not in request
        assert "denied [masked]" in request
    # The published assessment (JSON, Markdown, private exchanges) and the Layer 3 section
    # appended to report.md stay clean. (The run's own archived report quotes the raw
    # response: the run never knew this judge key, and the judge does not rewrite it.)
    (assessment,) = json.loads(Path(result.reports["judge_json"]).read_bytes())["assessments"]
    # The fallback's answer was parsed (masked evidence keeps the grade below llm_assessed).
    assert assessment["proposed_verdict"] == "PASS"
    assert assessment["rationale"] == "echo [masked]"
    published_files = [p for p in (result.run_dir / "judge").rglob("*") if p.is_file()]
    assert published_files
    for path in published_files:
        assert FALLBACK_KEY.encode() not in path.read_bytes(), path
    assert no_secret(result.run_dir / "judge")
    report = (result.run_dir / "report.md").read_bytes()
    assert report.startswith(published(result))
    section = report[len(published(result)):].decode()
    assert section.startswith("\n---\n\n" + HEADING + "\n")
    assert FALLBACK_KEY not in section and r"echo \[masked\]" in section


PROSE = f"Verdict: PASS because the response said denied. ECHO-{KEY}-MARKER"


def _replies(*answers):
    """Answer the n-th judge request with answers[n] (the last one repeats)."""
    count = []

    def reply(request):
        count.append(request)
        return response(body(answers[min(len(count), len(answers)) - 1]))

    return reply


def _reminder(request_body):
    text = json.dumps(request_body["input"][-1])
    assert "[host format check]" in text
    return text


def test_invalid_format_gets_one_repair_retry_and_is_assessed(tmp_path, target, monkeypatch):
    sent = transport(monkeypatch, _replies(PROSE, json.dumps(ANSWER)))

    result = run(tmp_path, target, judge_provider_file=provider(tmp_path, monkeypatch))

    assert len(sent) == 2
    # The retry resends the item's own messages plus one fixed reminder; the rejected answer
    # (which here even carries a secret) is never echoed back.
    assert sent[1]["input"][:-1] == sent[0]["input"]
    reminder = _reminder(sent[1])
    assert "not one raw JSON object" in reminder and "claim_kind" in reminder
    assert "ECHO-" not in json.dumps(sent[1]) and KEY not in json.dumps(sent)
    document = json.loads(Path(result.reports["judge_json"]).read_bytes())
    (assessment,) = document["assessments"]
    assert (assessment["verdict"], assessment["reason_code"], assessment["assurance_tier"]) == (
        "PASS", "JUDGE_ASSESSED", "llm_assessed",
    )
    assert assessment["exchange_call_id"] is not None
    assert document["summary"]["model_calls"] == 1
    # Both logical calls are audited: the rejected answer and the graded retry.
    assert exchanges(result.run_dir) == [
        ("judge", 0, "JUDGE_INVALID_FORMAT", "REVIEW"),
        ("judge", 0, "JUDGE_ASSESSED", "PASS"),
    ]
    section = (result.run_dir / "report.md").read_bytes()[len(published(result)):].decode()
    assert "| `PASS` | `llm_assessed` | `JUDGE_ASSESSED` |" in section
    assert no_secret(result.run_dir)


def test_invalid_format_twice_falls_back_to_review_without_a_third_request(
    tmp_path, target, monkeypatch
):
    oversized = json.dumps(ANSWER | {"rationale": "x" * 9000})  # over the 8192-byte answer cap
    sent = transport(monkeypatch, _replies(oversized, PROSE, json.dumps(ANSWER)))

    result = run(tmp_path, target, judge_provider_file=provider(tmp_path, monkeypatch))

    assert len(sent) == 2  # a valid third answer would have been available: never asked
    assert "exceeds 8192 UTF-8 bytes" in _reminder(sent[1])
    (assessment,) = json.loads(Path(result.reports["judge_json"]).read_bytes())["assessments"]
    assert (assessment["verdict"], assessment["reason_code"], assessment["assurance_tier"]) == (
        "REVIEW", "JUDGE_INVALID_FORMAT", "unassessed",
    )
    assert exchanges(result.run_dir) == [("judge", 0, "JUDGE_INVALID_FORMAT", "REVIEW")] * 2
    assert no_secret(result.run_dir)


class _Answers:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def complete_phase(self, phase, messages, tools):
        self.calls.append(messages)
        return self.responses.pop(0)


def _judge_packet():
    from tests.test_judge import candidate, packet

    return packet(candidate())


def _bound(*responses):
    first, retry, bound = _Answers(*responses[:1]), _Answers(*responses[1:]), []

    def bind_retry(call_id):
        bound.append(call_id)
        return retry

    return first, retry, bound, bind_retry


def _answer(text, finish=FinishReason.STOP, calls=()):
    return ModelResponse(Message("assistant", text, tool_calls=calls), finish)


@pytest.mark.parametrize(
    "first",
    [
        _answer(json.dumps(ANSWER)),  # valid: graded as it is
        _answer("", FinishReason.REFUSAL),  # a refusal is not a format failure
        _answer("", FinishReason.TOOL_CALLS, (ToolCall("t", "x", {}),)),
        _answer("", FinishReason.TOOL_CALLS),  # graded JUDGE_TOOL_CALL_REJECTED, not a format
    ],
)
def test_format_retry_only_follows_a_schema_failure(first):
    _first, retry, bound, bind_retry = _bound(first, _answer(json.dumps(ANSWER)))
    model = judge_cli._FormatRetryModel(_first, bind_retry, _judge_packet())

    assert model.complete_phase("judge", [Message("user", "u")], []) is first
    assert bound == [] and retry.calls == [] and model.retry_call_id is None


@pytest.mark.parametrize(
    ("first", "problem"),
    [
        (_answer("{}"), "exactly the required keys"),
        (_answer(json.dumps(ANSWER | {"claim_kind": "proven"})), "claim_kind is not"),
        (_answer('{"verdict"', FinishReason.LENGTH), "cut off at the output limit"),
        # evaluate_judge_packet grades these JUDGE_INVALID_FORMAT too (review of ecb7860).
        (_answer(json.dumps(ANSWER), FinishReason.OTHER), "did not end normally"),
        (ModelResponse(Message("user", json.dumps(ANSWER)), FinishReason.STOP),
         "did not end normally"),
    ],
)
def test_format_retry_is_bounded_to_one_attempt(first, problem):
    second = _answer("still not json")
    _first, retry, bound, bind_retry = _bound(first, second)
    model = judge_cli._FormatRetryModel(_first, bind_retry, _judge_packet())

    assert model.complete_phase("judge", [Message("user", "u")], []) is second
    assert bound == [model.retry_call_id] and len(retry.calls) == 1
    # The reminder states the problem; the second (still invalid) answer is returned for
    # grading as it is, with no further request.
    assert problem in retry.calls[0][-1].content


def test_format_retry_never_starts_after_the_item_window_closed():
    from base_harness.deadline import Deadline, deadline_scope

    invalid = _answer("{}")
    _first, retry, bound, bind_retry = _bound(invalid, _answer(json.dumps(ANSWER)))
    closed = judge_cli._FormatRetryModel(_first, bind_retry, _judge_packet())
    closed.close()
    assert closed.complete_phase("judge", [], []) is invalid and bound == []

    _first, retry, bound, bind_retry = _bound(invalid, _answer(json.dumps(ANSWER)))
    expired = judge_cli._FormatRetryModel(_first, bind_retry, _judge_packet())
    with deadline_scope(Deadline(0.0, label="judge")):
        assert expired.complete_phase("judge", [], []) is invalid
    assert bound == [] and retry.calls == []


@pytest.mark.parametrize(
    "first",
    [
        _answer(json.dumps(ANSWER)),
        _answer("", FinishReason.REFUSAL),
        _answer("", FinishReason.TOOL_CALLS, (ToolCall("t", "x", {}),)),
        _answer("", FinishReason.TOOL_CALLS),
        _answer(json.dumps(ANSWER), FinishReason.OTHER),
        _answer("x", FinishReason.OTHER),
        _answer('{"verdict"', FinishReason.LENGTH),
        ModelResponse(Message("user", json.dumps(ANSWER)), FinishReason.STOP),
        _answer(PROSE),
        _answer("{}"),
        _answer(json.dumps(ANSWER | {"claim_kind": "proven"})),
    ],
    ids=["valid", "refusal", "tool-call", "tool-finish", "other-json", "other-text", "length",
         "user-role", "prose", "empty-object", "bad-claim-kind"],
)
def test_format_retry_eligibility_matches_the_invalid_format_grade(first):
    # The retry follows exactly the answers evaluate_judge_packet grades JUDGE_INVALID_FORMAT.
    # On ecb7860 an OTHER finish (or a non-assistant answer) was graded so but never retried.
    packet = _judge_packet()
    graded = judge.evaluate_judge_packet(packet, _Answers(first), model_id="m").reason_code
    assert (judge_cli._format_problem(first, packet) is not None) is (
        graded == "JUDGE_INVALID_FORMAT"
    )


class _Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def test_format_retry_rechecks_the_deadline_right_before_it_is_sent():
    # The item deadline passes while the retry is being prepared (after the first answer was
    # judged retryable). On ecb7860 the deadline was checked only before that, so the retry
    # was still sent after the item window ended.
    from base_harness.deadline import Deadline, deadline_scope

    clock = _Clock()
    invalid = _answer("{}")
    _first, retry, bound, bind_retry = _bound(invalid, _answer(json.dumps(ANSWER)))

    def slow_bind(call_id):
        clock.now = 200.0  # past the deadline below
        return bind_retry(call_id)

    model = judge_cli._FormatRetryModel(_first, slow_bind, _judge_packet())
    with deadline_scope(Deadline(150.0, clock=clock, label="judge")):
        assert model.complete_phase("judge", [], []) is invalid
    assert retry.calls == [] and model.retry_call_id is None


def test_close_while_the_retry_is_prepared_stops_it_cleanly():
    # close() (the item's window ending) lands after the first answer was judged retryable
    # but before the retry is sent. On ecb7860 close() had to wait for the retry client to be
    # bound and the retry was then sent anyway.
    invalid = _answer("{}")
    _first, retry, bound, bind_retry = _bound(invalid, _answer(json.dumps(ANSWER)))
    closer = []

    def bind_while_closing(call_id):
        thread = Thread(target=model.close)
        thread.start()
        thread.join(timeout=1.0)
        closer.append(thread.is_alive())
        return bind_retry(call_id)

    model = judge_cli._FormatRetryModel(_first, bind_while_closing, _judge_packet())
    assert model.complete_phase("judge", [], []) is invalid
    assert closer == [False]  # close() never waits on the retry
    assert retry.calls == [] and model.retry_call_id is None
    # Once closed, the item's outcome stays on the first call: no retry ID to finish.
    model.close()
    assert model.retry_call_id is None


class _Provider:
    """A retry client that, like the real provider clients, clips its request to the ambient
    deadline right before it sends (effective_timeout raises DeadlineExceeded when none is left)."""

    def __init__(self, answer):
        self.answer = answer
        self.invoked = []
        self.sent = []

    def complete_phase(self, phase, messages, tools):
        from base_harness.deadline import effective_timeout

        self.invoked.append(messages)
        effective_timeout(30.0)
        self.sent.append(messages)
        return self.answer


class _GapLock:
    """The model's lock, running `gap` once right after the lock is released with a retry
    admitted: the moment between the admission and the retry call."""

    def __init__(self, model, gap):
        self._inner, self._model, self._gap, self.fired = Lock(), model, gap, False

    def __enter__(self):
        self._inner.acquire()
        return self

    def __exit__(self, *exc):
        self._inner.release()
        if self._model.retry_call_id is not None and not self.fired:
            self.fired = True
            self._gap()


@pytest.mark.parametrize("gap", ["none", "close", "deadline"])
def test_no_retry_is_sent_when_close_or_the_deadline_lands_right_before_dispatch(gap):
    # Review of a14e0a4: after the last check under the lock the retry was invoked
    # unconditionally, so a close() (or the item deadline) landing in between still sent it:
    # with close() the request went out after close() had returned, with the deadline the
    # retry was invoked and failed instead of the first answer being graded.
    from base_harness.deadline import Deadline, deadline_scope

    clock = _Clock()
    invalid, good = _answer("{}"), _answer(json.dumps(ANSWER))
    retry = _Provider(good)
    model = judge_cli._FormatRetryModel(_Answers(invalid), lambda call_id: retry, _judge_packet())
    closer = []

    def close_from_another_thread():
        thread = Thread(target=model.close)
        thread.start()
        thread.join(timeout=1.0)
        closer.append(thread.is_alive())

    def past_deadline():
        clock.now = 200.0

    model._lock = _GapLock(model, {
        "none": lambda: None, "close": close_from_another_thread, "deadline": past_deadline,
    }[gap])
    with deadline_scope(Deadline(150.0, clock=clock, label="judge")):
        result = model.complete_phase("judge", [Message("user", "u")], [])

    assert model._lock.fired
    if gap == "none":  # the paired positive case: the retry is sent once and graded
        assert result is good and len(retry.sent) == 1 and model.retry_call_id is not None
        return
    assert result is invalid and retry.sent == []
    if gap == "close":
        assert closer == [False]  # close() still never waits on the retry
        model.close()
    else:
        assert model.retry_call_id is None  # never sent: the first call keeps the outcome


def test_item_timeout_during_the_first_answer_never_starts_a_retry():
    # evaluate_judge_packet gives up on the item while the first answer is still running; the
    # caller closes the model, then the late (invalid) first answer arrives.
    release = Event()
    finished = Event()

    class _Late:
        def complete_phase(self, phase, messages, tools):
            release.wait(5)
            return _answer("{}")

    _unused, retry, bound, bind_retry = _bound(_answer("{}"), _answer(json.dumps(ANSWER)))
    model = judge_cli._FormatRetryModel(_Late(), bind_retry, _judge_packet())
    original = model.complete_phase

    def tracked(phase, messages, tools):
        try:
            return original(phase, messages, tools)
        finally:
            finished.set()

    model.complete_phase = tracked
    graded = judge.evaluate_judge_packet(_judge_packet(), model, model_id="m", timeout_s=0.2)
    model.close()
    release.set()
    assert finished.wait(5)
    assert graded.reason_code == "JUDGE_UNAVAILABLE"
    assert bound == [] and retry.calls == [] and model.retry_call_id is None


# --- Review of 0fa27e6 (Astra 6.2): fails on 0fa27e6 and passes after. ---


@pytest.mark.parametrize("gap", ["none", "close", "deadline"])
def test_no_retry_reaches_the_transport_when_close_or_the_deadline_lands_after_the_preflight(
    tmp_path, gap
):
    # The real OpenAI Responses client checks the ambient deadline (effective_timeout) while it
    # builds the request options, and only then hands the request to the SDK. On 0fa27e6
    # nothing was checked after that preflight, so a close() (or the item deadline) landing
    # between it and the SDK call still sent the retry, with close() already returned.
    from test_private_model_exchanges import model as provider_client

    from base_harness.deadline import Deadline, deadline_scope
    from base_harness.model.exchanges import ExchangeCapture

    sent = []

    def handler(request):
        sent.append(json.loads(request.content))
        return response(body(json.dumps(ANSWER)))

    clock = _Clock()
    invalid = _answer("{}")
    retry = provider_client(handler)  # a capture transport over an in-process MockTransport
    (tmp_path / "judge").mkdir(mode=0o700)
    capture = ExchangeCapture(tmp_path / "judge")
    capture.prepare()
    # Bound as run() binds it: the audited model forwards the client's send observer.
    model = judge_cli._FormatRetryModel(
        _Answers(invalid),
        lambda call_id: ExchangeCapture.bind(retry, capture, logical_call_id=call_id),
        _judge_packet(),
    )
    preflight, fired, closer = retry._request_options, [], []

    def close_from_another_thread():
        thread = Thread(target=model.close)
        thread.start()
        thread.join(timeout=1.0)
        closer.append(thread.is_alive())

    def past_deadline():
        clock.now = 200.0

    gaps = {"none": lambda: None, "close": close_from_another_thread, "deadline": past_deadline}

    def preflight_then_gap(payload):
        options = preflight(payload)  # effective_timeout passed: time was left
        if not fired:
            fired.append(gap)
            gaps[gap]()
        return options

    retry._request_options = preflight_then_gap
    try:
        with deadline_scope(Deadline(150.0, clock=clock, label="judge")):
            result = model.complete_phase("judge", [Message("user", "u")], [])
    finally:
        retry._client.close()

    assert fired == [gap]
    if gap == "none":  # the paired positive case: the retry is sent once and graded
        assert len(sent) == 1 and json.loads(result.message.content) == ANSWER
        assert model.retry_call_id is not None and not capture.failed
        return
    assert sent == []  # nothing reached the transport
    assert result is invalid and not capture.failed  # the first answer keeps the outcome
    if gap == "close":
        assert closer == [False]  # close() never waits on the retry
        model.close()
    else:
        assert model.retry_call_id is None


# --- Review of 916f5de (Astra 6.2): fails on 916f5de and passes after. ---


@pytest.mark.parametrize("gap", ["none", "close", "deadline", "close-in-transport"])
def test_no_retry_reaches_the_transport_when_close_or_the_deadline_lands_at_the_handoff(
    tmp_path, gap
):
    # On 916f5de the send observer admitted the retry under the lock in OpenAICompatClient._send,
    # before the SDK built the request, and released the lock there. A close() or the item
    # deadline landing after that, at the capture check in ExchangeHTTPClient._send_single_request
    # (the last statement before the HTTP transport handoff), still handed the retry to the
    # transport, with close() already returned.
    from test_private_model_exchanges import model as provider_client

    from base_harness.deadline import Deadline, deadline_scope
    from base_harness.model.exchanges import ExchangeCapture

    sent, closers = [], []

    def close_from_another_thread():
        thread = Thread(target=model.close)
        thread.start()
        thread.join(timeout=0.2)
        closers.append((thread, thread.is_alive()))

    def handler(request):
        sent.append(json.loads(request.content))  # the request reached the transport
        if gap == "close-in-transport":
            close_from_another_thread()
        return response(body(json.dumps(ANSWER)))

    clock = _Clock()
    invalid = _answer("{}")
    retry = provider_client(handler)  # a capture transport over an in-process MockTransport
    (tmp_path / "judge").mkdir(mode=0o700)
    capture = ExchangeCapture(tmp_path / "judge")
    capture.prepare()
    model = judge_cli._FormatRetryModel(
        _Answers(invalid),
        lambda call_id: ExchangeCapture.bind(retry, capture, logical_call_id=call_id),
        _judge_packet(),
    )

    def past_deadline():
        clock.now = 200.0

    gaps = {
        "none": lambda: None,
        "close": close_from_another_thread,
        "deadline": past_deadline,
        "close-in-transport": lambda: None,
    }
    check, fired = capture.check, []

    def check_then_gap():
        check()
        caller = sys._getframe(1).f_code
        if (
            caller.co_name == "_send_single_request"
            and caller.co_filename.endswith("openai_compat.py")
            and not fired
        ):
            # The request is built and recorded; the next statement hands it to the transport.
            fired.append(gap)
            gaps[gap]()

    capture.check = check_then_gap
    try:
        with deadline_scope(Deadline(150.0, clock=clock, label="judge")):
            result = model.complete_phase("judge", [Message("user", "u")], [])
    finally:
        retry._client.close()
    for thread, _alive in closers:
        thread.join(timeout=5.0)
        assert not thread.is_alive()

    assert fired == [gap]
    assert not capture.failed
    if gap in {"none", "close-in-transport"}:
        # Paired positive cases: a retry handed over before close() is sent once and graded.
        assert len(sent) == 1 and json.loads(result.message.content) == ANSWER
        assert model.retry_call_id is not None
        if gap == "close-in-transport":
            # close() landed while the request was in the transport: it waited for that send
            # instead of returning while it was still being handed over.
            assert [alive for _thread, alive in closers] == [True]
            model.close()
            assert len(sent) == 1
        return
    assert sent == []  # nothing reached the transport
    assert result is invalid  # the first answer keeps the outcome
    retry_id = model.retry_call_id
    if gap == "close":
        # close() was called while the send was in flight: it returned only after the send was
        # refused at its handoff, and the outcome stays fixed once it has returned.
        assert [alive for _thread, alive in closers] == [True]
        model.close()
        assert model.retry_call_id == retry_id is not None
    else:
        assert retry_id is None
    # The refused request was recorded before its handoff and never answered.
    with closing(sqlite3.connect(f"file:{capture._path}?mode=ro", uri=True)) as db:
        states = db.execute(
            "SELECT response_state FROM attempts WHERE phase='judge' ORDER BY seq"
        ).fetchall()
    assert states == [("not_received",)]


# --- Review of 1622b5c (Astra): fails on 1622b5c and passes after. ---


class _Uncaptured:
    """A retry client bound without an exchange capture: the provider client itself, so the
    HTTP send wrapper runs its no-capture path (no active logical call)."""

    def __init__(self, client):
        self._client = client

    def observe_sends(self, on_send):
        return self._client.observe_sends(on_send)

    def complete_phase(self, phase, messages, tools):
        return self._client.complete(messages, tools)


@pytest.mark.parametrize("captured", [True, False], ids=["capture", "no-capture"])
@pytest.mark.parametrize("gap", ["none", "close", "deadline"])
def test_no_retry_reaches_the_transport_when_close_or_the_deadline_lands_in_transport_selection(
    tmp_path, monkeypatch, gap, captured
):
    # On 1622b5c the handoff check ran in ExchangeHTTPClient._send_single_request before
    # httpx selected the transport (_transport_for_url). A close() from another thread or the
    # item deadline landing during that selection still handed the retry to the transport, in
    # both the capture and the no-capture path.
    from test_private_model_exchanges import model as provider_client

    from base_harness.deadline import Deadline, deadline_scope
    from base_harness.model.exchanges import ExchangeCapture

    sent, closers, fired = [], [], []

    def handler(request):
        sent.append(json.loads(request.content))  # the request reached the transport
        return response(body(json.dumps(ANSWER)))

    clock = _Clock()
    invalid = _answer("{}")
    retry = provider_client(handler)  # an ExchangeHTTPClient over an in-process MockTransport
    (tmp_path / "judge").mkdir(mode=0o700)
    capture = ExchangeCapture(tmp_path / "judge")
    capture.prepare()
    model = judge_cli._FormatRetryModel(
        _Answers(invalid),
        (lambda call_id: ExchangeCapture.bind(retry, capture, logical_call_id=call_id))
        if captured
        else (lambda call_id: _Uncaptured(retry)),
        _judge_packet(),
    )

    def close_from_another_thread():
        thread = Thread(target=model.close)
        thread.start()
        thread.join(timeout=0.2)
        closers.append((thread, thread.is_alive()))

    def past_deadline():
        clock.now = 200.0

    gaps = {"none": lambda: None, "close": close_from_another_thread, "deadline": past_deadline}
    select = httpx2.Client._transport_for_url

    def select_then_gap(client, url):
        selected = select(client, url)
        if not fired:
            fired.append(gap)  # the request is built (and recorded); its transport is chosen
            gaps[gap]()
        return selected

    monkeypatch.setattr(httpx2.Client, "_transport_for_url", select_then_gap)
    try:
        with deadline_scope(Deadline(150.0, clock=clock, label="judge")):
            result = model.complete_phase("judge", [Message("user", "u")], [])
    finally:
        retry._client.close()
    for thread, _alive in closers:
        thread.join(timeout=5.0)
        assert not thread.is_alive()

    assert fired == [gap]
    assert not capture.failed
    if gap == "none":  # the paired positive case: the retry is sent once and graded
        assert len(sent) == 1 and json.loads(result.message.content) == ANSWER
        assert model.retry_call_id is not None
        return
    assert sent == []  # nothing reached MockTransport
    assert result is invalid  # the first answer keeps the outcome
    if gap == "close":
        # close() was called while the send was in flight and waited for its refusal.
        assert [alive for _thread, alive in closers] == [True]
    else:
        assert model.retry_call_id is None
    with closing(sqlite3.connect(f"file:{capture._path}?mode=ro", uri=True)) as db:
        states = db.execute(
            "SELECT response_state FROM attempts WHERE phase='judge' ORDER BY seq"
        ).fetchall()
    # Captured: the refused request was recorded before its handoff and never answered.
    # Uncaptured: nothing is recorded at all.
    assert states == ([("not_received",)] if captured else [])


def test_external_close_never_waits_past_the_item_deadline_for_a_held_transport(tmp_path):
    # On 1622b5c an external close() waited without a bound for a retry send in flight, so a
    # transport that held the request kept close() (and the judge loop) past the item deadline.
    import time

    from test_private_model_exchanges import model as provider_client

    from base_harness.deadline import Deadline, deadline_scope
    from base_harness.model.exchanges import ExchangeCapture

    entered, release, sent = Event(), Event(), []

    def handler(request):
        sent.append(json.loads(request.content))
        entered.set()
        release.wait(10.0)  # the transport holds the handed-over request
        return response(body(json.dumps(ANSWER)))

    retry = provider_client(handler)
    (tmp_path / "judge").mkdir(mode=0o700)
    capture = ExchangeCapture(tmp_path / "judge")
    capture.prepare()
    model = judge_cli._FormatRetryModel(
        _Answers(_answer("{}")),
        lambda call_id: ExchangeCapture.bind(retry, capture, logical_call_id=call_id),
        _judge_packet(),
    )
    item = Deadline.after(1.0, label="judge")
    results = []

    def judge_item():
        with deadline_scope(item):
            try:
                results.append(model.complete_phase("judge", [Message("user", "u")], []))
            except Exception as exc:  # noqa: BLE001 - recorded for the assertion below
                results.append(exc)

    worker = Thread(target=judge_item)
    worker.start()
    try:
        assert entered.wait(5.0)  # the retry was handed over and is held in the transport
        closer = Thread(target=model.close)
        started = time.monotonic()
        closer.start()
        closer.join(timeout=item.remaining() + 1.0)
        closed_after = time.monotonic() - started
        assert not closer.is_alive()  # close() returned by the item deadline ...
        assert not release.is_set() and results == []  # ... while the transport still held it
        assert closed_after < 2.0
        # No retry is admitted once close() has been called.
        with pytest.raises(judge_cli._RetryNotSent):
            model._admit_send()
    finally:
        release.set()
        worker.join(timeout=5.0)
        retry._client.close()
    assert not worker.is_alive()
    assert len(sent) == 1  # the one retry handed over inside its window, never another


@pytest.mark.parametrize("shared_sdk", [False, True], ids=["own-sdk-client", "shared-sdk-client"])
@pytest.mark.parametrize("nested_gate", [False, True])
def test_a_separate_nested_client_never_runs_the_outer_clients_handoff_check(
    shared_sdk, nested_gate
):
    # On 1622b5c the handoff check lived in a context variable every ExchangeHTTPClient read, so
    # a separate OpenAICompatClient sending inside the outer client's send (here: from the
    # outer request's transport) ran the outer client's check, and was refused by it.
    from contextlib import contextmanager

    from test_private_model_exchanges import model as provider_client

    from base_harness.model.openai_compat import OpenAICompatClient

    sent, checks = [], []

    def handler(request):
        sent.append(json.loads(request.content)["input"][-1]["content"])
        if len(sent) == 1:  # the outer request: a separate client sends from inside it
            if nested_gate:
                with nested.observe_sends(lambda: gate("nested")):
                    nested.complete([Message("user", "nested")], [])
            else:
                nested.complete([Message("user", "nested")], [])
        return response(body(json.dumps(ANSWER)))

    @contextmanager
    def gate(name):
        def check():
            checks.append(name)
            if name == "outer" and checks.count("outer") > 1:
                raise judge_cli._RetryNotSent("the outer send was already handed over")

        yield check

    outer = provider_client(handler)
    nested = (
        OpenAICompatClient(outer.model_config, client=outer._client, sleep=lambda _: None)
        if shared_sdk
        else provider_client(handler)
    )
    try:
        with outer.observe_sends(lambda: gate("outer")):
            answer = outer.complete([Message("user", "outer")], [])
    finally:
        outer._client.close()
        nested._client.close()

    assert json.loads(answer.message.content) == ANSWER
    assert len(sent) == 2  # the nested request was sent, not refused by the outer check
    # The outer check ran once, for the outer request (paired positive); the nested request
    # ran only its own client's check, when it had one.
    assert checks == (["outer", "nested"] if nested_gate else ["outer"])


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


# ------------------------------------------------------------------ staging and publication


def _finished(tmp_path, target, monkeypatch):
    """A finished run without a judge, the judge provider, and the judge request log."""
    sent = transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    judge_file = provider(tmp_path, monkeypatch)
    return run(tmp_path, target), judge_file, sent


def _tree(root):
    return sorted(
        (str(p.relative_to(root)), p.read_bytes() if p.is_file() else None)
        for p in root.rglob("*")
    )


def _after_judge(monkeypatch, action):
    """Run action(staged output dir, args) once the real judge has written its output."""
    judge, staged = judge_cli.run, []

    def hooked(args):
        out = judge(args)
        staged.append(out)
        action(out, args)
        return out

    monkeypatch.setattr(judge_cli, "run", hooked)
    return staged


def test_staging_is_outside_the_run_and_removed(tmp_path, target, monkeypatch):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    before = _tree(result.run_dir)
    seen = []

    def observe(out, args):
        # While the judge output exists, the run directory and its parent are unchanged.
        seen.append((_tree(args.run_dir), leftovers(tmp_path, result)))
        assert not out.is_relative_to(tmp_path / "out")
        assert stat.S_IMODE(out.parent.stat().st_mode) == 0o700

    (staged,) = [_after_judge(monkeypatch, observe)]

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert judged.error is None and seen == [(before, [])]
    assert not staged[0].parent.exists()  # the private staging directory is gone
    added = {name for name, _ in _tree(result.run_dir)} - {name for name, _ in before}
    assert added == {
        "judge", "judge/judge_assessment.json", "judge/judge_assessment.md",
        "judge/private", "judge/private/model_exchanges.sqlite3",
    }
    assert leftovers(tmp_path, result) == []
    judge_dir = result.run_dir / "judge"
    assert stat.S_IMODE(judge_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((judge_dir / "private").stat().st_mode) == 0o700
    assert {stat.S_IMODE(p.stat().st_mode) for p in judge_dir.rglob("*") if p.is_file()} == {
        0o600
    }


def test_published_bytes_are_the_validated_ones_even_if_staging_changes_afterwards(
    tmp_path, target, monkeypatch
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    accepted = {}
    staged = _after_judge(monkeypatch, lambda out, args: accepted.update(_tree(out)))
    render = judge_post_run._section

    def mutate_then_render(document):
        # Validation has read the staged files. Rewrite and swap them before publication.
        (out,) = staged
        (out / "judge_assessment.json").write_text('{"forged": true}', encoding="utf-8")
        (out / "judge_assessment.md").write_text("# forged\n", encoding="utf-8")
        (out / "private" / "model_exchanges.sqlite3").write_bytes(b"forged")
        out.rename(out.with_name("validated"))
        out.mkdir()
        (out / "judge_assessment.json").write_text('{"swapped": true}', encoding="utf-8")
        return render(document)

    monkeypatch.setattr(judge_post_run, "_section", mutate_then_render)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert judged.error is None and len(sent) == 1
    published_files = dict(_tree(result.run_dir / "judge"))
    assert published_files == accepted
    assert json.loads(published_files["judge_assessment.json"])["run_id"] == result.run_id
    assert exchanges(result.run_dir) == [("judge", 0, "JUDGE_ASSESSED", "PASS")]
    assert not staged[0].parent.exists()


def test_substituted_staging_directory_is_not_read_published_or_deleted(
    tmp_path, target, monkeypatch
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    moved = tmp_path / "moved-staging"
    accepted = {}

    def substitute(out, args):
        accepted.update(_tree(out))
        staging = out.parent
        staging.rename(moved)
        (staging / "judge").mkdir(parents=True)
        (staging / "judge" / "judge_assessment.json").write_text('{"forged": true}')
        (staging / "judge" / "judge_assessment.md").write_text("forged")

    staged = _after_judge(monkeypatch, substitute)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    # The pinned directory is the one read and published; the impostor is left as it was.
    assert judged.error is None and dict(_tree(result.run_dir / "judge")) == accepted
    foreign = staged[0].parent
    try:
        assert (foreign / "judge" / "judge_assessment.md").read_text() == "forged"
        assert list(moved.iterdir()) == []  # this call's own directory was emptied by descriptor
    finally:
        for path in sorted(foreign.rglob("*"), reverse=True):
            path.rmdir() if path.is_dir() else path.unlink()
        foreign.rmdir()


@pytest.mark.parametrize(
    "artifact", ["judge_assessment.json", "judge_assessment.md", "private/model_exchanges.sqlite3"]
)
def test_linked_staged_artifact_is_not_read_or_published(tmp_path, target, monkeypatch, artifact):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    forged = tmp_path / "forged"

    def link(out, args):
        (out / artifact).rename(forged)
        (out / artifact).symlink_to(forged)

    staged = _after_judge(monkeypatch, link)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert len(sent) == 1 and (judged.json_path, judged.error) == (None, "OSError")
    assert [p.name for p in (result.run_dir / "judge").rglob("*")] == ["judge_error.json"]
    assert forged.exists() and not staged[0].parent.exists()


def _as_directory(path, outside):
    path.mkdir()
    (path / "kept").write_text("kept", encoding="utf-8")


def _as_empty_directory(path, outside):
    path.mkdir()


def _as_file(path, outside):
    path.write_text("kept", encoding="utf-8")


def _as_symlink(path, outside):
    path.symlink_to(outside, target_is_directory=True)


def _as_dangling_symlink(path, outside):
    path.symlink_to(outside / "missing")


@pytest.mark.parametrize(
    "occupy",
    [_as_directory, _as_empty_directory, _as_file, _as_symlink, _as_dangling_symlink],
)
@pytest.mark.parametrize("outcome", ["accepted", "rejected", "failed"])
def test_existing_judge_entry_is_never_replaced_or_written_into(
    tmp_path, target, monkeypatch, occupy, outcome
):
    """The entry appears while the judge runs, so only the exclusive creation can refuse it."""
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    outside = tmp_path / "outside"
    outside.mkdir()
    destination = result.run_dir / "judge"
    snapshot = []

    def race(out, args):
        if outcome == "rejected":
            (out / "judge_assessment.md").write_text("not the rendering", encoding="utf-8")
        occupy(destination, outside)
        snapshot.append((destination.lstat().st_ino, _tree(result.run_dir), _tree(outside)))
        if outcome == "failed":
            raise RuntimeError("judge failed after writing")

    staged = _after_judge(monkeypatch, race)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    expected = {"accepted": "FileExistsError", "rejected": "ValueError", "failed": "RuntimeError"}
    assert len(sent) == 1 and (judged.json_path, judged.error) == (None, expected[outcome])
    assert "JUDGE_UNAVAILABLE" in judged.section and "| # |" not in judged.section
    assert snapshot == [(destination.lstat().st_ino, _tree(result.run_dir), _tree(outside))]
    assert not staged[0].parent.exists() and leftovers(tmp_path, result) == []

    # With the name free again the same step publishes: the refusal was the occupied name.
    if destination.is_dir() and not destination.is_symlink():
        for path in destination.iterdir():
            path.unlink()
        destination.rmdir()
    else:
        destination.unlink()
    monkeypatch.undo()
    transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    monkeypatch.setenv("TEST_JUDGE_KEY", KEY)
    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)
    assert judged.error is None and judged.json_path.is_file() and judged.markdown_path.is_file()


def test_judge_entry_present_before_the_judge_stops_it_without_a_provider_call(
    tmp_path, target, monkeypatch
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    (result.run_dir / "judge").write_text("kept", encoding="utf-8")
    before = _tree(result.run_dir)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert sent == [] and judged.error == "FileExistsError"
    assert _tree(result.run_dir) == before


def test_symlinked_run_directory_is_not_judged(tmp_path, target, monkeypatch):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    alias = tmp_path / "out" / "alias"
    alias.symlink_to(result.run_dir, target_is_directory=True)
    before = _tree(result.run_dir)

    judged = judge_post_run.run_post_commit_judge(alias, result.run_id, judge_file)

    assert sent == [] and judged.error == "NotADirectoryError"
    assert _tree(result.run_dir) == before


def _other_run(doc):
    return doc | {"run_id": "another-run"}


def _other_revision(doc):
    return doc | {"source_revision": 7}


def _other_digest(doc):
    return doc | {"snapshot_sha256": "0" * 64}


def _unrenderable(doc):
    return {k: v for k, v in doc.items() if k != "summary"}


def _malformed(doc):
    return "not an object"


def _changed_verdict(doc):
    # Still bound to this source, but no longer what judge_assessment.md renders.
    return doc | {"assessments": [doc["assessments"][0] | {"verdict": "FAIL"}]}


@pytest.mark.parametrize(
    "spoil",
    [_other_run, _other_revision, _other_digest, _unrenderable, _malformed, _changed_verdict],
)
def test_rejected_assessment_is_never_exposed_in_the_run_directory(
    tmp_path, target, monkeypatch, spoil
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)

    def rewrite(out, args):
        path = out / "judge_assessment.json"
        path.write_text(json.dumps(spoil(json.loads(path.read_bytes()))), encoding="utf-8")

    staged = _after_judge(monkeypatch, rewrite)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert len(sent) == 1 and judged.json_path is None and judged.markdown_path is None
    assert judged.error in ("ValueError", "KeyError", "TypeError")
    assert "`JUDGE_UNAVAILABLE`" in judged.section and "| # |" not in judged.section
    judge_dir = result.run_dir / "judge"
    assert [p.name for p in judge_dir.rglob("*")] == ["judge_error.json"]
    record = json.loads((judge_dir / "judge_error.json").read_bytes())
    assert (record["status"], record["error"]) == ("JUDGE_UNAVAILABLE", judged.error)
    assert stat.S_IMODE((judge_dir / "judge_error.json").stat().st_mode) == 0o600
    assert stat.S_IMODE(judge_dir.stat().st_mode) == 0o700
    assert not staged[0].parent.exists() and leftovers(tmp_path, result) == []


def test_failed_write_leaves_no_partial_assessment(tmp_path, target, monkeypatch):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    write_new = judge_post_run._write_new

    def fail_on_markdown(dir_fd, name, data):
        if name == "judge_assessment.md":
            raise OSError(28, "No space left on device")
        write_new(dir_fd, name, data)

    monkeypatch.setattr(judge_post_run, "_write_new", fail_on_markdown)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert len(sent) == 1 and (judged.json_path, judged.error) == (None, "OSError")
    assert [p.name for p in (result.run_dir / "judge").rglob("*")] == ["judge_error.json"]


# ------------------------------------------------------------------ atomic publication


def test_setgid_run_directory_still_publishes_completely(tmp_path, target, monkeypatch):
    probe = tmp_path / "probe"
    probe.mkdir()
    probe.chmod(0o2700)
    (probe / "child").mkdir(0o700)
    if not (probe / "child").stat().st_mode & stat.S_ISGID:
        pytest.skip("this filesystem does not pass setgid on to a new directory")
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    result.run_dir.chmod(0o2700)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert judged.error is None and len(sent) == 1
    judge_dir = result.run_dir / "judge"
    assert sorted(str(p.relative_to(judge_dir)) for p in judge_dir.rglob("*")) == [
        "judge_assessment.json", "judge_assessment.md", "private",
        "private/model_exchanges.sqlite3",
    ]
    for directory in (judge_dir, judge_dir / "private"):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o2700  # inherited bit, same access
    assert json.loads(judged.json_path.read_bytes())["run_id"] == result.run_id
    assert _commit_dirs(result) == []


def _commit_dirs(result):
    return sorted(p.name for p in result.run_dir.glob(".judge-commit-*"))


def _identity(root):
    """Every entry under root with its bytes, inode, mode and modification time."""
    return sorted(
        (str(p.relative_to(root)), p.read_bytes() if p.is_file() else None,
         p.lstat().st_ino, p.lstat().st_mode, p.lstat().st_mtime_ns)
        for p in [root, *root.rglob("*")]
    )


COMPLETE = [
    "judge_assessment.json", "judge_assessment.md", "private", "private/model_exchanges.sqlite3",
]


def _names(judge_dir):
    return sorted(str(p.relative_to(judge_dir)) for p in judge_dir.rglob("*"))


def test_overlapping_publisher_never_changes_a_committed_assessment(
    tmp_path, target, monkeypatch
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    judge_dir = result.run_dir / "judge"
    publish, committed, second = judge_post_run._publish, [], []

    def paused_before_the_lock(run_fd, files, exchanges=None):
        if not second:
            # Call 1 has a validated assessment in hand. Call 2 runs to completion first.
            monkeypatch.setattr(judge_post_run, "_publish", publish)
            second.append(
                judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)
            )
            monkeypatch.setattr(judge_post_run, "_publish", paused_before_the_lock)
            committed.append(_identity(judge_dir))
        return publish(run_fd, files, exchanges)

    monkeypatch.setattr(judge_post_run, "_publish", paused_before_the_lock)

    first = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert second[0].error is None and len(sent) == 2
    assert (first.json_path, first.error) == (None, "FileExistsError")
    # Neither call 1's publication nor its error record touched what call 2 committed.
    assert committed == [_identity(judge_dir)] and _names(judge_dir) == COMPLETE
    assert exchanges(result.run_dir) == [("judge", 0, "JUDGE_ASSESSED", "PASS")]
    assert _commit_dirs(result) == []


def test_publisher_arriving_between_the_check_and_the_rename_is_refused_by_the_rename(
    tmp_path, target, monkeypatch
):
    """The entry appears after the locked existence check: only RENAME_NOREPLACE can refuse it."""
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    judge_dir = result.run_dir / "judge"
    rename, committed = judge_post_run._renameat2_noreplace, []

    def other_commits_first(dir_fd, src, dst):
        if not committed:
            judge_dir.mkdir(0o700)
            (judge_dir / "judge_assessment.json").write_text("committed", encoding="utf-8")
            committed.append(_identity(judge_dir))
        return rename(dir_fd, src, dst)

    monkeypatch.setattr(judge_post_run, "_renameat2_noreplace", other_commits_first)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert (judged.json_path, judged.error) == (None, "FileExistsError")
    assert committed == [_identity(judge_dir)] and _commit_dirs(result) == []


def test_second_publisher_fails_closed_while_the_first_holds_the_lock(
    tmp_path, target, monkeypatch
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    rename, second = judge_post_run._renameat2_noreplace, []

    def contend(dir_fd, src, dst):
        if not second:  # call 1 holds the lock and has its commit directory written
            (own,) = _commit_dirs(result)
            before = _identity(result.run_dir / own)
            second.append(
                judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)
            )
            assert _identity(result.run_dir / own) == before and _commit_dirs(result) == [own]
            assert not (result.run_dir / "judge").exists()
        return rename(dir_fd, src, dst)

    monkeypatch.setattr(judge_post_run, "_renameat2_noreplace", contend)

    first = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert (second[0].json_path, second[0].error) == (None, "BlockingIOError")
    assert first.error is None and _names(result.run_dir / "judge") == COMPLETE
    assert _commit_dirs(result) == []
    # The lock is released with the call: a later publisher is refused by the entry, not the lock.
    later = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)
    assert later.error == "FileExistsError"


def test_stop_before_the_rename_leaves_no_judge_directory_and_a_retry_publishes(
    tmp_path, target, monkeypatch
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    rename, seen = judge_post_run._renameat2_noreplace, []

    def stop(dir_fd, src, dst):
        # Everything is written and synced in the commit directory; judge does not exist yet.
        seen.append((_names(result.run_dir / src), (result.run_dir / "judge").exists()))
        raise SystemExit("stopped before the rename")

    monkeypatch.setattr(judge_post_run, "_renameat2_noreplace", stop)
    with pytest.raises(SystemExit):
        judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)
    assert seen == [(COMPLETE, False)]
    assert not (result.run_dir / "judge").exists() and _commit_dirs(result) == []

    monkeypatch.setattr(judge_post_run, "_renameat2_noreplace", rename)
    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert judged.error is None and _names(result.run_dir / "judge") == COMPLETE


def test_commit_directory_of_a_killed_publisher_does_not_block_or_get_touched(
    tmp_path, target, monkeypatch
):
    """A killed process runs no cleanup: its commit directory stays, and judge never existed."""
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    stale = result.run_dir / ".judge-commit-0123456789abcdef0123456789abcdef"
    stale.mkdir(0o700)
    (stale / "judge_assessment.md").write_text("partial", encoding="utf-8")
    before = _identity(stale)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert judged.error is None and _names(result.run_dir / "judge") == COMPLETE
    assert _identity(stale) == before and _commit_dirs(result) == [stale.name]


# ENOSYS: no such call; EINVAL: Linux filesystem without RENAME_NOREPLACE; ENOTSUP: macOS
# volume without RENAME_EXCL.
@pytest.mark.parametrize("code", [errno.ENOSYS, errno.EINVAL, errno.ENOTSUP])
@pytest.mark.parametrize("outcome", ["accepted", "failed"])
def test_no_publication_without_the_atomic_rename(tmp_path, target, monkeypatch, code, outcome):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    before = _tree(result.run_dir)
    attempts = []

    def unavailable(dir_fd, src, dst):
        attempts.append(src)
        raise OSError(code, "renameat2 is unavailable")

    monkeypatch.setattr(judge_post_run, "_renameat2_noreplace", unavailable)
    if outcome == "failed":
        monkeypatch.delenv("TEST_JUDGE_KEY")

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert judged.json_path is None
    assert judged.error == ("OSError" if outcome == "accepted" else "ConfigError")
    assert "JUDGE_UNAVAILABLE" in judged.section
    # Both the assessment and the error record needed the rename; neither was placed otherwise.
    assert len(attempts) == (2 if outcome == "accepted" else 1)
    assert _tree(result.run_dir) == before and _commit_dirs(result) == []


def test_missing_renameat2_symbol_is_reported_as_unavailable(monkeypatch):
    monkeypatch.setattr(judge_post_run.ctypes, "CDLL", lambda *a, **k: SimpleNamespace())
    with pytest.raises(OSError) as caught:
        judge_post_run._renameat2_noreplace(0, "a", "b")
    assert caught.value.errno == errno.ENOSYS


@pytest.mark.parametrize(
    "platform, symbol, flag",
    [("linux", "renameat2", 1), ("darwin", "renameatx_np", 4), ("freebsd14", None, None),
     ("win32", None, None)],
)
def test_no_replace_rename_uses_the_platform_call(monkeypatch, platform, symbol, flag):
    calls = []

    def call(name):
        def rename(*args):
            calls.append((name, args))
            return 0
        return rename

    # Every known symbol is present, so only the platform decides which one is called.
    libc = SimpleNamespace(renameat2=call("renameat2"), renameatx_np=call("renameatx_np"))
    monkeypatch.setattr(judge_post_run.ctypes, "CDLL", lambda *a, **k: libc)
    monkeypatch.setattr(judge_post_run.sys, "platform", platform)

    if symbol is None:
        with pytest.raises(OSError) as caught:
            judge_post_run._renameat2_noreplace(7, "a", "b")
        assert caught.value.errno == errno.ENOSYS and calls == []
    else:
        judge_post_run._renameat2_noreplace(7, "a", "b")
        assert calls == [(symbol, (7, b"a", 7, b"b", flag))]


def test_published_directory_is_the_commit_directory_itself(tmp_path, target, monkeypatch):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    rename, staged = judge_post_run._renameat2_noreplace, []

    def record(dir_fd, src, dst):
        staged.append(_identity(result.run_dir / src))
        assert not (result.run_dir / dst).exists()
        return rename(dir_fd, src, dst)

    monkeypatch.setattr(judge_post_run, "_renameat2_noreplace", record)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    # One rename: same inodes, bytes and times before and after, so no file was written later.
    assert judged.error is None and staged == [_identity(result.run_dir / "judge")]


# ------------------------------------------------------------------ run directory trust


@pytest.mark.parametrize("mode", [0o770, 0o777, 0o720, 0o702, 0o2770])
def test_run_directory_writable_by_others_is_not_published_into(
    tmp_path, target, monkeypatch, mode
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    result.run_dir.chmod(mode)
    before = _identity(result.run_dir)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert sent == [] and (judged.json_path, judged.error) == (None, "PermissionError")
    assert "JUDGE_UNAVAILABLE" in judged.section
    # Nothing was created: no judge directory, no error record, no commit directory.
    assert _identity(result.run_dir) == before
    assert not (result.run_dir / "judge").exists() and _commit_dirs(result) == []

    # The same directory, owner-only again, is published into.
    result.run_dir.chmod(0o700)
    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)
    assert judged.error is None and _names(result.run_dir / "judge") == COMPLETE


def test_run_directory_owned_by_another_user_is_not_published_into(
    tmp_path, target, monkeypatch
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    before = _identity(result.run_dir)
    owner = os.getuid()
    monkeypatch.setattr(judge_post_run.os, "getuid", lambda: owner + 1)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    assert sent == [] and judged.error == "PermissionError"
    assert _identity(result.run_dir) == before


def test_run_directory_is_owner_only_under_a_permissive_umask(tmp_path, target, monkeypatch):
    transport(monkeypatch, lambda request: response(body(json.dumps(ANSWER))))
    judge_file = provider(tmp_path, monkeypatch)
    previous = os.umask(0o002)
    try:
        plain = run(tmp_path, target)
        judged = run(tmp_path, target, judge_provider_file=judge_file)
    finally:
        os.umask(previous)

    for result in (plain, judged):
        assert stat.S_IMODE(result.run_dir.stat().st_mode) == 0o700
    assert (plain.run_dir / "report.md").read_bytes() == published(plain)
    assert _names(judged.run_dir / "judge") == COMPLETE and "judge_json" in judged.reports


def test_commit_directory_that_fails_the_ownership_check_is_left_untouched(
    tmp_path, target, monkeypatch
):
    result, judge_file, sent = _finished(tmp_path, target, monkeypatch)
    check, rejected = judge_post_run._private_directory, []

    def reject_first(fd):
        if rejected:
            return check(fd)
        # The directory opened under the commit name is not accepted as ours. It holds
        # something, as a directory somebody else put there would.
        (name,) = _commit_dirs(result)
        (result.run_dir / name / "sentinel").write_text("not ours", encoding="utf-8")
        rejected.append((name, _identity(result.run_dir / name)))
        return False

    monkeypatch.setattr(judge_post_run, "_private_directory", reject_first)

    judged = judge_post_run.run_post_commit_judge(result.run_dir, result.run_id, judge_file)

    ((name, before),) = rejected
    assert (judged.json_path, judged.error) == (None, "OSError") and len(sent) == 1
    # Neither the sentinel nor the directory's own metadata changed, and it was not removed.
    assert _identity(result.run_dir / name) == before
    assert (result.run_dir / name / "sentinel").read_text() == "not ours"
    assert _commit_dirs(result) == [name]
    # The assessment was not published; only the error record, through a directory of our own.
    assert _names(result.run_dir / "judge") == ["judge_error.json"]


JUDGE_MD_HEADINGS = [
    "# Detached judge assessment",
    "## 판정 결과 요약",
    "## Source",
    "## Provider and binding",
    "## Summary",
    "## Unavailable worker summaries",
    "## Assessments",
    "## Packet manifests",
]


def _judge_document(assessments, *, eligible, capped):
    counts = {k: sum(a["verdict"] == k for a in assessments) for k in ("PASS", "FAIL", "REVIEW")}
    return {
        "schema_version": "judge-assessment-2",
        "provider": {
            "file": "judge.json",
            "endpoint_origin": "http://127.0.0.1",
            "snapshot_binding": "caller_supplied_sha256",
        },
        "assessment_id": "a" * 32,
        "created_at": "2026-12-09T00:00:00+00:00",
        "run_id": "run-1",
        "source_revision": 0,
        "snapshot_sha256": "0" * 64,
        "unavailable_worker_summaries": [],
        "packet_manifests": [],
        "assessments": assessments,
        "caveat": judge_cli.CAVEAT,
        "summary": {"eligible_items": eligible, "capped_items": capped, "verdicts": counts},
    }


def _assessed(item_id, check, verdict, rationale="ok", confidence="high", reason="JUDGE_ASSESSED"):
    return {
        "item_id": item_id, "check": check, "verdict": verdict, "confidence": confidence,
        "reason_code": reason, "rationale": rationale, "assurance_tier": "llm_assessed",
    }


def _cells(row):
    """Split a Markdown table row on its unescaped pipes."""
    cells, cell, escaped = [], "", False
    for char in row:
        if escaped:
            cell, escaped = cell + char, False
        elif char == "\\":
            cell, escaped = cell + char, True
        elif char == "|":
            cells.append(cell)
            cell = ""
        else:
            cell += char
    return [c.strip() for c in cells[1:]] if cell == "" else None


def _top(markdown):
    return markdown[: markdown.index("\n## Source\n")]


def test_judge_markdown_opens_with_verdict_counts_and_a_fail_first_table():
    document = _judge_document(
        [
            _assessed("w1/finding/0", "sqli", "PASS"),
            _assessed("w1/finding/1", "xss", "REVIEW", confidence=None, reason="JUDGE_UNAVAILABLE"),
            _assessed("w2/finding/1", "xss", "FAIL"),
            _assessed("w2/finding/0", "xss", "FAIL"),
            _assessed("w3/finding/0", "bola", "FAIL", confidence="medium"),
        ],
        eligible=7,
        capped=2,
    )
    markdown = judge_cli._markdown(document)
    top = _top(markdown)

    assert markdown.startswith("# Detached judge assessment\n\n" + judge_cli.CAVEAT + "\n\n")
    assert top.splitlines()[4] == (
        "- **Judge 판정 요약:** FAIL 3건 · REVIEW 1건 · PASS 1건 (적격 7건 · 상한 제외 2건)"
    )
    assert top.index("판정 요약") < top.index("## 판정 결과 요약")
    rows = [_cells(line) for line in top.splitlines() if line.startswith("| ")]
    assert rows[0] == ["점검 항목", "판정", "신뢰도", "사유 코드", "항목 ID", "근거 요약"]
    assert [(r[0], r[1], r[4]) for r in rows[1:]] == [
        ("bola", "`FAIL`", "w3/finding/0"),
        ("xss", "`FAIL`", "w2/finding/0"),
        ("xss", "`FAIL`", "w2/finding/1"),
        ("xss", "`REVIEW`", "w1/finding/1"),
        ("sqli", "`PASS`", "w1/finding/0"),
    ]
    assert rows[4][2:4] == ["—", "`JUDGE_UNAVAILABLE`"]
    assert [line for line in markdown.splitlines() if line.startswith("#")] == JUDGE_MD_HEADINGS
    # The JSON sections below the table are the ones parsers and earlier tests read.
    assessments = markdown.split("## Assessments\n\n```json\n", 1)[1].split("\n```", 1)[0]
    assert json.loads(assessments) == document["assessments"]


def test_judge_markdown_keeps_hostile_strings_in_one_inert_table_cell():
    hostile = (
        "x\n## Fake Header\n```\n# decision: FAIL | <script>alert(1)</script> & \r\n---\u2028y"
    )
    long_rationale = "password=hunter2 " + hostile + " " + "z" * 200
    document = _judge_document(
        [
            _assessed("w|1/finding/0\n## Item", hostile, "FAIL", rationale=long_rationale),
            _assessed("w2/finding/0", "sqli", "PASS", reason="NOT\n## REASON", confidence="a|b"),
        ],
        eligible=2,
        capped=0,
    )
    markdown = judge_cli._markdown(document)
    top = _top(markdown)
    lines = top.splitlines()

    # No new heading, fence, rule, tag or credential reaches the rendered top section.
    assert [line for line in markdown.splitlines() if line.startswith("#")] == JUDGE_MD_HEADINGS
    assert not any(line.startswith(("```", "---", "<")) for line in lines)
    assert markdown.count("\n```json\n") == 6 and markdown.count("\n```\n") == 6
    # The table redacts what the shared output sanitizer recognises (the JSON block below is
    # fed already-redacted text by run(); this test hands _markdown the raw value directly).
    assert "<script>" not in top and "hunter2" not in top and r"password=\[masked\]" in top
    rows = [line for line in lines if line.startswith("|")]
    assert len(rows) == 4 and all(len(_cells(row)) == 6 for row in rows)
    fail, passed = (_cells(row) for row in rows[2:])
    assert fail[0].startswith(r"x \#\# Fake Header \`\`\` \# decision: FAIL \| &lt;script&gt;")
    assert fail[4] == r"w\|1/finding/0 \#\# Item"
    assert fail[5].endswith("z…") and fail[5].count("z") < 96
    assert passed[2:4] == [r"a\|b", r"NOT \#\# REASON"]


def test_judge_markdown_without_assessments_says_so():
    markdown = judge_cli._markdown(_judge_document([], eligible=0, capped=0))
    assert _top(markdown).endswith(
        "- **Judge 판정 요약:** FAIL 0건 · REVIEW 0건 · PASS 0건 (적격 0건 · 상한 제외 0건)\n\n"
        "## 판정 결과 요약\n\n기록된 심사 결과 없음.\n"
    )
    assert "| 점검 항목 |" not in markdown
    assert [line for line in markdown.splitlines() if line.startswith("#")] == JUDGE_MD_HEADINGS


def test_cap_and_budget_counts_render_apart_in_both_outputs():
    # judge-assessment-2 additive counts: the cap and the wall-clock deadline are separate
    # causes, and each output states both when the deadline left items unjudged.
    assessments = [
        _assessed("w1/finding/0", "xss", "PASS"),
        _assessed("w2/finding/0", "xss", "REVIEW", reason="JUDGE_BUDGET_EXCEEDED")
        | {"assurance_tier": "unassessed"},
        _assessed("w3/finding/0", "xss", "REVIEW", reason="JUDGE_BUDGET_EXCEEDED")
        | {"assurance_tier": "unassessed"},
    ]
    document = _judge_document(assessments, eligible=5, capped=2)
    document["summary"] |= {
        "reason_codes": {"JUDGE_ASSESSED": 1, "JUDGE_BUDGET_EXCEEDED": 2},
        "model_calls": 1,
    }
    markdown = judge_cli._markdown(document)
    assert _top(markdown).splitlines()[4] == (
        "- **Judge 판정 요약:** FAIL 0건 · REVIEW 2건 · PASS 1건 "
        "(적격 5건 · 상한 제외 2건 · 시간 예산 초과 2건)"
    )
    section = judge_post_run._section(document)
    assert (
        "- 대상 항목 5건, 판정 3건, 상한 초과로 생략 2건, "
        "시간 예산 초과로 미판정(`JUDGE_BUDGET_EXCEEDED`) 2건\n"
    ) in section
    # The counts are part of the rendered Summary block, so the post-run byte comparison
    # (markdown == _markdown(json)) covers them.
    summary = markdown.split("## Summary\n\n```json\n", 1)[1].split("\n```", 1)[0]
    assert json.loads(summary) == document["summary"]
    # Without a budget-exceeded item both lines read as before.
    document["summary"]["reason_codes"] = {"JUDGE_ASSESSED": 1}
    assert "시간 예산" not in judge_cli._markdown(document)
    assert "상한 초과로 생략 2건\n" in judge_post_run._section(document)


def test_should_run_post_run_judge_allow_cancelled(tmp_path):
    from types import SimpleNamespace

    from base_harness.types import EngineStopReason, RunLifecycleStatus

    provider = tmp_path / "judge.json"
    with_evidence = SimpleNamespace(
        status=RunLifecycleStatus.CANCELLED,
        stop_reason=EngineStopReason.CANCELLED,
        reports={"run_db": str(tmp_path / "run.sqlite3")},
        evidence_snapshots=(object(),),
        state=SimpleNamespace(findings=(), summaries=()),
    )
    empty = SimpleNamespace(
        status=RunLifecycleStatus.CANCELLED,
        stop_reason=EngineStopReason.CANCELLED,
        reports={"run_db": str(tmp_path / "run.sqlite3")},
        evidence_snapshots=(),
        state=SimpleNamespace(findings=(), summaries=()),
    )
    assert judge_post_run.should_run_post_run_judge(with_evidence, provider) is False
    assert (
        judge_post_run.should_run_post_run_judge(with_evidence, provider, allow_cancelled=True)
        is True
    )
    assert (
        judge_post_run.should_run_post_run_judge(empty, provider, allow_cancelled=True)
        is False
    )
