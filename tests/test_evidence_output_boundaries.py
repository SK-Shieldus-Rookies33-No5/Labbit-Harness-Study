"""Offline output contracts, using independent synthetic markers for each surface."""

import json
from dataclasses import replace

import pytest

from base_harness.audit import JsonlEventLog
from base_harness.redaction import sanitize_output
from base_harness.report import JsonReporter, MarkdownReporter
from base_harness.report.reporter import EvidenceBindingError, TrafficReporter
from base_harness.report.revalidation import (
    RevalidationError,
    RevalidationHistoryEntry,
    SafeHttpVulnerabilityRevalidator,
    load_revalidation_history,
)
from base_harness.types import (
    EventType,
    RevalidationResult,
    RevalidationStatus,
    Verdict,
    VulnerabilityStatus,
)
from tests.test_report import result
from tests.test_reporter import _sample_engine_result


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"note": "GET /etc/passwd 확인"}, {"note": "GET [path] 확인"}),
        ({"note": r"saved C:\Users\fixture\note.txt"}, {"note": "saved [path]"}),
        ({"note": "경로/home/fixture/report"}, {"note": "경로[path]"}),
        ({"note": 'saved {"password":"canary-json"}'}, {"note": 'saved {"password":"[masked]"}'}),
        ({"note": "Bearer canary-bearer"}, {"note": "Bearer [masked]"}),
        ({"password": ["canary-array"]}, {"password": "[masked]"}),
        ({"note": '{"token":"canary-nested"}'}, {"note": '{"token": "[masked]"}'}),
        (
            {"url": "https://site.test/etc/passwd?token=canary-query"},
            {"url": "https://site.test/etc/passwd?token=[masked]"},
        ),
        ({"token_budget": 1200}, {"token_budget": 1200}),
        ({"token_budget": "canary-budget"}, {"token_budget": "[masked]"}),
        (
            {"note": 'record {"auth_context_id":"several private words"}'},
            {"note": 'record {"auth_context_id":"[masked]"}'},
        ),
        ({"auth_context_id": "ctx-42"}, {"auth_context_id": "ctx-42"}),
        ({"auth_context_id": "canary-id"}, {"auth_context_id": "[masked]"}),
        ({"auth_context_id": ["ctx-1"]}, {"auth_context_id": "[masked]"}),
        (
            {"accepted": False, "quote": "canary-rejected", "quote_hash": "bad", "quote_len": 8},
            {"accepted": False, "quote": "", "quote_omitted": True},
        ),
    ],
)
def test_public_projection_is_idempotent(value, expected):
    assert sanitize_output(value) == expected
    assert sanitize_output(expected) == expected


def test_public_report_log_reference_and_markdown(tmp_path):
    source = replace(
        result(),
        log_path=str(tmp_path / "worker.jsonl"),
        final_text=r"review ok token=canary-md C:\Users\fixture\private.txt",
    )
    saved = json.loads(JsonReporter().render(source))
    assert saved["run"]["log_path"] == "worker.jsonl"
    assert "log_path" not in sanitize_output(saved)["run"]
    text = MarkdownReporter().render(source)
    assert "| 로그 경로 | worker.jsonl |" in text.splitlines()
    assert "review ok" in text and "canary-md" not in text and "private.txt" not in text


def test_worker_log_credentials_are_removed_on_disk(tmp_path):
    p = tmp_path / "internal.jsonl"
    with JsonlEventLog(p, "run-1") as log:
        log.emit(EventType.RUN_START, detail="Bearer canary-worker-log", label="worker-start")
    assert "canary-worker-log" not in p.read_text() and "worker-start" in p.read_text()


def test_revalidation_history_redacts_at_write(tmp_path):
    info = RevalidationHistoryEntry(
        entry_id="e",
        vulnerability_id="v",
        run_id="r",
        intent_id="i",
        original_worker_run_id="w",
        revalidation_worker_run_id="w2",
        check="fixture",
        target="https://site.test/info",
        initial_verdict=Verdict.REVIEW,
        initial_status=VulnerabilityStatus.OPEN,
        previous_revalidation_status=RevalidationStatus.NOT_RUN,
        status=RevalidationStatus.INCONCLUSIVE,
        reason_code="fixture",
        detail="note token=canary-history",
        result=RevalidationResult(
            "v", RevalidationStatus.INCONCLUSIVE, "see /home/fixture/private"
        ),
    )
    SafeHttpVulnerabilityRevalidator(None)._record_entry(info, tmp_path)
    from base_harness.run_db import NAME, RunDB
    blob = json.dumps({"entries":RunDB(tmp_path / NAME).revalidation("r")})
    assert "canary-history" not in blob and "/home/fixture" not in blob
    assert json.loads(blob)["entries"][0]["reason_code"] == "fixture"


def test_library_binding_omits_rejected_quote(tmp_path):
    source = _sample_engine_result(out_dir=tmp_path)
    revision = TrafficReporter(None).verify_and_bind(
        source,
        out_dir=tmp_path,
        bindings_by_vulnerability={"vuln-1": [{"transaction_id": "missing", "quote": "reject-me"}]},
    )
    assert len(revision.binding_outcomes) == 1
    item = revision.binding_outcomes[0]
    assert not item.accepted and item.quote == ""
    from base_harness.run_db import NAME, RunDB
    item = RunDB(tmp_path / NAME).history(source.run_id)[-1]["binding_outcomes"][0]
    assert item["quote"] == "" and item["quote_omitted"] is True
    assert {key for key in item if key.startswith("quote_")} == {"quote_omitted"}


@pytest.mark.parametrize(
    "bad", ["initial_symlink", "corrupt_json", "non_object", "history_symlink", "dir_symlink"]
)
def test_legacy_sidecars_never_used_as_input(tmp_path, bad):
    out = tmp_path / "run"
    out.mkdir()
    external = tmp_path / "outside"
    external.mkdir()
    clean = external / "fixture"
    clean.write_text('{"note":"old"}')
    if bad == "initial_symlink":
        (out / "run-report.json").symlink_to(clean)
    elif bad == "corrupt_json":
        (out / "run-report.json").write_text("{broken")
    elif bad == "non_object":
        (out / "run-report.json").write_text("[]")
    elif bad == "history_symlink":
        (out / "revisions").mkdir()
        (out / "revisions/report.history.json").symlink_to(clean)
    else:
        (out / "revisions").symlink_to(external, target_is_directory=True)
    revision = TrafficReporter(None)(_sample_engine_result(out_dir=out), out_dir=out)
    assert revision.revision == 1
    assert b'{"note":"old"}' not in (out / "run.sqlite3").read_bytes()
    assert not list(out.rglob("run-report-rev-*"))
    assert not list(external.glob("run-report-rev-*"))
    assert not (out / "run-report.md").exists()
    assert clean.read_text() == '{"note":"old"}'


def test_revalidation_history_refuses_symlink(tmp_path):
    path = tmp_path / "raw"
    path.write_text('{"run_id":"r","entries":[]}')
    link = tmp_path / "revalidation.history.json"
    link.symlink_to(path)
    with pytest.raises(RevalidationError):
        load_revalidation_history(link)
    assert path.read_text() == '{"run_id":"r","entries":[]}'


def test_baseline_archive_has_clean_copies(tmp_path):
    doc = {"run_id": "run-1", "note": "baseline token=canary-baseline-json"}
    (tmp_path / "run-report.json").write_text(json.dumps(doc))
    (tmp_path / "run-report.md").write_text("review Bearer canary-baseline-md")
    TrafficReporter(None)(_sample_engine_result(out_dir=tmp_path), out_dir=tmp_path)
    from base_harness.run_db import NAME, RunDB
    db = RunDB(tmp_path / NAME)
    assert [m["revision"] for m in db.history("run-1")] == [1]
    assert b"canary-baseline" not in db.path.read_bytes()
