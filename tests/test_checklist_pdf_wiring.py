"""checklist_pdf Phase 2: run-plan binding, jobs-server safeguards, planner and report wiring.

Contract (reports/checklist-pdf-design.md, checklist-pdf-astra-review.md):

  * $.checklist_pdf alone makes run-plan check/run read, pin and parse the PDF. The only other
    selector is --checklist-pdf (CLI > JSON > none); there is no environment variable.
  * The CLI path is opened as written, so a final symlink is rejected, and an explicit empty or
    invalid override is an error instead of a fallback to the JSON declaration.
  * The jobs server refuses to start such a job, keeps the raw field on unrelated edits and
    answers 409 before writing when the stored reference is unsafe or missing.
  * The matrix is derived from finalized records only. An applicable item is REVIEW /
    unassessed unless an attributed, assessed FAIL exists. It never changes the settlement.
  * Workers see nothing: same messages and tool schemas with or without a checklist.

The catalog used here is parsed by the real parser from synthetic Poppler output (the two child
processes are replaced, the descriptor walk and the single read are real). The operator sample
PDF is used once, when present.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import shutil
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from xml.etree import ElementTree as ET

import pytest

from base_harness import checklist_pdf as cp
from base_harness import run_plan as exp
from base_harness import run_worker
from base_harness.app import planner_checklist_status
from base_harness.report.checklist_matrix import (
    CHECKLIST_MATRIX_TITLE,
    checklist_binding,
    checklist_matrix,
)
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.reporter import (
    ReportHistory,
    _render_revision_json,
    _render_revision_markdown,
)
from base_harness.run_db import RunDB
from base_harness.run_plan import ExperimentError, load_experiment, run_experiment
from base_harness.types import (
    AssurancePolicy,
    Finding,
    FindingAssessment,
    FinishReason,
    Message,
    ModelResponse,
    RevalidationStatus,
    ToolCall,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
    to_jsonable,
)
from base_harness.ui_attachments import Attachments
from base_harness.ui_jobs import UiJobApiError
from tests.support.contract_legacy_result import legacy_renderings, legacy_result
from tests.test_judge_provider_config import _BASELINE_POSITIONAL
from tests.test_ui_existing_jobs import _http_json
from tests.test_ui_job_scope_preservation import _create, _path, _put, _server, _sha, _stored

FAKE = b"%PDF-1.7\nfixture checklist\n%%EOF"
FAKE_SHA = hashlib.sha256(FAKE).hexdigest()
TITLES = ("SQL Injection", "크로스 사이트 스크립팅(XSS)", "세션 관리")
SAMPLE = Path("/home/ctype/workspace/LLM-Scanner/Labbit보안점검기준표.pdf")
LEGACY = Path(__file__).parent / "fixtures" / "contracts" / "legacy"
BASE = {
    "schema_version": "experiment-1", "name": "c1", "objective": "Audit {base_url}/",
    "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1:9"]},
    "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
    "provider_file": "prov/p.json", "output": {"dir": "out"},
}


# --------------------------------------------------------------------------- fixtures


def bbox_xml(titles=TITLES) -> bytes:
    """Poppler bbox output of a one-page common-section table, one row per title."""
    doc = ET.Element("doc")
    page = ET.SubElement(doc, "page", width="596", height="843")

    def word(text, x, y):
        el = ET.SubElement(
            page, "word", xMin=str(x), xMax=str(x + 30), yMin=str(y), yMax=str(y + 12)
        )
        el.text = text

    word("Ⅰ. 웹/앱 공통 항목", 72, 80)
    columns = (78, 166, 254, 341, 442)
    for x, label in zip(
        columns, ("번호", "점검 항목", "설명", "웹 매핑 기준", "모바일 매핑 기준"), strict=True
    ):
        word(label, x, 130)
    for index, title in enumerate(titles):
        cells = (str(index + 1), title, "Description", "Web", "Mobile")
        for x, text in zip(columns, cells, strict=True):
            word(text, x, 160 + 32 * index)
    return ET.tostring(doc)


def catalog(titles=TITLES, target="web") -> cp.ChecklistCatalog:
    return cp.parse_checklist_pdf_xml(
        bbox_xml(titles), source_name="criteria.pdf", pdf_sha256=FAKE_SHA, target_kind=target
    )


@pytest.fixture
def poppler(monkeypatch):
    """Replace the two Poppler children; record which bytes each one was given."""
    calls = []

    def run(args, data, deadline, limit):
        calls.append((args[0], data))
        return b"Pages: 1\nEncrypted: no\n" if args[0].endswith("pdfinfo") else bbox_xml()

    monkeypatch.setattr(cp, "_run", run)
    return calls


def write_experiment(folder: Path, **changes) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "exp.json"
    path.write_text(json.dumps({**BASE, **changes}), encoding="utf-8")
    return path


def summary(source: str, name: str = "criteria.pdf", target: str = "web") -> dict:
    return {
        "source_name": name, "pdf_sha256": FAKE_SHA,
        "catalog_digest": dataclasses.replace(
            catalog(target={"app": "mobile"}.get(target, target)), source_name=name
        ).catalog_digest,
        "page_count": 1, "target_kind": target, "active_count": 3, "inapplicable_count": 0,
        "source": source,
    }


def check(capsys, *argv) -> tuple[int, dict | None, str]:
    code = exp.main(["check", *map(str, argv)])
    out = capsys.readouterr()
    return code, (json.loads(out.out) if code == 0 else None), out.err


# --------------------------------------------------------------------------- run-plan binding


def test_check_binds_the_declared_pdf_with_no_flag(tmp_path, capsys, poppler):
    (tmp_path / "criteria.pdf").write_bytes(FAKE)
    code, effective, _ = check(capsys, write_experiment(tmp_path, checklist_pdf="criteria.pdf"))
    assert code == 0
    assert effective["checklist_pdf"] == summary("config")
    # Both children were given the one object read from the one open of the file.
    assert [name.rsplit("/", 1)[-1] for name, _ in poppler] == ["pdfinfo", "pdftotext"]
    assert poppler[0][1] is poppler[1][1] and poppler[0][1] == FAKE
    assert str(tmp_path) not in json.dumps(effective["checklist_pdf"])


def test_object_form_target_kind_and_one_leading_parent_component(tmp_path, capsys, poppler):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "criteria.pdf").write_bytes(FAKE)
    declared = {"path": "../docs/criteria.pdf", "target_kind": "all"}
    source = write_experiment(tmp_path / "experiments", checklist_pdf=declared)
    cfg = load_experiment(source)
    assert cfg.checklist_pdf == exp.ChecklistPdfSpec("../docs/criteria.pdf", "all", True)
    assert cfg.to_dict()["checklist_pdf"] == declared
    code, effective, _ = check(capsys, source)
    assert code == 0 and effective["checklist_pdf"] == summary("config", target="all")


@pytest.mark.parametrize(("declared", "bound"), [("web", "web"), ("app", "mobile"), ("all", "all")])
def test_public_target_kinds_map_to_the_catalog_vocabulary(tmp_path, poppler, declared, bound):
    (tmp_path / "criteria.pdf").write_bytes(FAKE)
    spec = {"path": "criteria.pdf", "target_kind": declared}
    cfg = load_experiment(write_experiment(tmp_path, checklist_pdf=spec))
    assert cfg.checklist_pdf.target_kind == declared and cfg.to_dict()["checklist_pdf"] == spec
    checklist = exp.bind_checklist(cfg)
    assert checklist.catalog.target_kind == bound
    assert checklist.summary()["target_kind"] == declared


def test_loading_validates_syntax_only_and_opens_nothing(tmp_path, poppler):
    cfg = load_experiment(write_experiment(tmp_path, checklist_pdf="absent.pdf"))
    assert cfg.checklist_pdf == exp.ChecklistPdfSpec("absent.pdf")
    assert cfg.to_dict()["checklist_pdf"] == "absent.pdf"
    assert exp.effective_config(cfg)["checklist_pdf"] == "absent.pdf"
    assert poppler == []
    plain = load_experiment(write_experiment(tmp_path / "plain"))
    assert plain.checklist_pdf is None
    assert "checklist_pdf" not in plain.to_dict()
    assert "checklist_pdf" not in exp.effective_config(plain)
    assert exp.bind_checklist(plain) is None and poppler == []


@pytest.mark.parametrize("value", [
    "/abs/criteria.pdf", "a/../criteria.pdf", "../../criteria.pdf", "..", "criteria.txt",
    "~/criteria.pdf", "a//criteria.pdf", "", "  ", 5, None, ["criteria.pdf"],
    {"path": "criteria.pdf", "extra": 1}, {"target_kind": "web"},
    {"path": "criteria.pdf", "target_kind": "mobile"}, {"path": "criteria.pdf", "target_kind": 1},
    {"path": 7},
])
def test_malformed_declarations_are_rejected_at_load(tmp_path, value):
    with pytest.raises(ExperimentError, match=r"\$\.checklist_pdf"):
        load_experiment(write_experiment(tmp_path, checklist_pdf=value))


def test_cli_override_wins_even_over_a_missing_json_file(tmp_path, capsys, poppler):
    (tmp_path / "other").mkdir()
    override = tmp_path / "other" / "override.pdf"
    override.write_bytes(FAKE)
    source = write_experiment(
        tmp_path, checklist_pdf={"path": "missing.pdf", "target_kind": "app"}
    )
    code, _, err = check(capsys, source)
    assert code == exp.CONFIG_ERROR_EXIT
    assert f"{source}: $.checklist_pdf: checklist_pdf_invalid_path" in err

    code, effective, _ = check(capsys, source, "--checklist-pdf", override)
    assert code == 0
    # Only the path is replaced: target_kind still comes from the JSON declaration.
    assert effective["checklist_pdf"] == summary("cli", "override.pdf", "app")

    # An experiment that declares nothing is bound by the flag alone.
    code, effective, _ = check(capsys, write_experiment(tmp_path / "plain"),
                               "--checklist-pdf", override)
    assert code == 0 and effective["checklist_pdf"] == summary("cli", "override.pdf")


@pytest.mark.parametrize("command", ["check", "run"])
@pytest.mark.parametrize("selector", ["json", "cli"])
def test_final_symlink_is_rejected_on_the_spelling_as_written(
    tmp_path, capsys, poppler, command, selector
):
    (tmp_path / "real.pdf").write_bytes(FAKE)
    (tmp_path / "link.pdf").symlink_to("real.pdf")
    if selector == "json":
        argv = [write_experiment(tmp_path, checklist_pdf="link.pdf")]
        where = "$.checklist_pdf"
    else:
        # A resolve() before the open would turn this into real.pdf and accept it.
        argv = [write_experiment(tmp_path), "--checklist-pdf", tmp_path / "link.pdf"]
        where = "--checklist-pdf"
    assert exp.main([command, *map(str, argv)]) == exp.CONFIG_ERROR_EXIT
    assert f"{where}: checklist_pdf_symlink" in capsys.readouterr().err
    assert poppler == [] and not (tmp_path / "out").exists()

    # The paired allowed case: the same file under its own name binds.
    if selector == "json":
        argv = [write_experiment(tmp_path, checklist_pdf="real.pdf")]
    else:
        argv[-1] = tmp_path / "real.pdf"
    code, effective, _ = check(capsys, *argv)
    assert code == 0 and effective["checklist_pdf"]["pdf_sha256"] == FAKE_SHA


@pytest.mark.parametrize("command", ["check", "run"])
@pytest.mark.parametrize(
    "override", ["", "   ", "notes.txt", "~/criteria.pdf", "sub/../criteria.pdf"]
)
def test_explicit_empty_or_invalid_override_never_falls_back(
    tmp_path, capsys, poppler, monkeypatch, command, override
):
    (tmp_path / "criteria.pdf").write_bytes(FAKE)
    (tmp_path / "sub").mkdir()
    (tmp_path / "notes.txt").write_bytes(FAKE)
    monkeypatch.chdir(tmp_path)
    source = write_experiment(tmp_path, checklist_pdf="criteria.pdf")
    assert exp.main([command, str(source), "--checklist-pdf", override]) == exp.CONFIG_ERROR_EXIT
    assert "--checklist-pdf: checklist_pdf_invalid_path" in capsys.readouterr().err
    assert poppler == [] and not (tmp_path / "out").exists()
    # Absent flag (None) is not the same as an explicit empty value: the JSON path binds.
    assert exp.bind_checklist(load_experiment(source), None).source == "config"
    with pytest.raises(ExperimentError, match="--checklist-pdf: checklist_pdf_invalid_path"):
        exp.bind_checklist(load_experiment(source), override)


def test_cli_relative_path_is_read_from_the_working_directory(tmp_path, capsys, poppler,
                                                              monkeypatch):
    (tmp_path / "cwd").mkdir()
    (tmp_path / "cwd" / "criteria.pdf").write_bytes(FAKE)
    monkeypatch.chdir(tmp_path / "cwd")
    code, effective, _ = check(capsys, write_experiment(tmp_path), "--checklist-pdf",
                               "criteria.pdf")
    assert code == 0 and effective["checklist_pdf"] == summary("cli")


def test_no_environment_variable_selects_a_checklist(tmp_path, capsys, poppler, monkeypatch):
    (tmp_path / "criteria.pdf").write_bytes(FAKE)
    for name in ("CHECKLIST_PDF", "LLM_CHECKLIST_PDF", "BASE_HARNESS_CHECKLIST_PDF",
                 "RUN_PLAN_CHECKLIST_PDF", "HARNESS_CHECKLIST_PDF"):
        monkeypatch.setenv(name, str(tmp_path / "criteria.pdf"))
    code, effective, _ = check(capsys, write_experiment(tmp_path))
    assert code == 0 and "checklist_pdf" not in effective and poppler == []
    source = Path(exp.__file__).read_text(encoding="utf-8")
    assert not re.search(r"(getenv|environ)[^\n]*CHECKLIST", source, re.IGNORECASE)
    assert "environ" not in Path(cp.__file__).read_text(encoding="utf-8")


def test_parser_failure_is_a_config_error_before_any_run_directory(tmp_path, capsys, monkeypatch):
    (tmp_path / "criteria.pdf").write_bytes(FAKE)
    monkeypatch.setattr(cp, "_run", lambda *_: b"Pages: 1\nEncrypted: yes\n")
    source = write_experiment(tmp_path, checklist_pdf="criteria.pdf")
    for command in ("check", "run"):
        assert exp.main([command, str(source)]) == exp.CONFIG_ERROR_EXIT
        assert "$.checklist_pdf: checklist_pdf_encrypted" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


@pytest.mark.skipif(
    not SAMPLE.exists()
    or not all(Path("/usr/bin", name).exists() for name in ("pdfinfo", "pdftotext", "prlimit")),
    reason="operator-provided Labbit PDF or Poppler unavailable",
)
def test_check_binds_the_operator_sample_through_real_poppler(tmp_path, capsys):
    shutil.copyfile(SAMPLE, tmp_path / "criteria.pdf")
    code, effective, _ = check(capsys, write_experiment(tmp_path, checklist_pdf="criteria.pdf"))
    assert code == 0
    bound = effective["checklist_pdf"]
    assert (bound["pdf_sha256"], bound["page_count"], bound["source"]) == (
        "e9795a3fd41a7abed8cf4db4d511aa853544421438dab404d53f14d757631c01", 26, "config",
    )
    assert (bound["active_count"], bound["inapplicable_count"]) == (55, 25)
    # The host table binds exactly these controls of the reviewed edition.
    sample = cp.parse_checklist_pdf("criteria.pdf", tmp_path)
    from base_harness.report.checklist_matrix import _family_items, _row_index

    owners = _family_items(_row_index(checklist_binding(sample)))
    assert owners["sqli"] == "I-10" and owners["xss"] == "I-44"
    # checklist-binding-v2: the two oracle families name one control each.
    assert owners["open_redirect"] == "I-22" and owners["ssti"] == "I-50"
    assert len(json.dumps(planner_checklist_status(sample)).encode()) <= 1536


def test_experiment_config_keeps_its_positional_constructor(tmp_path):
    assert len(_BASELINE_POSITIONAL) == 22
    loaded = load_experiment(write_experiment(tmp_path, checklist_pdf="criteria.pdf"))
    args = [getattr(loaded, name) for name in _BASELINE_POSITIONAL]
    rebuilt = exp.ExperimentConfig(*args)
    assert rebuilt.checklist_pdf is None
    with pytest.raises(TypeError):
        exp.ExperimentConfig(*args, exp.ChecklistPdfSpec("criteria.pdf"))
    keyed = exp.ExperimentConfig(*args, checklist_pdf=exp.ChecklistPdfSpec("criteria.pdf"))
    assert keyed.checklist_pdf.declared == "criteria.pdf"
    fields = dataclasses.fields(exp.ExperimentConfig)
    assert fields[-1].name == "checklist_pdf" and fields[-1].kw_only
    assert [f.name for f in fields if not f.kw_only] == list(_BASELINE_POSITIONAL)


def test_run_worker_plan_refuses_a_checklist(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(run_worker.HarnessConfig, "from_env",
                        classmethod(lambda cls, **_: object()))
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"requests": [], "checklist_pdf": "criteria.pdf"}))
    assert run_worker.main(["--plan", str(plan)]) == run_worker.EXIT_USAGE
    assert "checklist_pdf is not supported" in capsys.readouterr().err


# --------------------------------------------------------------------------- jobs server


def _declare(tmp_path: Path, job: str, value) -> Path:
    stored = _stored(tmp_path, job)
    stored["checklist_pdf"] = value
    path = _path(tmp_path, job)
    path.write_text(json.dumps(stored), encoding="utf-8")
    return path


@pytest.mark.parametrize("attachments", [None, [{"name": "note.txt", "text": "private"}]])
def test_jobs_server_starts_and_binds_a_checklist_job(tmp_path, poppler, attachments):
    with _server(tmp_path) as (svc, srv):
        _create(srv, "j")
        (tmp_path / "experiments" / "criteria.pdf").write_bytes(FAKE)
        _declare(tmp_path, "j", "criteria.pdf")
        body = {"start_request_id": "req-checklist-0001"}
        if attachments is not None:
            body["attachments"] = attachments
        status, out = _http_json(f"{srv.url}/jobs/j/start", method="POST", body=body)
        assert status == 201, out
        run_id = out["run_id"]
        svc.wait_run(run_id, timeout_s=10.0)
        run_dir = tmp_path / "runs" / run_id
        effective = json.loads((run_dir / "experiment.effective.json").read_text(encoding="utf-8"))
        assert effective["checklist_pdf"] == summary("config")
        catalog_path = run_dir / "checklist_catalog.json"
        assert catalog_path.is_file()
        assert json.loads(catalog_path.read_text(encoding="utf-8"))["pdf_sha256"] == FAKE_SHA
        # Recovery rebuilds the bound checklist from checklist_catalog.json and matches bytes.
        rec = svc._authorize_run("local", run_id)
        prepared, binding = svc._rebuild_for_recovery("local", rec, review=False)
        assert binding is None and prepared is not None
        assert prepared.checklist is not None
        assert prepared.checklist.catalog.pdf_sha256 == FAKE_SHA
        svc._close_unregistered_harness(prepared.harness)

        # Fail closed when the checklist PDF is missing at start time (no host path leaked).
        (tmp_path / "experiments" / "criteria.pdf").unlink()
        with pytest.raises(UiJobApiError) as error:
            svc.start_job(
                "local", "j", "req-checklist-missing-0002",
                None if attachments is None else Attachments.parse(attachments),
            )
        assert error.value.status == 400
        assert error.value.code.startswith("checklist_pdf_")
        assert str(tmp_path) not in error.value.message


@pytest.mark.parametrize("declared", [
    "criteria.pdf", {"path": "criteria.pdf", "target_kind": "all"},
    "../docs/criteria.pdf",
])
def test_unrelated_put_keeps_the_raw_checklist_field(tmp_path, declared):
    with _server(tmp_path) as (_svc, srv):
        _create(srv, "j")
        (tmp_path / "docs").mkdir()
        for folder in ("experiments", "docs"):
            (tmp_path / folder / "criteria.pdf").write_bytes(FAKE)
        path = _declare(tmp_path, "j", declared)

        status, job = _http_json(f"{srv.url}/jobs/j")
        assert status == 200 and "checklist" not in job["edit_guards"]
        expected_path = declared["path"] if isinstance(declared, dict) else declared
        assert job["checklist_pdf"] == {
            "read_only": False, "path": expected_path, "file_name": "criteria.pdf",
            "target_kind": declared["target_kind"] if isinstance(declared, dict) else "web",
        }

        status, out = _put(srv, "j", objective="Changed {base_url}/")
        assert status == 200, out
        after = _stored(tmp_path, "j")
        assert after["objective"] == "Changed {base_url}/"
        assert after["checklist_pdf"] == declared
        assert type(after["checklist_pdf"]) is type(declared)
        assert load_experiment(path).checklist_pdf.to_json() == declared

        # An invalid/missing checklist_pdf is refused fail-closed, bytes untouched.
        before = _sha(path)
        status, out = _put(srv, "j", checklist_pdf="other.pdf")
        assert status == 400 and out["error"]["code"] == "invalid_job_config"
        status, out = _put(srv, "j", checklist_pdf="../../outside.pdf")
        assert status == 400 and out["error"]["code"] == "invalid_job_config"
        status, out = _put(srv, "j", objective="Stale", expected_revision="0" * 64)
        assert status == 409 and out["error"]["code"] == "job_conflict"
        assert _sha(path) == before

        # Explicit valid replacement and explicit null removal succeed.
        (tmp_path / "experiments" / "other.pdf").write_bytes(FAKE)
        status, out = _put(srv, "j", checklist_pdf={"path": "other.pdf", "target_kind": "app"})
        assert status == 200, out
        assert out["checklist_pdf"] == {
            "read_only": False, "path": "other.pdf", "file_name": "other.pdf", "target_kind": "app",
        }
        status, out = _put(srv, "j", checklist_pdf=None)
        assert status == 200, out
        assert "checklist_pdf" not in _stored(tmp_path, "j")


def _unsafe(tmp_path: Path, kind: str):
    root = tmp_path / "experiments"
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "criteria.pdf").write_bytes(FAKE)
    if kind == "symlink":
        (root / "criteria.pdf").symlink_to(tmp_path / "real" / "criteria.pdf")
        return "criteria.pdf", "external"
    if kind == "symlinked_directory":
        (root / "docs").symlink_to(tmp_path / "real", target_is_directory=True)
        return "docs/criteria.pdf", "external"
    if kind == "missing":
        return "absent.pdf", "missing"
    if kind == "directory":
        (root / "criteria.pdf").mkdir()
        return "criteria.pdf", "not_regular"
    return {
        "interior_parent": ("docs/../criteria.pdf", "external"),
        "escaping": ("../../real/criteria.pdf", "external"),
        "absolute": (str(tmp_path / "real" / "criteria.pdf"), "external"),
        "not_pdf": ("criteria.txt", "invalid"),
        "wrong_type": (7, "invalid"),
        "unknown_key": ({"path": "criteria.pdf", "mode": "x"}, "invalid"),
    }[kind]


@pytest.mark.parametrize("kind", [
    "symlink", "symlinked_directory", "missing", "directory", "interior_parent", "escaping",
    "absolute", "not_pdf", "wrong_type", "unknown_key",
])
def test_unsafe_checklist_reference_is_409_before_any_write(tmp_path, kind):
    with _server(tmp_path) as (svc, srv):
        _create(srv, "j")
        value, reason = _unsafe(tmp_path, kind)
        path = _declare(tmp_path, "j", value)
        before = path.read_bytes()
        if kind in ("symlink", "symlinked_directory", "missing", "directory"):
            # Valid syntax, so the job is listed: the guard names a reason and no path.
            status, job = _http_json(f"{srv.url}/jobs/j")
            assert status == 200 and job["edit_guards"]["checklist"] == {"reason": reason}
            listed = next(item for item in svc.list_jobs()["jobs"] if item["job_id"] == "j")
            assert listed["edit_guards"]["checklist"] == {"reason": reason}
            assert str(tmp_path) not in json.dumps(job)
        status, out = _put(srv, "j", objective="Changed {base_url}/")
        assert status == 409 and out["error"]["code"] == "job_checklist_unrepresentable", out
        assert str(tmp_path) not in json.dumps(out)
        assert path.read_bytes() == before
        assert not list((tmp_path / "experiments").glob(".tmp-*"))


# --------------------------------------------------------------------------- report adapter


ANCHOR = {"method": "GET", "origin": "https://example.test", "path": "/api/items",
          "context_ref": ""}
SCOPE = "verifier: GET https://example.test/api/items"


def assessment(tier: str, index: int = 0) -> FindingAssessment:
    """The shape a production verifier assessment has: literal claim scope plus anchors."""
    return FindingAssessment(
        assurance_tier=tier, reason_code="FIXTURE", producer_kind="verifier",
        producer_tool="sqli_verify", producer_call_id=f"call-{index}", worker_run_id="worker",
        finding_index=index, claim_digest="0" * 64,
        derived_scope={"anchors": [dict(ANCHOR)], "claim_scope": "verifier"},
    )


def vuln(vid, check, verdict, tier=None, *, snapshots=("snap-1",), **changes):
    return VulnerabilityRecord(
        vulnerability_id=vid, run_id="run", intent_id="inspect", worker_run_id="worker",
        finding=Finding(check=check, verdict=verdict, title=f"Title {vid}",
                        target="https://example.test/api", rationale="Observed behavior"),
        status=VulnerabilityStatus.OPEN, snapshot_ids=snapshots,
        assessment=None if tier is None else assessment(tier), **changes,
    )


def result_with(*vulns, binding=None):
    return replace(
        legacy_result(), vulnerabilities=tuple(vulns),
        checklist=checklist_binding(catalog()) if binding is None else binding,
    )


def rows(result, attributions=None) -> dict[str, dict]:
    return {row["item_id"]: row for row in checklist_matrix(result, attributions)["rows"]}


def decision(row) -> tuple[str, str]:
    return row["verdict"], row["assurance_tier"]


def shown(vid, check, verdict, tier, attribution="check_family") -> dict:
    return {
        "finding_id": vid, "check": check, "verdict": verdict, "assurance_tier": tier,
        "scope_summary": SCOPE if tier != "not_recorded" else "", "evidence_refs": ["snap-1"],
        "attribution": attribution,
    }


def test_narrow_verified_finding_stays_review_with_supporting_evidence():
    matrix = rows(result_with(vuln("v1", "sqli", Verdict.PASS, "specialist_verifier")))
    assert decision(matrix["I-1"]) == ("REVIEW", "unassessed")
    assert matrix["I-1"]["reason_code"] == "CHECKLIST_UNASSESSED"
    # The finding keeps its own verdict, tier and verified unit; the row's decision is separate.
    assert matrix["I-1"]["supporting_evidence"] == [
        shown("v1", "sqli", "PASS", "specialist_verifier")
    ]
    assert decision(matrix["I-2"]) == decision(matrix["I-3"]) == ("REVIEW", "unassessed")
    assert matrix["I-2"]["supporting_evidence"] == []


@pytest.mark.parametrize("verdict", [Verdict.FAIL, Verdict.PASS, Verdict.REVIEW])
def test_legacy_record_is_never_given_a_tier(verdict):
    result = result_with(vuln("old", "xss", verdict))
    for attributions in (None, {"old": ("I-2",)}):
        matrix = rows(result, attributions)
        assert decision(matrix["I-2"]) == ("REVIEW", "unassessed")
        (item,) = matrix["I-2"]["supporting_evidence"]
        assert (item["verdict"], item["assurance_tier"]) == (verdict.value, "not_recorded")


@pytest.mark.parametrize("tier", ["specialist_verifier", "host_contract", "llm_assessed"])
def test_family_match_alone_never_fails_an_item(tier):
    result = result_with(
        vuln("v1", "sqli", Verdict.FAIL, tier),
        vuln("v2", "api-response-fields", Verdict.FAIL, "specialist_verifier"),
    )
    matrix = checklist_matrix(result)
    by_id = {row["item_id"]: row for row in matrix["rows"]}
    assert {decision(row) for row in matrix["rows"]} == {("REVIEW", "unassessed")}
    assert by_id["I-1"]["supporting_evidence"] == [shown("v1", "sqli", "FAIL", tier)]
    # A finding of an unbound check is shown under no row and is counted, not copied.
    assert matrix["unattributed_finding_count"] == 1
    assert matrix["summary"] == {"PASS": 0, "FAIL": 0, "REVIEW": 3, "NOT_APPLICABLE": 0}


@pytest.mark.parametrize("tier", ["specialist_verifier", "host_contract", "llm_assessed"])
def test_explicit_host_attribution_fails_the_item_with_the_exact_tier(tier):
    result = result_with(
        vuln("v1", "sqli", Verdict.FAIL, tier),
        vuln("v2", "api-response-fields", Verdict.FAIL, "specialist_verifier"),
    )
    # Attribution to an id the catalog does not have is dropped, never guessed.
    matrix = checklist_matrix(result, {"v1": ("I-3", "I-99")})
    by_id = {row["item_id"]: row for row in matrix["rows"]}
    assert decision(by_id["I-3"]) == ("FAIL", tier)
    assert by_id["I-3"]["reason_code"] == "CHECKLIST_ITEM_FAILED"
    assert by_id["I-3"]["supporting_evidence"] == [shown("v1", "sqli", "FAIL", tier, "host_item")]
    # The title hint still lists it under the SQLi row, which it does not decide.
    assert decision(by_id["I-1"]) == ("REVIEW", "unassessed")
    assert by_id["I-1"]["supporting_evidence"] == [shown("v1", "sqli", "FAIL", tier)]
    assert matrix["summary"] == {"PASS": 0, "FAIL": 1, "REVIEW": 2, "NOT_APPLICABLE": 0}
    assert matrix["unattributed_finding_count"] == 1


@pytest.mark.parametrize("record", [
    vuln("v1", "sqli", Verdict.FAIL, "specialist_verifier", snapshots=()),
    vuln("v1", "sqli", Verdict.FAIL, "specialist_verifier",
         revalidation_status=RevalidationStatus.REFUTED),
    vuln("v1", "sqli", Verdict.FAIL, "specialist_verifier",
         revalidation_status=RevalidationStatus.INCONCLUSIVE),
])
def test_unbacked_or_disputed_fail_decides_no_item_even_when_attributed(record):
    matrix = checklist_matrix(result_with(record), {"v1": ("I-1",)})
    assert {decision(row) for row in matrix["rows"]} == {("REVIEW", "unassessed")}
    assert [item["attribution"] for item in matrix["rows"][0]["supporting_evidence"]] == [
        "check_family"
    ]


def test_ambiguous_check_and_shared_family_are_shown_under_no_row():
    ambiguous = checklist_matrix(
        result_with(vuln("v1", "sqli xss", Verdict.FAIL, "specialist_verifier"))
    )
    binding = checklist_binding(catalog(("SQL Injection", "Blind SQL Injection", "세션 관리")))
    shared = checklist_matrix(
        result_with(vuln("v1", "sqli", Verdict.FAIL, "specialist_verifier"), binding=binding)
    )
    for matrix in (ambiguous, shared):
        assert {decision(row) for row in matrix["rows"]} == {("REVIEW", "unassessed")}
        assert all(not row["supporting_evidence"] for row in matrix["rows"])
        assert matrix["unattributed_finding_count"] == 1


def test_inapplicable_item_is_not_applicable_even_with_an_attributed_fail():
    binding = checklist_binding(catalog())
    binding["items"][0].update(
        applicable=False, scope="app_only", inapplicable_reason="app_only_scope"
    )
    result = result_with(vuln("v1", "sqli", Verdict.FAIL, "specialist_verifier"), binding=binding)
    matrix = checklist_matrix(result, {"v1": ("I-1",)})
    assert decision(matrix["rows"][0]) == ("NOT_APPLICABLE", "not_applicable")
    assert matrix["summary"] == {"PASS": 0, "FAIL": 0, "REVIEW": 2, "NOT_APPLICABLE": 1}
    assert "| I-1 | I | SQL Injection | NOT_APPLICABLE | not_applicable |" in (
        render_report_markdown(result)
    )


def test_scope_summary_is_bounded_and_falls_back_to_the_claim_scope():
    from base_harness.report.checklist_matrix import scope_summary

    many = [dict(ANCHOR, path=f"/api/items/{n}") for n in range(6)]
    record = vuln("v1", "sqli", Verdict.FAIL, "specialist_verifier")
    wide = replace(record, assessment=replace(
        record.assessment, derived_scope={"anchors": many, "claim_scope": "verifier"}
    ))
    assert scope_summary(wide) == (
        "verifier: GET https://example.test/api/items/0; GET https://example.test/api/items/1; "
        "GET https://example.test/api/items/2; +3 more"
    )
    hostile = replace(record, assessment=replace(record.assessment, derived_scope={
        "anchors": [dict(ANCHOR, path="/a‮\x9b" + "x" * 900)], "claim_scope": "verifier",
    }))
    assert len(scope_summary(hostile)) <= 200 and not {"‮", "\x9b"} & set(
        scope_summary(hostile)
    )
    bare = replace(record, assessment=replace(
        record.assessment, derived_scope={"claim_scope": "model_claim"}
    ))
    assert scope_summary(bare) == "model_claim"
    assert scope_summary(vuln("old", "sqli", Verdict.FAIL)) == ""


def test_long_anchors_never_displace_the_claim_scope_or_each_other():
    """Three long anchors fill the cap: claim scope, all three and the count still show."""
    from base_harness.report.checklist_matrix import scope_summary

    paths = [f"/api/v{n}/" + f"segment{n}/" * 40 for n in range(5)]
    record = vuln("v1", "sqli", Verdict.FAIL, "specialist_verifier")
    record = replace(record, assessment=replace(record.assessment, derived_scope={
        "anchors": [dict(ANCHOR, path=path) for path in paths], "claim_scope": "verifier",
    }))
    text = scope_summary(record)
    assert len(text) <= 200 and text.startswith("verifier: ") and text.endswith("; +2 more")
    shown_anchors = text.removeprefix("verifier: ").removesuffix("; +2 more").split("; ")
    assert len(shown_anchors) == 3
    for n, anchor in enumerate(shown_anchors):
        assert anchor.startswith(f"GET https://example.test/api/v{n}/segment{n}/")
        assert anchor.endswith("…") and len(anchor) >= 50
    # One short anchor gives its unused room to the long ones; it is shown whole.
    mixed = replace(record, assessment=replace(record.assessment, derived_scope={
        "anchors": [dict(ANCHOR, path=paths[0]), dict(ANCHOR), dict(ANCHOR, path=paths[2])],
        "claim_scope": "verifier",
    }))
    assert "; GET https://example.test/api/items; " in scope_summary(mixed)
    assert len(scope_summary(mixed)) == 200

    base = result_with(
        record, binding=checklist_binding(catalog(("SQL Injection in payroll", "세션 관리")))
    )
    result = replace(
        base, assurance_policy=AssurancePolicy(),
        state=replace(base.state, findings=(record.finding,)),
    )
    from base_harness.run_db import _decode_public_run_result

    export = json.loads(render_report_json(result))
    revision = json.loads(_render_revision_json(**_revision_kwargs(result)))
    restored = _decode_public_run_result(json.loads(json.dumps(export)), "run", "archive")
    for matrix in (export["checklist_matrix"], revision["checklist_matrix"],
                   checklist_matrix(restored)):
        assert matrix["rows"][0]["supporting_evidence"][0]["scope_summary"] == text
    for markdown in (render_report_markdown(result), render_report_markdown(restored),
                     _render_revision_markdown(**_revision_kwargs(result))):
        assert f"sqli · FAIL · specialist_verifier · {text} |" in markdown


def test_distinct_anchors_sharing_a_long_prefix_keep_their_count():
    """Five distinct paths alike for 200+ characters: three shown and '+2 more' (not one)."""
    from base_harness.report.checklist_matrix import scope_summary
    from base_harness.run_db import _decode_public_run_result

    shared = "/api/" + "common-segment/" * 16
    assert len(shared) > 200
    anchors = [dict(ANCHOR, path=f"{shared}{n}") for n in range(5)]
    record = vuln("v1", "sqli", Verdict.FAIL, "specialist_verifier")
    record = replace(record, assessment=replace(record.assessment, derived_scope={
        "anchors": [*anchors, dict(anchors[0])], "claim_scope": "verifier",
    }))
    text = scope_summary(record)
    assert len(text) <= 200 and text.startswith("verifier: ") and text.endswith("; +2 more")
    shown_anchors = text.removeprefix("verifier: ").removesuffix("; +2 more").split("; ")
    assert len(shown_anchors) == 3
    assert all(a.startswith("GET https://example.test/api/common-segment/") and a.endswith("…")
               for a in shown_anchors)

    base = result_with(record)
    result = replace(
        base, assurance_policy=AssurancePolicy(),
        state=replace(base.state, findings=(record.finding,)),
    )
    export = json.loads(render_report_json(result))
    revision = json.loads(_render_revision_json(**_revision_kwargs(result)))
    restored = _decode_public_run_result(json.loads(json.dumps(export)), "run", "archive")
    for matrix in (export["checklist_matrix"], revision["checklist_matrix"],
                   checklist_matrix(restored)):
        assert matrix["rows"][0]["supporting_evidence"][0]["scope_summary"] == text
    for markdown in (render_report_markdown(result), render_report_markdown(restored),
                     _render_revision_markdown(**_revision_kwargs(result))):
        assert f"sqli · FAIL · specialist_verifier · {text} |" in markdown


def _revision_kwargs(result):
    return dict(
        result=result, revision=1, created_at="2026-12-01T00:02:00+00:00", note="checklist",
        binding_outcomes=(), vulnerability_outcomes=(), revalidation_entries=(),
        history=ReportHistory(run_id=result.run_id), issues=(), original_evidence={"ids": []},
    )


def test_export_and_detailed_revision_render_the_same_matrix():
    result = result_with(
        vuln("v1", "sqli", Verdict.FAIL, "llm_assessed"),
        vuln("v2", "xss", Verdict.PASS, "specialist_verifier"),
    )
    export = json.loads(render_report_json(result))
    revision = json.loads(_render_revision_json(**_revision_kwargs(result)))
    assert export["checklist_matrix"] == revision["checklist_matrix"] == checklist_matrix(result)
    assert export["checklist"] == revision["checklist"] == to_jsonable(result.checklist)
    assert export["checklist_matrix"]["title"] == CHECKLIST_MATRIX_TITLE
    # The vulnerability tally is not touched by the matrix.
    assert export["summary"]["confirmed_findings"] == 1

    for text in (render_report_markdown(result),
                 _render_revision_markdown(**_revision_kwargs(result))):
        assert text.count("## 점검 기준표 항목별 결과 (Checklist Coverage Matrix)") == 1
        section = text.split(f"## {CHECKLIST_MATRIX_TITLE}", 1)[1].split("\n## ", 1)[0]
        assert ("| item_id | section | title | verdict | assurance_tier | supporting_evidence |"
                in section)
        assert ("| I-1 | I | SQL Injection | REVIEW | unassessed | "
                f"`v1` sqli · FAIL · llm_assessed · {SCOPE} |") in section
        assert ("| I-2 | I | 크로스 사이트 스크립팅(XSS) | REVIEW | unassessed | `v2` xss · PASS · "
                f"specialist_verifier · {SCOPE} |") in section
        assert "| I-3 | I | 세션 관리 | REVIEW | unassessed | - |" in section
        # An unverified item is never worded as a pass.
        assert "통과" not in section and "양호" not in section
        assert "PASS 0 / FAIL 0 / REVIEW 3 / NOT_APPLICABLE 0" in section


def test_disjoint_scope_fail_stays_review_through_export_markdown_and_reload():
    """A specialist SQLi FAIL on /api/items does not fail the payroll control (Astra P0)."""
    record = vuln("v1", "sqli", Verdict.FAIL, "specialist_verifier")
    base = result_with(
        record, binding=checklist_binding(catalog(("SQL Injection in payroll", "세션 관리")))
    )
    result = replace(
        base, assurance_policy=AssurancePolicy(),
        state=replace(base.state, findings=(record.finding,)),
    )
    export = json.loads(render_report_json(result))
    assert export["assurance_policy"] is not None
    payroll = export["checklist_matrix"]["rows"][0]
    assert (payroll["title"], *decision(payroll)) == (
        "SQL Injection in payroll", "REVIEW", "unassessed"
    )
    # The verified unit is visible, so a reviewer can see it is not the payroll endpoint.
    assert payroll["supporting_evidence"] == [shown("v1", "sqli", "FAIL", "specialist_verifier")]
    assert export["checklist_matrix"]["summary"]["FAIL"] == 0
    assert export["summary"]["confirmed_findings"] == 1  # the finding itself is still a FAIL

    row = ("| I-1 | I | SQL Injection in payroll | REVIEW | unassessed | "
           f"`v1` sqli · FAIL · specialist_verifier · {SCOPE} |")
    assert row in render_report_markdown(result)
    assert row in _render_revision_markdown(**_revision_kwargs(result))
    revision = json.loads(_render_revision_json(**_revision_kwargs(result)))
    assert revision["checklist_matrix"] == export["checklist_matrix"]

    from base_harness.run_db import _decode_public_run_result

    restored = _decode_public_run_result(json.loads(json.dumps(export)), "run", "archive")
    assert checklist_matrix(restored) == export["checklist_matrix"]
    assert json.loads(render_report_json(restored))["checklist_matrix"] == (
        export["checklist_matrix"]
    )
    assert row in render_report_markdown(restored)


def test_control_and_format_characters_never_reach_a_report_or_the_planner():
    hostile = "Ti\x9btle‮​ SQL\tInjection"
    bound = catalog((hostile, "세션 관리"))
    assert bound.items[0].title == hostile  # the core keeps what the PDF said
    binding = checklist_binding(bound)
    assert binding["items"][0]["title"] == "Title SQL Injection"
    result = result_with(binding=binding)
    for text in (render_report_json(result), render_report_markdown(result),
                 json.dumps(planner_checklist_status(bound), ensure_ascii=False)):
        assert not {"\x9b", "‮", "​"} & set(text)


def test_runs_without_a_checklist_keep_their_bytes():
    # legacy/export.md carries the Iter7 report layout re-pin (see test_contracts.py).
    current = legacy_renderings()
    for name, text in current.items():
        assert text == (LEGACY / name).read_text(encoding="utf-8"), name
        assert "checklist" not in text and "점검 기준표" not in text
    assert checklist_matrix(legacy_result()) is None


# --------------------------------------------------------------------------- planner bound


def test_planner_status_is_bounded_fenced_and_carries_ids_only():
    assert planner_checklist_status(None) is None
    status = planner_checklist_status(catalog())
    digest = catalog().catalog_digest
    assert status["catalog"] == digest[:12] and status["target_kind"] == "web"
    assert status["open_items"] == (
        f"<<<CHECKLIST_DATA {digest[:16]}>>>\n"
        '{"item_ids":["I-1","I-2","I-3"],"open":3}\n'
        f"<<<END_CHECKLIST_DATA {digest[:16]}>>>"
    )
    serialized = json.dumps(status, ensure_ascii=False)
    assert not any(title in serialized for title in (*TITLES, "Description"))

    item = catalog().items[0]
    large = cp.ChecklistCatalog("big.pdf", FAKE_SHA, 200, "web", tuple(
        replace(item, item_id=f"I-{n}", number=str(n), title="T" * 4000) for n in range(1, 513)
    ))
    bounded = planner_checklist_status(large)
    assert len(json.dumps(bounded, ensure_ascii=False).encode()) <= 1536
    assert '"open":512' in bounded["open_items"] and "TTTT" not in bounded["open_items"]


# --------------------------------------------------------------------------- end to end


class _Api(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"name": "fixture"}).encode()
        # No Date or Server header: the worker's tool output is compared across two runs.
        self.send_response_only(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class _Model:
    """Planner: one intent, then complete. Worker: one GET, then a final text. Records input."""

    def __init__(self, base):
        self.base, self.sent = base, False
        self.planner_rounds: list[tuple[str, dict]] = []
        self.worker_calls: list[tuple[str, str]] = []

    def complete(self, messages, tools):
        try:
            state = json.loads(messages[-1].content)
        except (TypeError, ValueError):
            state = None
        if isinstance(state, dict) and state.get("mode") == "finalize":
            return ModelResponse(Message("assistant", json.dumps(
                {"summary": "done", "objective_outcome": "achieved"})), FinishReason.STOP)
        if isinstance(state, dict) and "round_index" in state:
            self.planner_rounds.append((messages[0].content, state))
            if state["round_index"] == 1:
                reply = {"action": "continue", "summary": "probe", "intents": [{
                    "id": "probe", "profile_id": "general", "intent": "probe",
                    "target": f"{self.base}/", "task": "look", "instructions": "GET the profile",
                    "max_steps": 3, "max_tool_calls": 1,
                }]}
            else:
                reply = {"action": "complete", "proposed_outcome": "achieved",
                         "summary": "done", "intents": []}
            return ModelResponse(Message("assistant", json.dumps(reply)), FinishReason.STOP)
        self.worker_calls.append((
            json.dumps(to_jsonable(tuple(messages)), ensure_ascii=False, sort_keys=True),
            json.dumps(to_jsonable(tools), ensure_ascii=False, sort_keys=True),
        ))
        if tools and not self.sent:
            self.sent = True
            return ModelResponse(Message("assistant", tool_calls=(ToolCall(
                "get-profile", "http_request", {"url": f"{self.base}/api/profile/7"}),
            )), FinishReason.TOOL_CALLS)
        return ModelResponse(Message("assistant", "profile read"), FinishReason.STOP)


@contextmanager
def _target():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Api)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", f"127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def _closed_copy(result, folder: Path) -> Path:
    """A checkpointed copy of the run archive in another folder."""
    folder.mkdir()
    archive = folder / "run.sqlite3"
    with closing(sqlite3.connect(result.events_path)) as db:
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    shutil.copyfile(result.events_path, archive)
    return archive


def _published(archive: Path) -> tuple[dict, str]:
    with closing(sqlite3.connect(archive)) as db:
        raw, markdown = db.execute(
            "SELECT json,markdown FROM public_reports WHERE revision=0"
        ).fetchone()
    return json.loads(raw), markdown.decode() if isinstance(markdown, bytes) else markdown


def _normalized(calls, result):
    """Worker input with the per-run values (run id, fence boundary, latency) replaced."""
    out = []
    for messages, tools in calls:
        for token in set(re.findall(r"trust_boundary=([0-9a-f]{16})", messages)):
            messages = messages.replace(token, "BOUNDARY")
        messages = re.sub(r"\(\d+ ms\)", "(N ms)", messages.replace(result.run_id, "RUN"))
        out.append((messages, tools))
    return out


def test_run_binds_the_checklist_without_changing_settlement_or_worker_input(tmp_path, poppler):
    (tmp_path / "with").mkdir()
    (tmp_path / "with" / "criteria.pdf").write_bytes(FAKE)
    runs = {}
    with _target() as (base, host):
        for name, extra in (("with", {"checklist_pdf": "criteria.pdf"}), ("without", {})):
            cfg = load_experiment(write_experiment(
                tmp_path / name, worker_profiles=["general"],
                target={"base_url": base + "/", "allowed_hosts": [host]}, **extra,
            ))
            model = _Model(base)
            result = run_experiment(cfg, capture_model_exchanges=False, model=model,
                                    out_dir=tmp_path / name / "out")
            runs[name] = (result, model)
    (bound, bound_model), (plain, plain_model) = runs["with"], runs["without"]

    # Zero settlement authority: same outcome, exit code and decision on the same evidence.
    assert (bound.objective_outcome, bound.exit_code, bound.status, bound.stop_reason) == (
        plain.objective_outcome, plain.exit_code, plain.status, plain.stop_reason
    )
    stable = ("assessment", "objective_outcome", "reason", "status", "stop_reason",
              "validations")
    assert {key: bound.settlement.get(key) for key in stable} == {
        key: plain.settlement.get(key) for key in stable
    }
    assert set(bound.settlement) == set(plain.settlement)
    assert "checklist" not in json.dumps(to_jsonable(bound.settlement))

    # The run directory records what was bound, and the PDF itself is not copied.
    effective = json.loads(bound.effective_config_path.read_text("utf-8"))
    assert effective["checklist_pdf"] == summary("config")
    frozen = json.loads((bound.run_dir / "checklist_catalog.json").read_text("utf-8"))
    assert frozen["catalog_digest"] == catalog().catalog_digest
    assert not list(bound.run_dir.rglob("*.pdf"))
    plain_effective = json.loads(plain.effective_config_path.read_text("utf-8"))
    assert "checklist_pdf" not in plain_effective
    assert not (plain.run_dir / "checklist_catalog.json").exists()

    # Planner: one bounded data block in the user payload; messages[0] is the same text.
    assert len(bound_model.planner_rounds) == len(plain_model.planner_rounds) == 2
    for (system, state), (plain_system, plain_state) in zip(
        bound_model.planner_rounds, plain_model.planner_rounds, strict=True
    ):
        assert system == plain_system
        assert state["checklist_status"] == planner_checklist_status(catalog())
        assert len(json.dumps(state["checklist_status"]).encode()) <= 1536
        assert "checklist_status" not in plain_state
        assert set(state) - set(plain_state) == {"checklist_status"}

    # Workers: identical serialized messages and tool schemas, and no trace of the checklist.
    assert bound_model.worker_calls and len(bound_model.worker_calls) == len(
        plain_model.worker_calls
    )
    assert _normalized(bound_model.worker_calls, bound) == _normalized(
        plain_model.worker_calls, plain
    )
    for messages, tools in bound_model.worker_calls:
        for trace in ("checklist_status", "CHECKLIST_DATA", catalog().catalog_digest[:12]):
            assert trace not in messages + tools

    # Published report, read back from a closed copy of the archive in another folder.
    archive = _closed_copy(bound, tmp_path / "copy-with")
    report, markdown = _published(archive)
    matrix = report["checklist_matrix"]
    assert report["checklist"]["catalog_digest"] == catalog().catalog_digest
    assert (matrix["pdf_sha256"], matrix["catalog_digest"]) == (
        FAKE_SHA, catalog().catalog_digest
    )
    assert [(row["item_id"], row["title"], row["verdict"], row["assurance_tier"])
            for row in matrix["rows"]] == [
        (f"I-{n}", title, "REVIEW", "unassessed") for n, title in enumerate(TITLES, 1)
    ]
    assert matrix["summary"] == {"PASS": 0, "FAIL": 0, "REVIEW": 3, "NOT_APPLICABLE": 0}
    assert f"## {CHECKLIST_MATRIX_TITLE}" in markdown
    assert "checklist" not in json.dumps(report["objective"].get("metadata", {}))
    # Reload: the restored result re-derives the published matrix from its own records.
    restored = RunDB(archive).result(bound.run_id)
    assert checklist_matrix(restored) == matrix
    assert json.loads(render_report_json(restored))["checklist_matrix"] == matrix

    plain_report, plain_markdown = _published(_closed_copy(plain, tmp_path / "copy-without"))
    assert "checklist" not in plain_report and "checklist_matrix" not in plain_report
    assert CHECKLIST_MATRIX_TITLE not in plain_markdown
    assert RunDB(tmp_path / "copy-without" / "run.sqlite3").result(plain.run_id).checklist is None
    # Apart from the two checklist keys, both runs publish the same set of report fields.
    assert set(report) - set(plain_report) == {"checklist", "checklist_matrix"}
    assert set(plain_report) <= set(report)
    assert os.path.basename(bound.events_path) == "run.sqlite3"
