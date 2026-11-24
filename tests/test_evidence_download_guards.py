"""Download guards for public CSV and Markdown exports, one violated condition per case.

Each guard below has its own contract. The rejection fixtures change exactly one property of
an otherwise valid artifact, and every case first shows that the untouched artifact is served.
A guard that is removed on its own is therefore detected by its own case, and an implementation
that rejects everything is detected by the allow control.

Contracts (docs/api/server.md, download boundary):
  C1  Markdown is served only from the run's registered report path.
  C2  Markdown must carry the registered report header with the matching run ID.
  C3  CSV must use exactly the built-in column list, in order.
  C4  Every CSV row must belong to the requested run.
Public text policy: host paths in free narrative are replaced, structured HTTP target and quote
fields keep their paths, and `auth_context_id` is public only in the approved `ctx-N` form.

All inputs are synthetic and offline; no scanner, verifier or evidence linking runs here.
"""

from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest

from base_harness.types import CSV_COLUMNS, ExportArtifact, ExportFormat
from tests.test_reporter_workflow import stack  # noqa: F401  (reused loopback run fixture)

GENERIC_ERROR = {"error": {"code": "invalid_export", "message": "unreadable export"}}


@pytest.fixture
def served(stack):  # noqa: F811
    """Two settled scripted runs behind a loopback server (from test_reporter_workflow)."""
    return stack


def _serve(manager, client, monkeypatch, fmt: ExportFormat, path: Path):
    artifact = ExportArtifact(format=fmt, path=str(path))
    monkeypatch.setattr(manager, "export_run", lambda *_: artifact)
    return client.get("/runs/run_one/exports/" + fmt.value)


def _assert_rejected(response, source: Path, before: bytes, marker: str) -> None:
    assert response.status_code == 500
    assert response.json() == GENERIC_ERROR
    assert marker not in response.text
    assert source.read_bytes() == before  # the rejected artifact is not modified


def _registered_markdown(manager) -> Path:
    return Path(manager.export_run("run_one", ExportFormat.MARKDOWN).path)


def _csv_rows(manager) -> list[list[str]]:
    source = Path(manager.export_run("run_one", ExportFormat.CSV).path)
    return list(csv.reader(io.StringIO(source.read_text(encoding="utf-8"))))


def _write_csv(path: Path, rows: list[list[str]]) -> bytes:
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(rows)
    path.write_text(buf.getvalue(), encoding="utf-8")
    return path.read_bytes()


def test_c1_markdown_outside_registered_path_is_rejected(served, monkeypatch):
    """C1: a well-formed report copied to another path in the run directory is not served."""
    manager, client, run_dir = served
    registered = _registered_markdown(manager)
    allowed = _serve(manager, client, monkeypatch, ExportFormat.MARKDOWN, registered)
    assert allowed.status_code == 200 and "`run_one`" in allowed.text

    copy = run_dir / "copied-report.md"
    body = registered.read_text(encoding="utf-8") + "\nguard-marker-c1\n"
    copy.write_text(body, encoding="utf-8")
    before = copy.read_bytes()
    # Header and run ID are still valid: only the path condition is violated.
    assert body.splitlines()[0] == registered.read_text(encoding="utf-8").splitlines()[0]
    response = _serve(manager, client, monkeypatch, ExportFormat.MARKDOWN, copy)
    _assert_rejected(response, copy, before, "guard-marker-c1")


def test_c2_markdown_header_mismatch_at_registered_path_is_rejected(served, monkeypatch):
    """C2: the registered file with an unknown title line is not served."""
    manager, client, _ = served
    registered = _registered_markdown(manager)
    lines = registered.read_text(encoding="utf-8").splitlines()
    allowed = _serve(manager, client, monkeypatch, ExportFormat.MARKDOWN, registered)
    assert allowed.status_code == 200

    registered.write_text(
        "\n".join(["# guard-marker-c2 report", *lines[1:]]) + "\n", encoding="utf-8"
    )
    before = registered.read_bytes()
    response = _serve(manager, client, monkeypatch, ExportFormat.MARKDOWN, registered)
    _assert_rejected(response, registered, before, "guard-marker-c2")


def test_c2_markdown_run_id_mismatch_at_registered_path_is_rejected(served, monkeypatch):
    """C2: the registered file whose identity line names another run is not served."""
    manager, client, _ = served
    registered = _registered_markdown(manager)
    text = registered.read_text(encoding="utf-8")
    identity = "- **실행 ID:** `run_one`"
    assert identity in text.splitlines()[1:8]
    allowed = _serve(manager, client, monkeypatch, ExportFormat.MARKDOWN, registered)
    assert allowed.status_code == 200

    registered.write_text(
        text.replace(identity, "- **실행 ID:** `run_two`", 1) + "guard-marker-c2b\n",
        encoding="utf-8",
    )
    before = registered.read_bytes()
    response = _serve(manager, client, monkeypatch, ExportFormat.MARKDOWN, registered)
    _assert_rejected(response, registered, before, "guard-marker-c2b")


def test_c3_csv_with_reordered_columns_is_rejected(served, monkeypatch):
    """C3: same columns and same run, but two columns swapped in header and rows."""
    manager, client, run_dir = served
    rows = _csv_rows(manager)
    assert rows[0] == list(CSV_COLUMNS)
    target = run_dir / "custom.csv"
    _write_csv(target, rows)
    assert _serve(manager, client, monkeypatch, ExportFormat.CSV, target).status_code == 200

    i, j = CSV_COLUMNS.index("title"), CSV_COLUMNS.index("target")
    swapped = []
    for row in rows:
        row = list(row)
        row[i], row[j] = row[j], row[i]
        swapped.append(row)
    swapped[1][CSV_COLUMNS.index("rationale")] = "guard-marker-c3"
    # Every row still starts with the requested run ID: only the column order differs.
    assert all(row[0] == "run_one" for row in swapped[1:])
    before = _write_csv(target, swapped)
    response = _serve(manager, client, monkeypatch, ExportFormat.CSV, target)
    _assert_rejected(response, target, before, "guard-marker-c3")


def test_c4_csv_row_from_another_run_is_rejected(served, monkeypatch):
    """C4: exact built-in header, but one row belongs to a different run."""
    manager, client, run_dir = served
    rows = _csv_rows(manager)
    target = run_dir / "custom.csv"
    _write_csv(target, rows)
    assert _serve(manager, client, monkeypatch, ExportFormat.CSV, target).status_code == 200

    rows[-1][0] = "run_two"
    rows[-1][CSV_COLUMNS.index("rationale")] = "guard-marker-c4"
    assert rows[0] == list(CSV_COLUMNS)
    before = _write_csv(target, rows)
    response = _serve(manager, client, monkeypatch, ExportFormat.CSV, target)
    _assert_rejected(response, target, before, "guard-marker-c4")


def test_csv_narrative_paths_and_context_ids_follow_public_policy(served, monkeypatch):
    """Narrative host paths and free-form context IDs are hidden; HTTP fields keep paths."""
    manager, client, run_dir = served
    rows = _csv_rows(manager)
    col = {name: CSV_COLUMNS.index(name) for name in CSV_COLUMNS}
    row = rows[1]
    row[col["target"]] = "http://127.0.0.1:18080/etc/passwd"
    row[col["evidence_quotes"]] = "/response/body/text: root:x:0:0:/etc/passwd"
    row[col["rationale"]] = (
        "read /etc/hosts-marker during review; "
        "auth_context_id=free-form-marker; auth_context_id=ctx-7"
    )
    target = run_dir / "policy.csv"
    _write_csv(target, rows)
    response = _serve(manager, client, monkeypatch, ExportFormat.CSV, target)
    assert response.status_code == 200
    served = list(csv.DictReader(io.StringIO(response.text)))[0]
    assert served["target"] == "http://127.0.0.1:18080/etc/passwd"
    assert served["evidence_quotes"] == "/response/body/text: root:x:0:0:/etc/passwd"
    rationale = served["rationale"]
    assert "/etc/hosts-marker" not in rationale and "[path]" in rationale
    assert "free-form-marker" not in rationale
    assert "auth_context_id=ctx-7" in rationale
    assert "read" in rationale and "during review" in rationale
