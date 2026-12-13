"""Opened-file bounds and local-filesystem publication recovery for stored revision exports."""

import errno
import fcntl
import io
import json
import os
import signal
import subprocess
import sys
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Event
from zipfile import ZipFile

import pytest
from test_revision_views import disk  # noqa: F401

from base_harness.errors import RevisionReadError
from base_harness.report import exporter, revision_export, revision_view


def export(run, limit=1 << 20, fmt="json"):
    return revision_export.export_report_revision(run, "run_one", 1, fmt, limit, False)


@pytest.mark.parametrize("case", ["large", "history", "growth", "changed"])
def test_input_fd_size_and_bounded_growth_read(disk, monkeypatch, case):  # noqa: F811
    root, history, archive, _ = disk
    run = root / "run_one"
    limit = archive.stat().st_size
    target = history if case == "history" else archive
    if case in ("large", "history"):
        target.write_bytes(b"x" * (limit + 1))
    elif case == "changed":
        limit += 100
    initial = target.stat()
    fdopen = os.fdopen
    decode = revision_view._decode_json
    reads = []
    parsed = []

    @contextmanager
    def watch(fd, *args, **kwargs):
        with fdopen(fd, *args, **kwargs) as stream:
            if os.fstat(fd).st_ino != initial.st_ino:
                yield stream
                return
            # This is the exact file opened by the loader, after its first fstat.
            if case in ("growth", "changed"):
                with target.open("ab") as writer:
                    writer.write(b"x" * (1 if case == "changed" else 20_000))

            class Reader:
                def read(self, n=-1):
                    data = stream.read(n)
                    reads.append((n, len(data)))
                    return data

            yield Reader()

    def count(data):
        parsed.append(len(data))
        return decode(data)

    monkeypatch.setattr(os, "fdopen", watch)
    monkeypatch.setattr(revision_view, "_decode_json", count)
    with pytest.raises(RevisionReadError) as err:
        export(run, limit)
    assert err.value.status == (422 if case == "changed" else 413)
    assert reads == (
        [(initial.st_size + 1, initial.st_size + 1)] if case in ("growth", "changed") else []
    )
    assert parsed == ([] if case == "history" else [history.stat().st_size])
    assert not (run / "exports").exists()


def test_expanded_member_sum_is_an_independent_boundary(disk):  # noqa: F811
    root, history, archive, report = disk
    run = root / "run_one"
    report["evidence_snapshots"][0]["masked_transaction"]["padding"] = "z" * 16_384
    archive.write_text(json.dumps(report))
    good = export(run, fmt="evidence_zip")
    with ZipFile(io.BytesIO(good)) as z:
        expanded = sum(m.file_size for m in z.infolist())
    assert max(len(good), history.stat().st_size, archive.stat().st_size) < expanded - 1
    assert export(run, expanded, "evidence_zip") == good
    output = run / "exports/rev-0001/run_one.rev-0001.evidence.zip"
    before = output.stat().st_mtime_ns
    with pytest.raises(RevisionReadError) as err:
        export(run, expanded - 1, "evidence_zip")
    assert (err.value.status, err.value.code) == (413, "export_too_large")
    assert output.read_bytes() == good and output.stat().st_mtime_ns == before


def test_killed_publisher_recovery_excludes_active_and_unowned_files(disk, monkeypatch):  # noqa: F811
    root, _, _, _ = disk
    run = root / "run_one"
    good = export(run)
    folder = run / "exports/rev-0001"
    final = folder / "run_one.rev-0001.json"
    pending = folder / ".revision-export.pending"
    code = """import os,signal,sys
from pathlib import Path
from base_harness.report import revision_export as m
m.os.replace=lambda *a,**kw:os.kill(os.getpid(),signal.SIGKILL)
m.export_report_revision(Path(sys.argv[1]),"run_one",1,"json",1<<20,False)
"""
    child = subprocess.run([sys.executable, "-c", code, str(run)], timeout=10, check=False)
    assert child.returncode == -signal.SIGKILL and pending.read_bytes() == good
    assert final.read_bytes() == good
    legacy = folder / ".0123456789abcdef0123456789abcdef.tmp"
    legacy.write_bytes(b"uncoordinated writer")
    assert (
        export(run) == good
        and not pending.exists()
        and legacy.read_bytes() == b"uncoordinated writer"
    )

    blocked = Event()
    original = fcntl.flock
    with revision_view.open_directory(folder) as owner:
        original(owner, fcntl.LOCK_EX)
        pending.write_bytes(b"active writer")

        def contend(fd, op):
            try:
                original(fd, op | fcntl.LOCK_NB)
            except BlockingIOError:
                blocked.set()
                original(fd, op)

        monkeypatch.setattr(fcntl, "flock", contend)
        with ThreadPoolExecutor(1) as pool:
            waiting = pool.submit(export, run)
            try:
                assert blocked.wait(5)
                assert pending.read_bytes() == b"active writer"
            finally:
                original(owner, fcntl.LOCK_UN)
            assert waiting.result(timeout=5) == good
    assert not pending.exists()
    outside = root / "other-run"
    outside.write_bytes(b"private")
    for make_link in (lambda: pending.symlink_to(outside), lambda: os.link(outside, pending)):
        make_link()
        with pytest.raises(RevisionReadError) as err:
            export(run)
        assert err.value.code == "unsafe_export_path" and outside.read_bytes() == b"private"
        pending.unlink()


def test_directory_sync_failure_after_replace_reports_uncertain_durability(disk, monkeypatch):  # noqa: F811
    root, _, archive, report = disk
    run = root / "run_one"
    old = export(run)
    folder = run / "exports/rev-0001"
    report["note"] = "new content"
    archive.write_text(json.dumps(report))
    sync = os.fsync
    order = []
    known = {
        p.stat().st_ino: label
        for p, label in [(run, "run"), (folder.parent, "exports"), (folder, "revision")]
    }

    def fail_final(fd):
        label = known.get(os.fstat(fd).st_ino, "file")
        order.append(label)
        if label == "revision":
            raise OSError(errno.EIO, "fixture")
        sync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_final)
        with pytest.raises(RevisionReadError) as err:
            export(run)
    assert (err.value.status, err.value.code) == (500, "export_failed")
    assert order == ["run", "exports", "file", "revision"]
    published = (folder / "run_one.rev-0001.json").read_bytes()
    assert old != published and json.loads(published)["note"] == "new content"
    assert export(run) == published and not (folder / ".revision-export.pending").exists()


def test_input_limit_checks_the_open_inode_after_path_replacement(tmp_path, monkeypatch):
    source = tmp_path / "archive"
    source.write_bytes(b"large-old-file")
    new = tmp_path / "replacement"
    new.write_bytes(b"safe")
    with revision_view.open_directory(tmp_path) as parent:
        open_file = os.open

        def swapped(name, flags, *, dir_fd):
            fd = open_file(name, flags, dir_fd=dir_fd)
            new.replace(source)
            return fd

        with monkeypatch.context() as patch:
            patch.setattr(os, "open", swapped)

            def unexpected_body_read(*args, **kwargs):
                pytest.fail("Source exceeded its size limit before pathname replacement")

            patch.setattr(os, "fdopen", unexpected_body_read)
            with pytest.raises(RevisionReadError) as err:
                revision_view._read_bytes(parent, "archive", 4)
            assert err.value.status == 413
        assert revision_view._read_bytes(parent, "archive", 4) == b"safe"


@pytest.mark.parametrize("approval", [False, True])
def test_huge_json_scalar_fails_without_materializing_output(tmp_path, monkeypatch, approval):
    schema = revision_export.APPROVAL_REPORT_SCHEMA if approval else "regular"
    trace = {"schema_version": schema, "value": "\n" * (4 << 20)}
    monkeypatch.setattr(revision_export, "load_revision_view", lambda *a, **kw: trace)
    tracemalloc.start()
    try:
        with pytest.raises(RevisionReadError) as error:
            export(tmp_path, 1024)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert error.value.status == 413
    assert peak < 1 << 20
    assert not (tmp_path / "exports").exists()


def test_zip_final_size_includes_central_directory_and_member_limit(tmp_path, monkeypatch):
    def trace(*a, **kw):
        return {"run_id": "run_one", "schema_version": revision_export.APPROVAL_REPORT_SCHEMA,
                "work_records": {"r": {"evidence": [
                    {"key": str(i), "data": {}} for i in range(20)
                ]}}}

    monkeypatch.setattr(revision_export, "load_revision_view", trace)
    data = export(tmp_path, fmt="evidence_zip")
    with ZipFile(io.BytesIO(data)) as zipped:
        assert len(data) > sum(m.file_size for m in zipped.infolist())
    assert export(tmp_path, len(data), "evidence_zip") == data
    assert export(tmp_path, len(data) + 1, "evidence_zip") == data
    with pytest.raises(RevisionReadError) as error:
        export(tmp_path, len(data) - 1, "evidence_zip")
    assert error.value.status == 413
    monkeypatch.setattr(exporter, "_MAX_ZIP_MEMBERS", 21)
    assert export(tmp_path, fmt="evidence_zip") == data
    monkeypatch.setattr(exporter, "_MAX_ZIP_MEMBERS", 20)
    with pytest.raises(RevisionReadError) as error:
        export(tmp_path, fmt="evidence_zip")
    assert error.value.status == 413
    folder = tmp_path / "exports/rev-0001"
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == {
        "run_one.rev-0001.evidence.zip": data
    }

def test_streamed_json_keeps_pretty_and_canonical_bytes_across_chunks():
    value = {"z": ["한글😀\n\r\t\"\"\\" * 3000, {}, [], True, None, 1.25], "a": 2}
    pretty = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
    compact = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    assert b"".join(exporter._json_chunks(value)) == pretty
    assert b"".join(exporter._json_chunks(value, canonical=True)) == compact
