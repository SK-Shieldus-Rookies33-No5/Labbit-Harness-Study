"""open_closed_exchange_db: reading a closed exchange archive without writing next to it.

Contract (owner: base_harness.model.exchanges):

- a closed archive is read with no file created, changed or touched, also where the directory
  and the file are read-only;
- a non-empty -wal or -journal next to the file a symlink leads to, or next to the path as
  given, is refused, so a commit that only lives in the write-ahead log is never read stale;
- the connection cannot write, and only schema version 1 is accepted;
- read_exchanges keeps reading a run that is still being written; closed_archive=True is opt-in.

Contract (owner: base_harness.run_db_cli, `model-exchanges`):

- `--closed` is that opt-in for the operator: same JSON as the default reader, nothing created;
- a refusal is exit code 1 with one `run-db:` line on stderr and nothing on stdout, never a
  traceback; pending writes name the sidecar, an unknown schema is told apart from damage;
- the named sidecar is outside input: control characters in it are shown as escapes, so a
  directory name cannot add a second stderr line;
- without `--closed` the command behaves as before, including its single error message and
  which exceptions it leaves uncaught.

Archives are written by the real ExchangeCapture, so they are WAL databases as in production.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from base_harness.model.exchanges import (
    ExchangeArchiveNotClosedError,
    ExchangeCapture,
    ExchangeSchemaError,
    LogicalCall,
    open_closed_exchange_db,
    read_exchanges,
)
from base_harness.run_db_cli import main

needs_file_modes = pytest.mark.skipif(
    os.geteuid() == 0, reason="root ignores the read-only modes this test relies on"
)


def write_archive(run_dir: Path, calls: int = 2) -> Path:
    capture = ExchangeCapture(run_dir)
    for n in range(calls):
        call = LogicalCall(capture, "worker", f"call-{n}")
        call.request(b'{"tools": []}')
        call.response("received", 200, None, b"{}")
    path = run_dir / "private" / "model_exchanges.sqlite3"
    assert path.read_bytes()[18:20] == b"\x02\x02"  # WAL, as a live run leaves it
    assert os.listdir(path.parent) == [path.name]  # closed: no sidecar left behind
    return path


def tree(root: Path) -> dict:
    """Every path under root with its size, mtime and bytes: equal trees mean nothing changed."""
    return {
        str(p.relative_to(root)): (
            p.lstat().st_size,
            p.lstat().st_mtime_ns,
            p.read_bytes() if p.is_file() and not p.is_symlink() else None,
        )
        for p in sorted(root.rglob("*"))
    }


def call_ids(path: Path) -> list[str]:
    with closing(open_closed_exchange_db(path)) as db:
        return [r[0] for r in db.execute("SELECT logical_call_id FROM attempts ORDER BY seq")]


def states(path: Path) -> list[str]:
    with closing(open_closed_exchange_db(path)) as db:
        return [r[0] for r in db.execute("SELECT response_state FROM attempts ORDER BY seq")]


def read_only(*paths: Path):
    """Context manager: directories 0500 and files 0400, restored on exit."""

    class _Locked:
        def __enter__(self):
            self.modes = [p.stat().st_mode for p in paths]
            for p in paths:
                p.chmod(0o500 if p.is_dir() else 0o400)

        def __exit__(self, *exc):
            for p, mode in zip(reversed(paths), reversed(self.modes), strict=True):
                p.chmod(mode)

    return _Locked()


def test_closed_archive_is_read_without_creating_or_touching_any_file(tmp_path):
    path = write_archive(tmp_path)
    before = tree(tmp_path)

    assert call_ids(path) == ["call-0", "call-1"]

    assert tree(tmp_path) == before


def test_plain_read_only_connection_is_what_leaves_sidecars(tmp_path):
    # The reason the opener exists: the same read through mode=ro alone writes next to the archive.
    path = write_archive(tmp_path)

    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("SELECT count(*) FROM attempts").fetchone()
        assert set(os.listdir(path.parent)) > {path.name}


@needs_file_modes
def test_closed_archive_is_read_in_a_read_only_directory(tmp_path):
    path = write_archive(tmp_path)

    with read_only(path, path.parent, tmp_path):
        before = tree(tmp_path)
        # Without immutable=1 SQLite needs the -shm it cannot create here.
        with (
            closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as plain,
            pytest.raises(sqlite3.OperationalError),
        ):
            plain.execute("SELECT count(*) FROM attempts").fetchone()

        assert call_ids(path) == ["call-0", "call-1"]
        assert tree(tmp_path) == before


def test_connection_cannot_write(tmp_path):
    path = write_archive(tmp_path)
    before = tree(tmp_path)

    with closing(open_closed_exchange_db(path)) as db:
        with pytest.raises(sqlite3.OperationalError):
            db.execute("UPDATE attempts SET response_state='tampered'")
        with pytest.raises(sqlite3.OperationalError):
            db.execute("CREATE TABLE other (x)")

    assert tree(tmp_path) == before


@pytest.mark.parametrize("suffix", ["-wal", "-journal"])
def test_non_empty_sidecar_is_refused_and_an_empty_one_is_not(tmp_path, suffix):
    path = write_archive(tmp_path)
    sidecar = path.with_name(path.name + suffix)

    sidecar.write_bytes(b"")
    assert call_ids(path) == ["call-0", "call-1"]  # allowed: nothing is pending in it

    sidecar.write_bytes(b"\0" * 32)
    before = tree(tmp_path)
    with pytest.raises(ExchangeArchiveNotClosedError) as refused:
        open_closed_exchange_db(path)
    assert refused.value.sidecar == sidecar
    assert str(sidecar) in str(refused.value)
    assert tree(tmp_path) == before


def link_elsewhere(tmp_path: Path, run_dir: Path, path: Path, directory: bool) -> Path:
    """A path that reaches the archive only through a symlink placed in another directory."""
    aliases = tmp_path / "aliases"
    aliases.mkdir()
    if directory:
        (aliases / "run").symlink_to(run_dir, target_is_directory=True)
        return aliases / "run" / "private" / path.name
    link = aliases / "exchanges.sqlite3"
    link.symlink_to(path)
    return link


@pytest.mark.parametrize("directory", [False, True], ids=["file-symlink", "directory-symlink"])
def test_commit_held_in_the_wal_behind_a_symlink_is_refused_not_read_stale(tmp_path, directory):
    run_dir = tmp_path / "run"
    path = write_archive(run_dir)
    link = link_elsewhere(tmp_path, run_dir, path, directory)
    wal = path.with_name(path.name + "-wal")

    assert states(link) == ["received", "received"]  # allowed: a symlink to a closed archive

    with closing(sqlite3.connect(path)) as writer:
        # Committed, but only in the write-ahead log while this connection stays open.
        with writer:
            writer.execute("UPDATE attempts SET response_state='rewritten'")
        assert wal.stat().st_size > 0
        before = tree(tmp_path)
        # Reading the main file alone would still answer "received".
        for given in (link, path):
            with pytest.raises(ExchangeArchiveNotClosedError) as refused:
                open_closed_exchange_db(given)
            assert refused.value.sidecar == wal.resolve()
        assert tree(tmp_path) == before

    # Closed again (checkpointed): the commit is what a reader now sees, through either path.
    assert not wal.exists()
    assert states(link) == states(path) == ["rewritten", "rewritten"]


def test_pending_sidecar_next_to_the_symlink_itself_is_refused(tmp_path):
    run_dir = tmp_path / "run"
    path = write_archive(run_dir)
    link = link_elsewhere(tmp_path, run_dir, path, directory=False)
    sidecar = link.with_name(link.name + "-journal")
    sidecar.write_bytes(b"\0" * 32)

    with pytest.raises(ExchangeArchiveNotClosedError) as refused:
        open_closed_exchange_db(link)

    assert refused.value.sidecar == sidecar
    assert call_ids(path) == ["call-0", "call-1"]  # the archive's own path is unaffected


def _absent(path):
    path.unlink()


def _dangling_symlink(path):
    path.unlink()
    path.symlink_to(path.with_name("absent.sqlite3"))


def _directory(path):
    path.unlink()
    path.mkdir()


@pytest.mark.parametrize("damage", [_absent, _dangling_symlink, _directory])
def test_path_that_is_not_a_file_raises_oserror_and_creates_nothing(tmp_path, damage):
    path = write_archive(tmp_path)
    damage(path)
    before = tree(tmp_path)

    with pytest.raises(OSError) as refused:
        open_closed_exchange_db(path)

    assert not isinstance(refused.value, ExchangeArchiveNotClosedError)
    assert tree(tmp_path) == before


def test_other_databases_are_told_apart_from_unreadable_files(tmp_path):
    path = write_archive(tmp_path)

    path.write_bytes(b"not a database" * 100)
    with pytest.raises(sqlite3.DatabaseError) as unreadable:
        open_closed_exchange_db(path)
    assert not isinstance(unreadable.value, ExchangeSchemaError)

    path.unlink()
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE attempts (x)")  # a database, but user_version is not 1
    with pytest.raises(ExchangeSchemaError):
        open_closed_exchange_db(path)


def test_read_exchanges_closed_archive_returns_the_same_rows(tmp_path):
    write_archive(tmp_path)
    before = tree(tmp_path)

    closed = read_exchanges(tmp_path, closed_archive=True)

    assert tree(tmp_path) == before
    assert [row["logical_call_id"] for row in closed] == ["call-0", "call-1"]
    # The run's own reader may leave empty sidecars behind; those do not make the archive open.
    assert read_exchanges(tmp_path) == closed
    assert read_exchanges(tmp_path, closed_archive=True) == closed


@needs_file_modes
def test_read_exchanges_closed_archive_reads_a_read_only_copy(tmp_path):
    path = write_archive(tmp_path)
    expected = read_exchanges(tmp_path)

    with read_only(path, path.parent, tmp_path):
        before = tree(tmp_path)
        with pytest.raises(OSError):
            read_exchanges(tmp_path)  # the run's own reader insists on its private modes
        assert read_exchanges(tmp_path, closed_archive=True) == expected
        assert tree(tmp_path) == before


def test_read_exchanges_still_reads_a_run_in_progress_by_default(tmp_path):
    path = write_archive(tmp_path)
    wal = path.with_name(path.name + "-wal")

    with closing(sqlite3.connect(path)) as writer:
        with writer:
            writer.execute("UPDATE attempts SET response_state='rewritten'")
        assert wal.stat().st_size > 0
        os.chmod(wal, 0o600)
        os.chmod(path.with_name(path.name + "-shm"), 0o600)

        # The default reader sees the commit that only the write-ahead log holds.
        assert {row["response_state"] for row in read_exchanges(tmp_path)} == {"rewritten"}
        with pytest.raises(ExchangeArchiveNotClosedError):
            read_exchanges(tmp_path, closed_archive=True)


# --- run_db_cli model-exchanges [--closed] ---------------------------------------------------

GENERIC = "run-db: cannot read private model exchange records\n"


def run_cli(capsys, *argv) -> tuple[int, str, str]:
    """Exit code, stdout and stderr of one in-process `run_db_cli` call."""
    try:
        code = main([str(arg) for arg in argv])
    except SystemExit as exit_:
        code = exit_.code
    out, err = capsys.readouterr()
    return code, out, err


def refused(capsys, *argv) -> str:
    """The single stderr line of a refused call; stdout must stay empty."""
    code, out, err = run_cli(capsys, *argv)
    assert code == 1 and out == ""
    assert err.startswith("run-db: ") and err.count("\n") == 1 and "Traceback" not in err
    return err


@needs_file_modes
def test_cli_closed_reads_a_read_only_archive_and_creates_nothing(tmp_path, capsys):
    path = write_archive(tmp_path)
    expected = {"attempts": read_exchanges(tmp_path, closed_archive=True)}
    assert [row["logical_call_id"] for row in expected["attempts"]] == ["call-0", "call-1"]

    with read_only(path, path.parent, tmp_path):
        before = tree(tmp_path)
        # Paired refusal: the default reader insists on the run's private modes here.
        assert refused(capsys, "model-exchanges", tmp_path) == GENERIC

        code, out, err = run_cli(capsys, "model-exchanges", tmp_path, "--closed")

        assert (code, err) == (0, "")
        assert json.loads(out) == expected
        assert tree(tmp_path) == before
        assert os.listdir(path.parent) == [path.name]  # no -shm, no -wal


def test_cli_closed_as_a_subprocess_prints_one_line_and_no_traceback(tmp_path):
    # The real entry point: what an operator's shell sees, on success and on refusal.
    path = write_archive(tmp_path)
    before = tree(tmp_path)
    command = [sys.executable, "-m", "base_harness.run_db_cli", "model-exchanges", str(tmp_path)]

    done = subprocess.run([*command, "--closed"], capture_output=True, check=False)
    assert (done.returncode, done.stderr) == (0, b"")
    assert [row["logical_call_id"] for row in json.loads(done.stdout)["attempts"]] == [
        "call-0",
        "call-1",
    ]
    assert tree(tmp_path) == before

    wal = path.with_name(path.name + "-wal")
    wal.write_bytes(b"\0" * 32)
    before = tree(tmp_path)
    done = subprocess.run([*command, "--closed"], capture_output=True, check=False)
    assert (done.returncode, done.stdout) == (1, b"")
    assert done.stderr.decode() == (
        f"run-db: exchange archive is not closed: {wal} holds pending writes"
        " (omit --closed to read a run in progress)\n"
    )
    assert tree(tmp_path) == before


@pytest.mark.parametrize("via_symlink", [False, True], ids=["run-dir", "run-dir-symlink"])
def test_cli_closed_refuses_a_commit_held_in_the_wal(tmp_path, capsys, via_symlink):
    run_dir = tmp_path / "run"
    path = write_archive(run_dir)
    wal = path.with_name(path.name + "-wal")
    given = run_dir
    if via_symlink:
        given = tmp_path / "alias"
        given.symlink_to(run_dir, target_is_directory=True)

    code, out, _ = run_cli(capsys, "model-exchanges", given, "--closed")
    assert code == 0  # allowed: the same path while the archive is closed
    assert {row["response_state"] for row in json.loads(out)["attempts"]} == {"received"}

    with closing(sqlite3.connect(path)) as writer:
        with writer:
            writer.execute("UPDATE attempts SET response_state='rewritten'")
        assert wal.stat().st_size > 0
        os.chmod(wal, 0o600)
        os.chmod(path.with_name(path.name + "-shm"), 0o600)
        before = tree(tmp_path)

        err = refused(capsys, "model-exchanges", given, "--closed")
        # The sidecar next to the real file is named, also when the run was given by its alias.
        assert f"{wal.resolve()} holds pending writes" in err
        assert "omit --closed" in err
        assert tree(tmp_path) == before

        # Default: the run in progress is read, and the commit in the log is what it shows.
        code, out, err = run_cli(capsys, "model-exchanges", given)
        assert (code, err) == (0, "")
        assert {row["response_state"] for row in json.loads(out)["attempts"]} == {"rewritten"}

    code, out, _ = run_cli(capsys, "model-exchanges", given, "--closed")
    assert code == 0  # closed again: the commit is now in the file
    assert {row["response_state"] for row in json.loads(out)["attempts"]} == {"rewritten"}


def test_cli_closed_names_a_sidecar_with_control_characters_on_one_line(tmp_path, capsys):
    # The directory the alias leads to is not the operator's choice of name. Unescaped, its
    # newline would end the refusal early and start a second, forged `run-db:` line.
    run_dir = tmp_path / "real\nrun-db: forged\r\x1b[2K"
    path = write_archive(run_dir)
    wal = path.with_name(path.name + "-wal")
    given = tmp_path / "alias"
    given.symlink_to(run_dir, target_is_directory=True)

    code, out, err = run_cli(capsys, "model-exchanges", given, "--closed")
    assert (code, err) == (0, "")  # allowed: the name alone is no reason to refuse
    assert [row["logical_call_id"] for row in json.loads(out)["attempts"]] == ["call-0", "call-1"]

    wal.write_bytes(b"\0" * 32)
    before = tree(tmp_path)
    shown = str(wal.resolve())
    for raw, escaped in (("\n", "\\n"), ("\r", "\\r"), ("\x1b", "\\x1b")):
        shown = shown.replace(raw, escaped)

    err = refused(capsys, "model-exchanges", given, "--closed")  # asserts exactly one line

    assert err == (
        f"run-db: exchange archive is not closed: {shown} holds pending writes"
        " (omit --closed to read a run in progress)\n"
    )
    assert err.count("run-db:") == 2 and "\r" not in err and "\x1b" not in err
    assert tree(tmp_path) == before

    command = [sys.executable, "-m", "base_harness.run_db_cli", "model-exchanges", str(given)]
    done = subprocess.run([*command, "--closed"], capture_output=True, check=False)
    assert (done.returncode, done.stdout, done.stderr) == (1, b"", err.encode())


def test_cli_default_output_and_sidecars_are_unchanged_by_the_flag(tmp_path, capsys):
    path = write_archive(tmp_path)

    code, closed_out, err = run_cli(capsys, "model-exchanges", tmp_path, "--closed")
    assert (code, err) == (0, "")
    assert os.listdir(path.parent) == [path.name]

    code, default_out, err = run_cli(capsys, "model-exchanges", tmp_path)
    assert (code, err) == (0, "")
    assert default_out == closed_out  # byte-identical JSON
    assert json.loads(default_out) == {"attempts": read_exchanges(tmp_path)}
    # The default reader is still the WAL reader: it is the one that may leave sidecars.
    for name in set(os.listdir(path.parent)) - {path.name}:
        assert (path.parent / name).stat().st_mode & 0o777 == 0o600


def _other_schema(path):
    path.unlink()
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE attempts (x)")  # a database, but user_version is not 1
    path.chmod(0o600)


def _not_a_database(path):
    path.write_bytes(b"not a database" * 100)


def _absent_archive(path):
    path.unlink()


@pytest.mark.parametrize(
    ("damage", "closed_message"),
    [
        (_other_schema, "run-db: unsupported private model exchange schema\n"),
        (_not_a_database, GENERIC),
        (_absent_archive, GENERIC),
    ],
)
def test_cli_unreadable_archive_is_one_clean_line(tmp_path, capsys, damage, closed_message):
    path = write_archive(tmp_path)
    damage(path)
    before = tree(tmp_path)

    assert refused(capsys, "model-exchanges", tmp_path, "--closed") == closed_message
    assert tree(tmp_path) == before
    # Without the flag every failure keeps the one message the command always had.
    assert refused(capsys, "model-exchanges", tmp_path) == GENERIC


def test_cli_runtime_error_is_one_line_only_with_closed(tmp_path, capsys):
    # A redaction list nested past the recursion limit makes json.loads raise RecursionError,
    # a RuntimeError. The command never caught it without --closed and still does not; the
    # single line for it belongs to --closed alone.
    path = write_archive(tmp_path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE attempts SET request_redactions=?", ("[" * 100_000 + "]" * 100_000,))
    assert os.listdir(path.parent) == [path.name]
    before = tree(tmp_path)

    assert refused(capsys, "model-exchanges", tmp_path, "--closed") == GENERIC
    assert tree(tmp_path) == before

    with pytest.raises(RecursionError):
        main(["model-exchanges", str(tmp_path)])
    assert capsys.readouterr() == ("", "")
