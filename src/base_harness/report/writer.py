"""실행 결과의 JSON과 Markdown 파일을 함께 저장한다."""

import json
import os
import re
import stat
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any
from uuid import uuid4

from base_harness.types import RunResult

from .json_reporter import JsonReporter
from .markdown_reporter import MarkdownReporter


def _stored_transactions(path: Path | None, run_id: str) -> dict[str, Mapping[str, Any] | None]:
    if path is None:
        return {}
    records: dict[str, Mapping[str, Any] | None] = {}
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            record = json.loads(line)
            if not isinstance(record, dict) or record.get("run_id") != run_id:
                continue
            transaction_id = record.get("transaction_id")
            if isinstance(transaction_id, str) and transaction_id:
                records[transaction_id] = None if transaction_id in records else record
    return records


@contextmanager
def _output_directory(path: Path) -> Iterator[int]:
    """Create and pin one component at a time, without following directory links."""
    import fcntl

    path = path.absolute()
    if ".." in path.parts:
        raise ValueError("unsafe report directory")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    folder = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            with suppress(FileExistsError):
                os.mkdir(part, mode=0o700, dir_fd=folder)
            child = os.open(part, flags, dir_fd=folder)
            os.close(folder)
            folder = child
        fcntl.flock(folder, fcntl.LOCK_EX)
        yield folder
    finally:
        os.close(folder)


def _publish_pair(folder: int, documents: dict[str, str]) -> None:
    """Stage both files first. Restore replaced names on a failed local commit.

    Fixed paths are atomic individually. Readers needing a consistent pair must
    hold a shared directory lock while opening both files.
    """
    staged: dict[str, str] = {}
    backups: dict[str, str] = {}
    replaced: list[str] = []
    try:
        for name in documents:
            try:
                info = os.stat(name, dir_fd=folder, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("unsafe report target")
            backup = f".{uuid4().hex}.old"
            os.link(name, backup, src_dir_fd=folder, dst_dir_fd=folder, follow_symlinks=False)
            backups[name] = backup
        for name, text in documents.items():
            tmp = f".{uuid4().hex}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=folder)
            staged[name] = tmp
            try:
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(text.encode("utf-8"))
                    stream.flush()
                    os.fsync(fd)
            finally:
                os.close(fd)
        for name, tmp in staged.items():
            os.replace(tmp, name, src_dir_fd=folder, dst_dir_fd=folder)
            replaced.append(name)
        os.fsync(folder)
    except BaseException:
        for name in reversed(replaced):
            if name in backups:
                os.replace(backups.pop(name), name, src_dir_fd=folder, dst_dir_fd=folder)
            else:
                os.unlink(name, dir_fd=folder)
        raise
    finally:
        for extra in (*staged.values(), *backups.values()):
            with suppress(FileNotFoundError):
                os.unlink(extra, dir_fd=folder)


def write_reports(
    result: RunResult, out_dir: Path, *, transactions_path: Path | None = None
) -> dict[str, Path]:
    """보고서 디렉터리를 만들고 형식별 경로를 반환한다."""
    run = result.run_id
    if (
        not isinstance(run, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run)
        or ".." in run
    ):
        raise ValueError("unsafe report run ID")
    transactions = _stored_transactions(transactions_path, run)
    documents = {
        f"{run}.json": JsonReporter().render(result),
        f"{run}.md": MarkdownReporter().render(result, transactions),
    }
    with _output_directory(out_dir) as folder:
        _publish_pair(folder, documents)
    return {"json": out_dir / f"{run}.json", "markdown": out_dir / f"{run}.md"}
