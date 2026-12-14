"""Run the detached Layer 3 judge once, after a run's archive is published and closed.

Run-plan and UI jobs invoke the selected judge after a normally completed run (including
budget stops), or a planner abort with recorded worker evidence. Cancellation and hard
failures skip the judge. It reads the closed run.sqlite3 at its published head revision
under a digest computed here and writes beside the archive. Judge output is advisory and
preserves the run's status, stop reason, settlement and exit code.

The judge writes into a private staging directory under the system temporary directory. Its
output is read completely into memory through pinned directory descriptors, checked and
rendered there. Those bytes are then written into a private commit directory inside the run
directory, which becomes run_dir/judge in one no-replace rename call made under an
exclusive lock on the run directory. run_dir/judge therefore either does not exist or is
complete, an existing run_dir/judge is never replaced, modified or deleted, and there is no
fallback when that atomic rename is unavailable.
"""

from __future__ import annotations

import ctypes
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from argparse import Namespace
from collections import Counter
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from . import judge_cli
from .config import ModelConfig
from .redaction import sanitize_output_text
from .run_db import NAME, RunDB, archive_revision_head
from .types import EngineRunResult, EngineStopReason, RunLifecycleStatus

JUDGE_DIR = "judge"
HEADING = "## Layer 3 · LLM 근거 기반 사후 판정 (참고용)"
UNAVAILABLE = "JUDGE_UNAVAILABLE"
# The same limits as the run-judge command line defaults. timeout_s bounds the whole pass and
# must be at least item_timeout_s (judge_cli refuses anything else); calls are sequential.
LIMITS = {
    "max_items": 50,
    "max_transactions_per_item": 8,
    "timeout_s": 900.0,
    "item_timeout_s": 60.0,
}
_NOTICE = (
    "> 이 절은 `run.sqlite3` 게시가 끝난 뒤 별도로 실행한 Layer 3 LLM Judge의 사후 의견이며, "
    "위 결정론적 보고서의 일부가 아니다.\n"
    "> Judge 결과의 보증 등급은 `llm_assessed` 또는 `unassessed`이고, 결정론적 정산(settlement)·"
    "종료 코드·`confirmed_findings`를 변경하지 않는다.\n"
)
_TOKEN = re.compile(r"[A-Za-z0-9_]{1,64}")
_MARKUP = re.compile(r"([\\`*_\[\]#|~!])")


def should_run_post_run_judge(
    result: EngineRunResult | None,
    judge_model: Path | ModelConfig | None,
    *,
    allow_cancelled: bool = False,
) -> bool:
    """Decide from the managed result after report publication and run cleanup."""
    # Manager exceptions can also produce failed/planner_aborted with earlier worker state.
    # Only a successful report publication returns the run_db artifact to the manager.
    if judge_model is None or result is None or "run_db" not in result.reports:
        return False
    if result.status is RunLifecycleStatus.COMPLETED:
        return True
    has_evidence = bool(
        result.evidence_snapshots or result.state.findings or result.state.summaries
    )
    if allow_cancelled and result.status is RunLifecycleStatus.CANCELLED:
        return has_evidence
    return (
        result.status is RunLifecycleStatus.FAILED
        and result.stop_reason is EngineStopReason.PLANNER_ABORTED
        and has_evidence
    )


@dataclass(frozen=True, slots=True)
class PostRunJudge:
    """What the post-run judge left behind: report text, and artifact paths when it finished."""

    section: str
    json_path: Path | None = None
    markdown_path: Path | None = None
    error: str | None = None


_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_READ = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
_CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
_MAX_DOCUMENT = 64 << 20
_MAX_EXCHANGES = 256 << 20
_EXCHANGES = "model_exchanges.sqlite3"
COMMIT_PREFIX = ".judge-commit-"


def _closed_archive(run_fd: int, path: Path, run_id: str) -> tuple[int, str]:
    """Head revision and SHA-256 of a closed archive (no sidecar, regular file, no symlink)."""
    digest = hashlib.sha256()
    with os.fdopen(os.open(NAME, _READ, dir_fd=run_fd), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("archive is not a regular file")
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    with RunDB(path, standalone=True).connect() as db:
        _, head = archive_revision_head(db, run_id)
    if head is None:
        raise ValueError("no published revision")
    return head, digest.hexdigest()


def _exists(name: str, dir_fd: int) -> bool:
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _read_regular(dir_fd: int, name: str, limit: int = _MAX_DOCUMENT) -> bytes:
    """All bytes of a regular file directly in the pinned directory; links are refused."""
    with os.fdopen(os.open(name, _READ, dir_fd=dir_fd), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("judge artifact is not a regular file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("judge artifact exceeds read limit")
    return data


def _read_exchanges(out_fd: int) -> bytes | None:
    """The settled exchange capture, or None when the judge made no capture."""
    try:
        private_fd = os.open("private", _DIR, dir_fd=out_fd)
    except FileNotFoundError:
        return None
    try:
        for suffix in ("-wal", "-journal"):
            with suppress(FileNotFoundError):
                if os.stat(_EXCHANGES + suffix, dir_fd=private_fd, follow_symlinks=False).st_size:
                    raise ValueError("exchange capture is not settled")
        try:
            return _read_regular(private_fd, _EXCHANGES, _MAX_EXCHANGES)
        except FileNotFoundError:
            return None
    finally:
        os.close(private_fd)


def _empty(dir_fd: int) -> None:
    """Remove everything inside a pinned directory, by descriptor only and without following."""
    for entry in os.listdir(dir_fd):
        try:
            os.unlink(entry, dir_fd=dir_fd)
            continue
        except (IsADirectoryError, PermissionError):
            pass
        except OSError:
            continue
        try:
            child = os.open(entry, _DIR, dir_fd=dir_fd)
        except OSError:
            continue
        try:
            _empty(child)
        finally:
            os.close(child)
        with suppress(OSError):
            os.rmdir(entry, dir_fd=dir_fd)


class _Staging:
    """A private directory under the system temporary directory, pinned by descriptor."""

    def __init__(self) -> None:
        self.path = Path(tempfile.mkdtemp(prefix="labbit-judge-stage-"))  # exclusive, 0o700
        self.fd = os.open(self.path, _DIR)

    def discard(self) -> None:
        """Empty the pinned directory, then drop its name; rmdir cannot remove a non-empty one."""
        with suppress(OSError):
            _empty(self.fd)
        os.close(self.fd)
        with suppress(OSError):
            os.rmdir(self.path)


def _private_directory(fd: int) -> bool:
    """Ours and owner-only. A setgid bit inherited from the parent directory is not access."""
    info = os.fstat(fd)
    return (
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.getuid()
        and stat.S_IMODE(info.st_mode) & ~stat.S_ISGID == 0o700
    )


def _write_new(dir_fd: int, name: str, data: bytes) -> None:
    with os.fdopen(os.open(name, _CREATE, 0o600, dir_fd=dir_fd), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


# sys.platform -> (libc symbol, no-replace flag): Linux renameat2(RENAME_NOREPLACE=1),
# Darwin renameatx_np(RENAME_EXCL=4, sys/stdio.h). Both take (fd, path, fd, path, uint).
# A platform that is not listed has no publication path: it fails closed with ENOSYS.
_NOREPLACE = {"linux": ("renameat2", 1), "darwin": ("renameatx_np", 4)}


def _renameat2_noreplace(dir_fd: int, src: str, dst: str) -> None:
    """Rename src to dst inside one pinned directory, atomically and never over an entry."""
    try:
        symbol, flag = _NOREPLACE[sys.platform]
        rename = getattr(ctypes.CDLL(None, use_errno=True), symbol)
    except (KeyError, OSError, AttributeError):
        raise OSError(errno.ENOSYS, "no-replace rename is unavailable", dst) from None
    rename.argtypes = (
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
    )
    if rename(dir_fd, os.fsencode(src), dir_fd, os.fsencode(dst), flag) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), dst)


def _is_entry(name: str, dir_fd: int, fd: int) -> bool:
    """Whether name in the pinned directory is the directory fd refers to."""
    try:
        named = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return False
    pinned = os.fstat(fd)
    return (named.st_dev, named.st_ino) == (pinned.st_dev, pinned.st_ino)


def _open_run_directory(run_dir: Path) -> int:
    """Pin the run directory, refusing one that another user owns or could write into.

    Publication creates and renames entries in this directory by name. That is only sound
    while nobody else can add, remove or swap entries in it.
    """
    fd = os.open(run_dir, _DIR)
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        os.close(fd)
        raise PermissionError("run directory is not exclusively ours to write")
    return fd


def _publish(run_fd: int, files: dict[str, bytes], exchanges: bytes | None = None) -> None:
    """Make run_dir/judge appear complete, in one step, or not at all.

    Publishers of one run directory are serialized by a lock on its descriptor. The files are
    written into a commit directory of our own, which is then renamed to judge without
    replacing anything. Whatever fails, only that commit directory is cleaned up: an entry
    named judge is never modified or removed here.
    """
    fcntl.flock(run_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # BlockingIOError: another publisher
    commit_name, commit_fd = COMMIT_PREFIX + uuid4().hex, None
    validated = published = False
    try:
        if _exists(JUDGE_DIR, run_fd):
            raise FileExistsError("judge output path already exists")
        os.mkdir(commit_name, 0o700, dir_fd=run_fd)
        commit_fd = os.open(commit_name, _DIR, dir_fd=run_fd)
        if not _private_directory(commit_fd):
            raise OSError("commit directory is not the one just created")
        validated = True
        if exchanges is not None:
            os.mkdir("private", 0o700, dir_fd=commit_fd)
            private_fd = os.open("private", _DIR, dir_fd=commit_fd)
            try:
                if not _private_directory(private_fd):
                    raise OSError("private directory is not the one just created")
                _write_new(private_fd, _EXCHANGES, exchanges)
                os.fsync(private_fd)
            finally:
                os.close(private_fd)
        for name, data in files.items():
            _write_new(commit_fd, name, data)
        os.fsync(commit_fd)
        if not _is_entry(commit_name, run_fd, commit_fd):
            raise OSError("commit directory was replaced")
        _renameat2_noreplace(run_fd, commit_name, JUDGE_DIR)
        published = True
        os.fsync(run_fd)
        if not _is_entry(JUDGE_DIR, run_fd, commit_fd):
            raise OSError("published directory is not the commit directory")
    finally:
        # Only a commit directory that passed the ownership check, and was not published, is
        # cleaned up, and only while its name still refers to it. A directory that failed
        # the check is not ours to empty, and the one now called judge is never emptied.
        if commit_fd is not None:
            if validated and not published and _is_entry(commit_name, run_fd, commit_fd):
                with suppress(OSError):
                    _empty(commit_fd)
                with suppress(OSError):
                    os.rmdir(commit_name, dir_fd=run_fd)
            os.close(commit_fd)
        fcntl.flock(run_fd, fcntl.LOCK_UN)


def _text(value: object, limit: int = 240) -> str:
    """One line of inert text: no line break, markup, HTML or credential survives."""
    text = sanitize_output_text(" ".join(str("" if value is None else value).split()))
    text = "".join(char if char.isprintable() else " " for char in text)
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MARKUP.sub(r"\\\1", text)


def _code(value: object) -> str:
    """A host-chosen enumeration as code; anything else as inert text."""
    if isinstance(value, str) and _TOKEN.fullmatch(value):
        return f"`{value}`"
    return _text(value)


def _source_line(run_id: str, revision: object, digest: object) -> str:
    return (
        f"- 원본: run {_text(run_id)}, revision {_code(str(revision))}, "
        f"snapshot_sha256 {_code(digest)}\n"
    )


def _section(document: dict) -> str:
    assessments = document["assessments"]
    summary = document["summary"]
    verdicts = summary["verdicts"]
    tiers = Counter(str(item.get("assurance_tier")) for item in assessments)
    lines = [
        f"\n---\n\n{HEADING}\n\n{_NOTICE}\n",
        _source_line(document["run_id"], document["source_revision"], document["snapshot_sha256"]),
        "- 산출물: `judge/judge_assessment.json`, `judge/judge_assessment.md`\n",
        f"- 대상 항목 {int(summary['eligible_items'])}건, 판정 {len(assessments)}건, "
        f"상한 초과로 생략 {int(summary['capped_items'])}건"
        + (
            f", 시간 예산 초과로 미판정(`JUDGE_BUDGET_EXCEEDED`) {budget}건"
            if (budget := judge_cli._budget_exceeded(summary))
            else ""
        )
        + "\n",
        "- Judge 판정: "
        + ", ".join(f"{key} {int(verdicts[key])}" for key in ("PASS", "FAIL", "REVIEW"))
        + "\n",
        "- 보증 등급: "
        + (", ".join(f"{_code(key)} {count}" for key, count in sorted(tiers.items())) or "없음")
        + "\n",
    ]
    if omissions := judge_cli._omission_summary(document):
        lines.append(omissions + "\n")
    if not assessments:
        lines.append("\nJudge가 판정할 수 있는 항목이 없었다.\n")
        return "".join(lines)
    lines.append(
        "\n| # | item | check | verdict | assurance_tier | reason_code | rationale |\n"
        "|---|---|---|---|---|---|---|\n"
    )
    for index, item in enumerate(assessments, 1):
        lines.append(
            f"| {index} | {_text(item.get('item_id'))} | {_text(item.get('check'))} "
            f"| {_code(item.get('verdict'))} | {_code(item.get('assurance_tier'))} "
            f"| {_code(item.get('reason_code'))} | {_text(item.get('rationale'))} |\n"
        )
    return "".join(lines)


def _failure_section(run_id: str, error: str, revision: object, digest: object) -> str:
    source = _source_line(run_id, revision, digest) if digest is not None else ""
    return (
        f"\n---\n\n{HEADING}\n\n{_NOTICE}\n{source}"
        f"- Judge 미실행: {_code(UNAVAILABLE)} ({_text(error)}). "
        "Layer 3 판정은 없으며 위 결정론적 결과는 그대로 유효하다.\n"
    )


def run_post_commit_judge(
    run_dir: Path, run_id: str, provider_file: Path | ModelConfig,
) -> PostRunJudge:
    """Judge the closed archive in run_dir and publish the result as run_dir/judge.

    The staged output is accepted in memory first: the assessment must be bound to this run,
    revision and digest, its Markdown must be the rendering of that assessment, and the
    report section must render. Exactly those bytes are published. A rejected or failed
    judge publishes judge/judge_error.json alone. If run_dir/judge exists, or appears before
    this call publishes, the call reports the judge unavailable and leaves it as it is.
    """
    target = run_dir / JUDGE_DIR
    revision = digest = staging = run_fd = out_fd = None
    try:
        try:
            run_fd = _open_run_directory(run_dir)
            if _exists(JUDGE_DIR, run_fd):
                raise FileExistsError("judge output path already exists")
            revision, digest = _closed_archive(run_fd, run_dir / NAME, run_id)
            staging = _Staging()
            model = None
            if isinstance(provider_file, ModelConfig):
                model = provider_file
                provider_file = Path(model.provider_file)
            judge_cli.run(
                Namespace(
                    run_dir=run_dir,
                    judge_provider_file=Path(provider_file),
                    judge_model=model,
                    revision=revision,
                    expected_snapshot_sha256=digest,
                    out_dir=staging.path / JUDGE_DIR,
                    **LIMITS,
                )
            )
            out_fd = os.open(JUDGE_DIR, _DIR, dir_fd=staging.fd)
            raw = _read_regular(out_fd, "judge_assessment.json")
            markdown = _read_regular(out_fd, "judge_assessment.md")
            exchanges = _read_exchanges(out_fd)
            document = json.loads(raw)
            if (
                document["run_id"] != run_id
                or document["source_revision"] != revision
                or document["snapshot_sha256"] != digest
            ):
                raise ValueError("judge assessment is bound to another source")
            if markdown != judge_cli._markdown(document).encode("utf-8"):
                raise ValueError("judge markdown does not render the assessment")
            section = _section(document)
            _publish(
                run_fd,
                {"judge_assessment.md": markdown, "judge_assessment.json": raw},
                exchanges,
            )
            return PostRunJudge(
                section, target / "judge_assessment.json", target / "judge_assessment.md"
            )
        except (Exception, KeyboardInterrupt) as exc:
            # Only the exception class is reported: a message may quote provider or path text.
            error = type(exc).__name__
            record = {
                "status": UNAVAILABLE,
                "error": error,
                "run_id": run_id,
                "source_revision": revision,
                "snapshot_sha256": digest,
            }
            if run_fd is not None:
                with suppress(OSError):
                    _publish(
                        run_fd,
                        {
                            "judge_error.json": (
                                json.dumps(record, ensure_ascii=True, indent=2) + "\n"
                            ).encode()
                        },
                    )
            return PostRunJudge(_failure_section(run_id, error, revision, digest), error=error)
    finally:
        if staging is not None:
            staging.discard()
        for fd in (out_fd, run_fd):
            if fd is not None:
                with suppress(OSError):
                    os.close(fd)
