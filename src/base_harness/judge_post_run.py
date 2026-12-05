"""Run the detached Layer 3 judge once, after a run's archive is published and closed.

Only run-plan calls this, and only when a judge provider was selected explicitly. The judge
reads the closed run.sqlite3 at its published head revision under a digest computed here and
writes beside the archive, never into it. A judge failure is reported as text; it never
changes the run's settlement, exit code or archive.

The judge writes into a private staging directory that this module creates and pins by file
descriptor. Its output is read, checked and rendered there, and only then moved to
run_dir/judge, without replacing anything. Nothing this module did not create is moved,
replaced or deleted.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import re
import shutil
import stat
from argparse import Namespace
from collections import Counter
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from . import judge_cli
from .redaction import sanitize_output_text
from .run_db import NAME, RunDB, archive_revision_head

JUDGE_DIR = "judge"
HEADING = "## Layer 3 · LLM 근거 기반 사후 판정 (참고용)"
UNAVAILABLE = "JUDGE_UNAVAILABLE"
# The same limits as the run-judge command line defaults.
LIMITS = {
    "max_items": 50,
    "max_transactions_per_item": 8,
    "timeout_s": 300.0,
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


@dataclass(frozen=True, slots=True)
class PostRunJudge:
    """What the post-run judge left behind: report text, and artifact paths when it finished."""

    section: str
    json_path: Path | None = None
    markdown_path: Path | None = None
    error: str | None = None


_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_MAX_DOCUMENT = 64 << 20


def _closed_archive(run_fd: int, path: Path, run_id: str) -> tuple[int, str]:
    """Head revision and SHA-256 of a closed archive (no sidecar, regular file, no symlink)."""
    digest = hashlib.sha256()
    fd = os.open(NAME, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=run_fd)
    with os.fdopen(fd, "rb") as stream:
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


def _read_regular(dir_fd: int, name: str) -> bytes:
    """A regular file directly in the pinned directory; a link or an oversize file is refused."""
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("judge artifact is not a regular file")
        data = stream.read(_MAX_DOCUMENT + 1)
    if len(data) > _MAX_DOCUMENT:
        raise ValueError("judge artifact exceeds read limit")
    return data


def _rename_noreplace(src_fd: int, src: str, dst_fd: int, dst: str) -> None:
    """Move src to dst between two pinned directories; an existing dst is never replaced."""
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except (OSError, AttributeError):
        renameat2 = None
    if renameat2 is not None:
        renameat2.argtypes = (
            ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
        )
        if renameat2(src_fd, os.fsencode(src), dst_fd, os.fsencode(dst), 1) == 0:  # NOREPLACE
            return
        code = ctypes.get_errno()
        if code not in (errno.ENOSYS, errno.EINVAL):
            raise OSError(code, os.strerror(code), dst)
    # No atomic no-replace rename here. Claim the name exclusively with an empty directory of
    # our own; a rename can then only take the place of an empty directory.
    os.mkdir(dst, 0o700, dir_fd=dst_fd)
    os.rename(src, dst, src_dir_fd=src_fd, dst_dir_fd=dst_fd)


class _Staging:
    """A private directory this invocation created, pinned by descriptor and identity."""

    def __init__(self, parent_fd: int, name: str) -> None:
        os.mkdir(name, 0o700, dir_fd=parent_fd)  # exclusive: an existing entry is left alone
        self.parent_fd, self.name = parent_fd, name
        self.fd = os.open(name, _DIR, dir_fd=parent_fd)
        info = os.fstat(self.fd)
        self.identity = (info.st_dev, info.st_ino)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            os.close(self.fd)
            raise OSError("staging directory is not the one just created")

    def at_path(self) -> bool:
        """Whether the staging name still refers to the directory created here."""
        try:
            info = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
        except OSError:
            return False
        return (info.st_dev, info.st_ino) == self.identity

    def discard(self) -> None:
        """Delete what is inside the pinned directory, then its name if it is still ours."""
        with suppress(OSError):
            for entry in os.listdir(self.fd):
                try:
                    os.unlink(entry, dir_fd=self.fd)
                except (IsADirectoryError, PermissionError):
                    shutil.rmtree(entry, dir_fd=self.fd, ignore_errors=True)
        if self.at_path():
            with suppress(OSError):
                os.rmdir(self.name, dir_fd=self.parent_fd)
        os.close(self.fd)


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
        f"상한 초과로 생략 {int(summary['capped_items'])}건\n",
        "- Judge 판정: "
        + ", ".join(f"{key} {int(verdicts[key])}" for key in ("PASS", "FAIL", "REVIEW"))
        + "\n",
        "- 보증 등급: "
        + (", ".join(f"{_code(key)} {count}" for key, count in sorted(tiers.items())) or "없음")
        + "\n",
    ]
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


def _publish_error(staging: _Staging, run_fd: int, record: dict) -> None:
    """Publish run_dir/judge holding only judge_error.json, unless something is already there."""
    try:
        os.mkdir("error", 0o700, dir_fd=staging.fd)
        error_fd = os.open("error", _DIR, dir_fd=staging.fd)
        try:
            fd = os.open(
                "judge_error.json",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=error_fd,
            )
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(json.dumps(record, ensure_ascii=True, indent=2) + "\n")
        finally:
            os.close(error_fd)
        _rename_noreplace(staging.fd, "error", run_fd, JUDGE_DIR)
    except OSError:
        pass


def run_post_commit_judge(run_dir: Path, run_id: str, provider_file: Path) -> PostRunJudge:
    """Judge the closed archive in run_dir and publish the result as run_dir/judge.

    The judge output is accepted in the staging directory first: it must be bound to this
    run, revision and digest and must render. A rejected or failed judge leaves only
    judge/judge_error.json, and the assessment itself is discarded with the staging directory.
    """
    target = run_dir / JUDGE_DIR
    revision = digest = staging = None
    descriptors: list[int] = []
    try:
        try:
            parent_fd = os.open(run_dir.parent, os.O_RDONLY | os.O_DIRECTORY)
            descriptors.append(parent_fd)
            run_fd = os.open(run_dir.name, _DIR, dir_fd=parent_fd)
            descriptors.append(run_fd)
            if _exists(JUDGE_DIR, run_fd):
                raise FileExistsError("judge output path already exists")
            staging = _Staging(parent_fd, f".{run_id}.judge-{uuid4().hex[:8]}.tmp")
            revision, digest = _closed_archive(run_fd, run_dir / NAME, run_id)
            judge_cli.run(
                Namespace(
                    run_dir=run_dir,
                    judge_provider_file=Path(provider_file),
                    revision=revision,
                    expected_snapshot_sha256=digest,
                    out_dir=run_dir.parent / staging.name / JUDGE_DIR,
                    **LIMITS,
                )
            )
            if not staging.at_path():
                raise OSError("staging directory was replaced")
            out_fd = os.open(JUDGE_DIR, _DIR, dir_fd=staging.fd)
            descriptors.append(out_fd)
            document = json.loads(_read_regular(out_fd, "judge_assessment.json"))
            _read_regular(out_fd, "judge_assessment.md")
            if (
                document["run_id"] != run_id
                or document["source_revision"] != revision
                or document["snapshot_sha256"] != digest
            ):
                raise ValueError("judge assessment is bound to another source")
            section = _section(document)
            _rename_noreplace(staging.fd, JUDGE_DIR, run_fd, JUDGE_DIR)
            return PostRunJudge(
                section, target / "judge_assessment.json", target / "judge_assessment.md"
            )
        except (Exception, KeyboardInterrupt) as exc:
            # Only the exception class is reported: a message may quote provider or path text.
            error = type(exc).__name__
            if staging is not None:
                _publish_error(
                    staging,
                    run_fd,
                    {
                        "status": UNAVAILABLE,
                        "error": error,
                        "run_id": run_id,
                        "source_revision": revision,
                        "snapshot_sha256": digest,
                    },
                )
            return PostRunJudge(_failure_section(run_id, error, revision, digest), error=error)
    finally:
        if staging is not None:
            staging.discard()
        for fd in descriptors:
            with suppress(OSError):
                os.close(fd)
