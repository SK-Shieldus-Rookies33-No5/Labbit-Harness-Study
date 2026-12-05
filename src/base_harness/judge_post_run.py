"""Run the detached Layer 3 judge once, after a run's archive is published and closed.

Only run-plan calls this, and only when a judge provider was selected explicitly. The judge
reads the closed run.sqlite3 at its published head revision under a digest computed here and
writes beside the archive, never into it. A judge failure is reported as text; it never
changes the run's settlement, exit code or archive.

The judge writes into a private staging directory under the system temporary directory. Its
output is read completely into memory through pinned directory descriptors, checked and
rendered there, and only those bytes are then written into run_dir/judge, a directory this
module creates exclusively. Nothing is renamed into the run directory, an existing
run_dir/judge is never touched, and staging is removed through its pinned descriptor.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from argparse import Namespace
from collections import Counter
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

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
_READ = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
_CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
_MAX_DOCUMENT = 64 << 20
_MAX_EXCHANGES = 256 << 20
_EXCHANGES = "model_exchanges.sqlite3"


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


def _open_publication(run_fd: int) -> int:
    """Create run_dir/judge exclusively and pin it; anything already at that name is refused."""
    os.mkdir(JUDGE_DIR, 0o700, dir_fd=run_fd)
    fd = os.open(JUDGE_DIR, _DIR, dir_fd=run_fd)
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        os.close(fd)
        raise OSError("judge directory is not the one just created")
    return fd


def _write_new(dir_fd: int, name: str, data: bytes) -> None:
    with os.fdopen(os.open(name, _CREATE, 0o600, dir_fd=dir_fd), "wb") as stream:
        stream.write(data)


def _write_assessment(
    pub_fd: int, document: bytes, markdown: bytes, exchanges: bytes | None
) -> None:
    """Write the accepted bytes into the pinned judge directory, or leave it empty."""
    try:
        _write_new(pub_fd, "judge_assessment.json", document)
        _write_new(pub_fd, "judge_assessment.md", markdown)
        if exchanges is not None:
            os.mkdir("private", 0o700, dir_fd=pub_fd)
            private_fd = os.open("private", _DIR, dir_fd=pub_fd)
            try:
                _write_new(private_fd, _EXCHANGES, exchanges)
            finally:
                os.close(private_fd)
    except BaseException:
        with suppress(OSError):
            _empty(pub_fd)
        raise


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


def run_post_commit_judge(run_dir: Path, run_id: str, provider_file: Path) -> PostRunJudge:
    """Judge the closed archive in run_dir and publish the result as run_dir/judge.

    The staged output is accepted in memory first: the assessment must be bound to this run,
    revision and digest, its Markdown must be the rendering of that assessment, and the
    report section must render. Exactly those bytes are published. A rejected or failed
    judge publishes judge/judge_error.json alone.
    """
    target = run_dir / JUDGE_DIR
    revision = digest = staging = run_fd = pub_fd = out_fd = None
    try:
        try:
            run_fd = os.open(run_dir, _DIR)
            if _exists(JUDGE_DIR, run_fd):
                raise FileExistsError("judge output path already exists")
            revision, digest = _closed_archive(run_fd, run_dir / NAME, run_id)
            staging = _Staging()
            judge_cli.run(
                Namespace(
                    run_dir=run_dir,
                    judge_provider_file=Path(provider_file),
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
            pub_fd = _open_publication(run_fd)
            _write_assessment(pub_fd, raw, markdown, exchanges)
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
            with suppress(OSError):
                if run_fd is not None and pub_fd is None:
                    pub_fd = _open_publication(run_fd)
                if pub_fd is not None:
                    _write_new(
                        pub_fd,
                        "judge_error.json",
                        (json.dumps(record, ensure_ascii=True, indent=2) + "\n").encode(),
                    )
            return PostRunJudge(_failure_section(run_id, error, revision, digest), error=error)
    finally:
        if staging is not None:
            staging.discard()
        for fd in (out_fd, pub_fd, run_fd):
            if fd is not None:
                with suppress(OSError):
                    os.close(fd)
