"""Run the detached Layer 3 judge once, after a run's archive is published and closed.

Only run-plan calls this, and only when a judge provider was selected explicitly. The judge
reads the closed run.sqlite3 at its published head revision under a digest computed here and
writes beside the archive, never into it. A judge failure is reported as text; it never
changes the run's settlement, exit code or archive.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
from argparse import Namespace
from collections import Counter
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


def _closed_archive(path: Path, run_id: str) -> tuple[int, str]:
    """Head revision and SHA-256 of a closed archive (no sidecar, regular file, no symlink)."""
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("archive is not a regular file")
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    with RunDB(path, standalone=True).connect() as db:
        _, head = archive_revision_head(db, run_id)
    if head is None:
        raise ValueError("no published revision")
    return head, digest.hexdigest()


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


def _keep_failure_record(staging: Path, target: Path, record: dict) -> None:
    """Keep any captured exchange and a short error record; never follow or replace a path."""
    try:
        if os.path.lexists(target):
            return
        if staging.is_dir() and not staging.is_symlink():
            os.rename(staging, target)
        else:
            os.mkdir(target, 0o700)
        fd = os.open(
            target / "judge_error.json",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(record, ensure_ascii=True, indent=2) + "\n")
    except OSError:
        pass


def run_post_commit_judge(run_dir: Path, run_id: str, provider_file: Path) -> PostRunJudge:
    """Judge the closed archive in run_dir and publish the result as run_dir/judge.

    The judge writes into a sibling staging directory, which is renamed into place only when
    it finished, so the source run directory is untouched while its archive is being read.
    """
    target = run_dir / JUDGE_DIR
    staging = run_dir.parent / f".{run_id}.judge-{uuid4().hex[:8]}.tmp"
    revision = digest = None
    try:
        if os.path.lexists(target):
            raise FileExistsError("judge output path already exists")
        revision, digest = _closed_archive(run_dir / NAME, run_id)
        judge_cli.run(
            Namespace(
                run_dir=run_dir,
                judge_provider_file=Path(provider_file),
                revision=revision,
                expected_snapshot_sha256=digest,
                out_dir=staging,
                **LIMITS,
            )
        )
        os.rename(staging, target)
        document = json.loads((target / "judge_assessment.json").read_bytes())
        if (
            document["run_id"] != run_id
            or document["source_revision"] != revision
            or document["snapshot_sha256"] != digest
        ):
            raise ValueError("judge assessment is bound to another source")
        return PostRunJudge(
            _section(document),
            target / "judge_assessment.json",
            target / "judge_assessment.md",
        )
    except (Exception, KeyboardInterrupt) as exc:
        # Only the exception class is reported: a message may quote provider or path text.
        error = type(exc).__name__
        _keep_failure_record(
            staging,
            target,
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
        shutil.rmtree(staging, ignore_errors=True)
