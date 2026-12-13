"""충돌로 잘린 마지막 레코드를 허용하는 JSONL 읽기."""

import json
import re
from pathlib import Path
from typing import Any

from base_harness.redaction import sanitize_output


def _incomplete_object(error: json.JSONDecodeError) -> bool:
    """JSON reports an unfinished token at its start, not always at EOF."""
    if not error.doc.lstrip(" \t\r").startswith("{"):
        return False
    if error.pos == len(error.doc) or error.msg.startswith("Unterminated string"):
        return True
    token = error.doc[error.pos:]
    if error.msg == "Expecting value":
        return token == "-" or any(word.startswith(token) for word in ("true", "false", "null"))
    if error.msg == r"Invalid \uXXXX escape":
        return re.fullmatch(r"u[0-9a-fA-F]{0,4}", token) is not None
    if error.msg == "Expecting ',' delimiter" and error.doc[error.pos - 1].isdigit():
        return re.fullmatch(r"\.|[eE][+-]?", token) is not None
    return False


def _decode_record(line: bytes) -> dict[str, Any] | None:
    """Return None only for a torn final record. LF commits a physical row."""
    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError as exc:
        if not line.endswith(b"\n") and exc.reason == "unexpected end of data":
            return None
        raise
    try:
        record = json.loads(text)
    except json.JSONDecodeError as exc:
        if line.endswith(b"\n") or not _incomplete_object(exc):
            raise
        return None
    if not isinstance(record, dict):
        raise json.JSONDecodeError("expected an event object", text, 0)
    return record


def read_events(path: Path) -> list[dict[str, Any]]:
    """빈 줄은 건너뛰고 마지막 미완성 줄만 무시한다."""
    records: list[dict[str, Any]] = []
    with path.open("rb") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip(b" \t\r\n"):
                continue
            try:
                record = _decode_record(line)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                exc.add_note(f"{path}: physical line {number}")
                raise
            if record is not None:
                records.append(sanitize_output(record))
    return records
