"""Shared decision anchors and approval report Markdown checks."""

import re

_ANCHORS = (
    ("outcome", "- **목표 결과:**", ""),
    ("outcome", "| 목표 결과 |", " |"),
    ("decision", "- **판정:**", ""),
    ("decision", "| 판정 |", " |"),
)
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def decision_header_lines(lines):
    for index, line in enumerate(lines):
        if line.startswith("## "):
            break
        yield index, line


def decision_anchor(line):
    return next((anchor for anchor in _ANCHORS if line.startswith(anchor[1])), None)


def decision_row(anchor, decision, reason):
    field, prefix, suffix = anchor
    if field == "outcome":
        value = f"`{decision['objective_outcome']}`"
    else:
        value = f"`{decision['id']}` · `{decision['assessment']}` · {reason}"
    return f"{prefix} {value}{suffix}"


def _visible_lines(text):
    fence = None
    for line in text.splitlines():
        marker = _FENCE.match(line)
        if fence is not None:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = None
        elif marker:
            fence = marker[1]
        else:
            yield line.rstrip(" \t")


def validate_approval_markdown(markdown, decision, revision):
    lines = list(_visible_lines(markdown.decode("utf-8")))
    seen = set()
    for _, line in decision_header_lines(lines):
        anchor = decision_anchor(line)
        if anchor is None:
            continue
        field = anchor[0]
        if field in seen or line != decision_row(anchor, decision, decision["reason"]):
            raise ValueError("invalid approval Markdown decision row")
        seen.add(field)
    if seen != {"outcome", "decision"}:
        raise ValueError("missing approval Markdown decision row")
    if revision == 0:
        return

    marker = f"## 운영자 정정 · {revision}"
    if lines.count(marker) != 1:
        raise ValueError("missing or duplicate approval Markdown correction section")
    start = lines.index(marker) + 1
    section = "\n".join(line for _, line in decision_header_lines(lines[start:]))
    correction = decision["correction"]
    for field in ("kind", "note_sha256"):
        if not re.search(r"(?<![\w-])" + re.escape(correction[field]) + r"(?![\w-])", section):
            raise ValueError("invalid approval Markdown correction value")
