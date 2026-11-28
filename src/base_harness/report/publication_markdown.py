"""Shared decision anchors and published report Markdown checks."""

import html
import re
import unicodedata

from base_harness.redaction import sanitize_output_text
from base_harness.types import ObjectiveOutcome, objective_exit_code

_ANCHORS = (
    ("outcome", "- **목표 결과:**", ""),
    ("outcome", "| 목표 결과 |", " |"),
    ("decision", "- **판정:**", ""),
    ("decision", "| 판정 |", " |"),
)
# CommonMark block rules the renderer applies before any verdict row is displayed. A
# backtick fence's info string cannot contain a backtick, so such a line stays visible.
_FENCE = re.compile(r"^ {0,3}(`{3,}(?=[^`]*$)|~{3,})(.*)$")
_HEADING = re.compile(r"^ {0,3}##(?:[ \t]|$)")
_HTML_START = re.compile(r"^ {0,3}<")
_HTML_CLOSERS = (
    (re.compile(r"^ {0,3}<(?:script|pre|style|textarea)(?:[\s>]|$)", re.I),
     re.compile(r"</(?:script|pre|style|textarea)>", re.I)),
    (re.compile(r"^ {0,3}<!--"), re.compile(r"-->")),
    (re.compile(r"^ {0,3}<\?"), re.compile(r"\?>")),
    (re.compile(r"^ {0,3}<!\[CDATA\["), re.compile(r"\]\]>")),
    (re.compile(r"^ {0,3}<![A-Za-z]"), re.compile(r">")),
)
_CONTAINER = re.compile(r"^(?:[ \t]*>)*[ \t]*")
_LIST_MARKER = re.compile(r"^(?:[-*+]|[0-9]{1,9}[.)])(?:[ \t]+|$)")
_INLINE_MARKUP = re.compile(r"<[^>]*>|[*_`~\\!\[\]\s]")
_LABELS = (("outcome", "목표결과"), ("decision", "판정"))
_REVISION_FIELD = re.compile(r"^[ \t]*\|?[ \t]*(실행 ID|개정 번호)[ \t]*\|")
_V2_CORRECTION_FOOTER = re.compile(
    r"\n## 운영자 정정 · [0-9]{1,4}\n\n"
    r"- 이전 판정: `[0-9a-f]{64}`\n"
    r"- 정정 판정: `[0-9a-f]{64}` · `[a-z_]+`\n"
    r"- 종료 코드: `[0-9]+`\n"
    r"- 정정 사유: [^\n]*\n\Z"
)


def decision_header_lines(lines):
    """Yield the displayed report header: visible lines before the first rendered H2."""
    for index, line, boundary in _scan_blocks(lines):
        if boundary:
            break
        yield index, line


def _rendered_field(line):
    """Name the decision field a displayed list item, table row or paragraph reads as."""
    text = _CONTAINER.sub("", line, count=1)
    while (marker := _LIST_MARKER.match(text)) is not None:
        text = _CONTAINER.sub("", text[marker.end():], count=1)
    text = "".join(
        char for char in _INLINE_MARKUP.sub("", html.unescape(text))
        if unicodedata.category(char) != "Cf"
    ).lstrip("|")
    return next((field for field, label in _LABELS if text.startswith(label)), None)


def decision_anchor(line):
    """Recognize a row by its rendering; only the writer's own form can then match it."""
    field = _rendered_field(line)
    if field is None:
        return None
    stripped = line.lstrip(" \t")
    forms = [anchor for anchor in _ANCHORS if anchor[0] == field]
    return next(
        (anchor for anchor in forms if stripped.startswith(anchor[1])),
        next(anchor for anchor in forms if anchor[1].startswith("|") == ("|" in line)),
    )


def decision_row_matches(line, anchor, decision, reason):
    """Accept leading indentation only; any other rendering of the row is not the writer's."""
    return line.lstrip(" \t") == decision_row(anchor, decision, reason)


def decision_row(anchor, decision, reason):
    field, prefix, suffix = anchor
    if field == "outcome":
        value = f"`{decision['objective_outcome']}`"
    else:
        value = f"`{decision['id']}` · `{decision['assessment']}` · {reason}"
    return f"{prefix} {value}{suffix}"


def _scan_blocks(lines):
    """Yield (index, line, is_h2) outside fenced code, which the renderer shows as code.

    Raw HTML blocks are kept visible and never end the header or open a fence there.
    """
    fence = html_end = None
    for index, line in enumerate(lines):
        if fence is not None:
            marker = _FENCE.match(line)
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = None
            continue
        if html_end is not None:
            if (html_end == "" and not line.strip()) or (html_end and html_end.search(line)):
                html_end = None
            yield index, line.rstrip(" \t"), False
            continue
        if (marker := _FENCE.match(line)) is not None:
            fence = marker[1]
            continue
        if _HTML_START.match(line):
            closer = next((end for start, end in _HTML_CLOSERS if start.match(line)), "")
            if closer == "" or not closer.search(line):
                html_end = closer
            yield index, line.rstrip(" \t"), False
            continue
        yield index, line.rstrip(" \t"), _HEADING.match(line) is not None


def _visible_rows(lines):
    for index, line, _ in _scan_blocks(lines):
        yield index, line


def validate_v2_publication_markdown(markdown, run, revision, *, detailed, correction):
    """Match the selected JSON publication's Markdown form and metadata."""
    lines = markdown.decode("utf-8").splitlines()
    heading = "# 반복 탐색 상세 보안 보고서" if detailed else "# 반복 탐색 보고서"
    if not lines or lines[0] != heading:
        raise ValueError("Markdown form does not match the selected publication")
    if detailed:
        expected = {
            "실행 ID": f"| 실행 ID | `{run}` |",
            "개정 번호": f"| 개정 번호 | {revision} |",
        }
        seen = set()
        table_started = table_ended = False
        for _, line in decision_header_lines(lines):
            if line.startswith("|"):
                table_started = True
            elif table_started:
                table_ended = True
            if (field := _REVISION_FIELD.match(line)) is not None:
                name = field[1]
                if table_ended or name in seen or line != expected[name]:
                    raise ValueError("invalid Markdown revision metadata")
                seen.add(name)
        if seen != expected.keys():
            raise ValueError("missing Markdown revision metadata")
    # The writer appends this block after the report body. Titles in the body are free text.
    ending = "\n".join(lines[-7:]) + "\n"
    footer = _V2_CORRECTION_FOOTER.fullmatch(ending)
    if correction is None:
        if footer is not None:
            raise ValueError("unexpected Markdown correction footer")
        return
    outcome = ObjectiveOutcome(correction["objective_outcome"])
    reason = " ".join(sanitize_output_text(correction["reason"]).splitlines())
    expected_footer = (
        f"\n## 운영자 정정 · {revision}\n\n"
        f"- 이전 판정: `{correction['parent']}`\n"
        f"- 정정 판정: `{correction['id']}` · `{outcome.value}`\n"
        f"- 종료 코드: `{objective_exit_code(outcome)}`\n"
        f"- 정정 사유: {reason}\n"
    )
    if footer is None or ending != expected_footer:
        raise ValueError("Markdown correction footer does not match the selected publication")


def validate_approval_markdown(markdown, decision, revision):
    raw = markdown.decode("utf-8").splitlines()
    lines = [line for _, line in _visible_rows(raw)]
    seen = set()
    for _, line in decision_header_lines(raw):
        anchor = decision_anchor(line)
        if anchor is None:
            continue
        field = anchor[0]
        if field in seen or not decision_row_matches(line, anchor, decision, decision["reason"]):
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


_CORRECTION_LABELS = {
    "kind": ("종류", "정정 종류", "kind"),
    "note_sha256": ("메모 해시", "note_sha256"),
    "request_id": ("요청 ID", "request_id"),
}


def _correction_fields(line, correction):
    text = line.strip(" \t")
    if text.startswith(("- ", "* ")):
        text = text[2:]
    label, separator, value = text.partition(":")
    if separator:
        for field, labels in _CORRECTION_LABELS.items():
            token = correction[field]
            if label.strip(" \t") in labels and value.strip(" \t") in (token, f"`{token}`"):
                return [field]
        raise ValueError("invalid approval correction label or value")
    fields = []
    for token in text.replace(" · ", " ").split():
        matches = [key for key, value in correction.items() if token in (value, f"`{value}`")]
        if len(matches) != 1:
            raise ValueError("unexpected text in approval correction")
        fields.extend(matches)
    return fields


def validate_approval_correction_markdown(parent, child, decision, revision, created_at):
    """Permit only the inherited report, derived header updates and public correction fields."""
    def lines(raw):
        return raw.decode("utf-8").replace("\r\n", "\n").rstrip("\n").split("\n")

    expected = lines(parent)
    for index, line in decision_header_lines(expected):
        if (anchor := decision_anchor(line)) is not None:
            expected[index] = decision_row(anchor, decision, decision["reason"])
        elif line.startswith("| 개정 번호 |"):
            expected[index] = f"| 개정 번호 | {revision} |"
        elif line.startswith("| 생성 시각 |"):
            expected[index] = f"| 생성 시각 | {created_at} |"

    proposed = lines(child)
    if proposed[:len(expected)] != expected:
        raise ValueError("changed inherited Markdown")
    footer = iter(proposed[len(expected):])
    heading = next((line.rstrip(" \t") for line in footer if line.strip(" \t")), None)
    if heading != f"## 운영자 정정 · {revision}":
        raise ValueError("missing approval correction footer")
    fields = [
        field for line in footer for field in _correction_fields(line, decision["correction"])
    ]
    if len(fields) != len(set(fields)) or not {"kind", "note_sha256"}.issubset(fields):
        raise ValueError("missing or duplicate public correction fields")
