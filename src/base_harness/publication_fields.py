"""Decision rows and section boundaries in published report Markdown."""

import html
import re
import unicodedata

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
