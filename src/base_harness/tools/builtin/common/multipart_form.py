"""Strict `multipart/form-data` reading for a host that changes one text field.

Only an unambiguous form is read: a Content-Type with exactly one valid `boundary`
parameter (unquoted an RFC 2045 token, so no `:` or other tspecial; quoted any RFC 2046
bchars), CRLF framing that starts at the first byte (no preamble), a closing delimiter
followed by at most one CRLF (an unterminated body was truncated), the delimiter nowhere
else in the body, and parts whose only headers are Content-Disposition (`form-data`, a
quoted `name`, an optional quoted `filename`) and a well-formed Content-Type
(`type/subtype` with token or simple quoted-string parameters, none repeated). Anything
else reads as None, so every caller fails closed.

Offsets index the body text, so replacing one value keeps every other character: sibling
fields, part headers and the boundary framing are sent again unchanged. A value is only
ever replaced in a form whose every part is a text field: a file or binary part is never
resent, since its bytes may not be text and a text record of them is no proof of what was
sent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MULTIPART_MEDIA_TYPE = "multipart/form-data"

# RFC 2046 bchars without the space (a boundary must not end with one; none is simpler).
_BOUNDARY = re.compile(r"[0-9A-Za-z'()+_,./:=?-]{1,70}\Z")
# Unquoted, a parameter value is an RFC 2045 token: the bchars above without the tspecials
# ( ) , / : = ?. A server may end an unquoted boundary at any of them and read another one.
_TOKEN_BOUNDARY = re.compile(r"[0-9A-Za-z'+_.-]{1,70}\Z")
_TOKEN_CHARS = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_TOKEN = re.compile(_TOKEN_CHARS + r"\Z")
# A quoted-string without quoted-pairs: printable ASCII and tab, no " or backslash.
_QUOTED = r'"[\t\x20\x21\x23-\x5b\x5d-\x7e]*"'
_MEDIA_PARAMETER = rf"[ \t]*;[ \t]*(?P<name>{_TOKEN_CHARS})=(?:{_TOKEN_CHARS}|{_QUOTED})"
_MEDIA_TYPE = re.compile(
    rf"{_TOKEN_CHARS}/{_TOKEN_CHARS}(?P<parameters>(?:{_MEDIA_PARAMETER})*)[ \t]*\Z"
)
_MEDIA_PARAMETERS = re.compile(_MEDIA_PARAMETER)
_DISPOSITION = re.compile(r"form-data(?P<parameters>(?:[ \t]*;[ \t]*[A-Za-z]+=\"[^\"\\\r\n]*\")*)"
                          r"[ \t]*\Z", re.IGNORECASE)
_DISPOSITION_PARAMETER = re.compile(r"[ \t]*;[ \t]*(?P<name>[A-Za-z]+)=\"(?P<value>[^\"\\\r\n]*)\"")
_TEXT_PLAIN = re.compile(
    r"text/plain(?:[ \t]*;[ \t]*charset=(?:utf-?8|\"utf-?8\"))?[ \t]*\Z", re.IGNORECASE
)
_MAX_PARTS = 64


@dataclass(frozen=True, slots=True)
class MultipartPart:
    """One part of a strictly read form: its names and where its value lies in the body."""

    name: str
    filename: str | None  # None: no filename parameter (an empty one is still a file part)
    content_type: str  # the part's Content-Type header value, "" when it has none
    value_start: int
    value_end: int

    @property
    def is_text_field(self) -> bool:
        """A plain form field: no filename and no media type other than UTF-8 text."""
        return self.filename is None and (
            self.content_type == "" or _TEXT_PLAIN.fullmatch(self.content_type) is not None
        )

    def value(self, body: str) -> str:
        return body[self.value_start:self.value_end]


def multipart_boundary(content_type: object) -> str | None:
    """The boundary of a `multipart/form-data` Content-Type with no other parameter."""
    if not isinstance(content_type, str) or "\r" in content_type or "\n" in content_type:
        return None
    media, *parameters = content_type.split(";")
    if media.strip().lower() != MULTIPART_MEDIA_TYPE or len(parameters) != 1:
        return None
    name, separator, value = parameters[0].strip().partition("=")
    if not separator or name.strip().lower() != "boundary":
        return None
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
        return value if _BOUNDARY.fullmatch(value) else None
    return value if _TOKEN_BOUNDARY.fullmatch(value) else None


def _well_formed_media_type(value: str) -> bool:
    """`type/subtype` with token or simple quoted-string parameters, none named twice."""
    match = _MEDIA_TYPE.fullmatch(value)
    if match is None:
        return False
    names = [
        parameter.group("name").lower()
        for parameter in _MEDIA_PARAMETERS.finditer(match.group("parameters"))
    ]
    return len(set(names)) == len(names)


def _part(body: str, start: int, end: int) -> MultipartPart | None:
    head_end = body.find("\r\n\r\n", start, end)
    if head_end < 0:
        return None
    disposition: str | None = None
    content_type = ""
    seen: set[str] = set()
    for line in body[start:head_end].split("\r\n"):
        name, separator, value = line.partition(":")
        lowered = name.lower()
        if not separator or _TOKEN.fullmatch(name) is None or lowered in seen:
            return None  # also a folded line, which starts with whitespace
        seen.add(lowered)
        if lowered == "content-disposition":
            disposition = value.strip()
        elif lowered == "content-type":
            content_type = value.strip(" \t")
            if not _well_formed_media_type(content_type):
                return None  # an empty, malformed or ambiguous part media type
        else:
            return None  # Content-Transfer-Encoding and the like change what a value means
    match = _DISPOSITION.fullmatch(disposition or "")
    if match is None:
        return None
    parameters: dict[str, str] = {}
    for parameter in _DISPOSITION_PARAMETER.finditer(match.group("parameters")):
        key = parameter.group("name").lower()
        if key not in {"name", "filename"} or key in parameters:
            return None
        parameters[key] = parameter.group("value")
    if not parameters.get("name"):
        return None
    return MultipartPart(
        name=parameters["name"], filename=parameters.get("filename"),
        content_type=content_type, value_start=head_end + 4, value_end=end,
    )


def parse_multipart(body: object, boundary: str) -> tuple[MultipartPart, ...] | None:
    """The parts of a complete, strictly framed body, else None."""
    if not isinstance(body, str) or _BOUNDARY.fullmatch(boundary) is None:
        return None
    delimiter = "--" + boundary
    if not body.startswith(delimiter + "\r\n"):
        return None
    parts: list[MultipartPart] = []
    cursor = len(delimiter) + 2
    while True:
        end = body.find("\r\n" + delimiter, cursor)
        if end < 0:
            return None  # no closing delimiter: the body was cut short
        part = _part(body, cursor, end)
        if part is None:
            return None
        parts.append(part)
        after = end + 2 + len(delimiter)
        if body.startswith("--", after):
            if body[after + 2:] not in {"", "\r\n"}:
                return None  # an epilogue
            break
        if not body.startswith("\r\n", after):
            return None  # the delimiter is a prefix of longer text inside a part
        cursor = after + 2
        if len(parts) >= _MAX_PARTS:
            return None
    if body.count(delimiter) != len(parts) + 1:
        return None
    return tuple(parts)


def text_fields_only(parts: tuple[MultipartPart, ...]) -> bool:
    """Every part is a plain text field: no file part (any `filename`, even an empty one)
    and no part typed as anything but UTF-8 text."""
    return all(part.is_text_field for part in parts)


def _shape(parts: tuple[MultipartPart, ...]) -> list[tuple[str, str | None, str]]:
    return [(part.name, part.filename, part.content_type) for part in parts]


def replace_text_field(
    body: object, content_type: object, name: str, expected: str, value: str,
) -> str | None:
    """`body` with the value of its one text field `name` replaced, if that value is
    exactly `expected`; every other character is kept. None when the form is not strictly
    readable, any part is a file or binary part (the target or a sibling), the field is
    missing or repeated, or the new value would change the framing (it is read back and
    must give the same parts)."""
    boundary = multipart_boundary(content_type)
    parts = parse_multipart(body, boundary) if boundary is not None else None
    if parts is None or boundary is None or not isinstance(body, str):
        return None
    if not text_fields_only(parts):
        return None
    matches = [part for part in parts if part.name == name]
    if len(matches) != 1 or not matches[0].is_text_field or matches[0].value(body) != expected:
        return None
    target = matches[0]
    replaced = body[:target.value_start] + value + body[target.value_end:]
    reread = parse_multipart(replaced, boundary)
    if reread is None or _shape(reread) != _shape(parts):
        return None
    index = parts.index(target)
    if reread[index].value(replaced) != value:
        return None
    return replaced


__all__ = [
    "MULTIPART_MEDIA_TYPE",
    "MultipartPart",
    "multipart_boundary",
    "parse_multipart",
    "replace_text_field",
    "text_fields_only",
]
