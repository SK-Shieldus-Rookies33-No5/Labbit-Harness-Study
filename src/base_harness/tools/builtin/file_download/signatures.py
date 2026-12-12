"""Host-owned content signatures of well-known, non-secret target files (BUG-11).

A configured traversal target such as `/etc/passwd` used to be confirmed only by operator
substring markers, all of which had to appear. A marker list naming a line that a minimal
image does not have (`daemon:x:` on a distroless or busybox root file system) or a single
marker (`["root:"]`) therefore made FAIL unreachable even when the file was returned.

A signature here recognises the *whole* captured body of one well-known file by that file's
grammar, not by a substring: every non-blank line must be a valid entry, so an HTML error
page, a JSON error, a wrapper around the file or a reflected request value never matches.
Evidence quotes are fixed literal anchors defined in this module and found verbatim in the
body, never file content, so a proof excerpt cannot carry a password hash, a user or host
name, an address or a configuration value.

Deliberately absent: files whose purpose is to hold secrets (`/etc/shadow`,
`/proc/self/environ`, Spring `application.properties`/`application.yml`, `.env`). A
target outside this catalog still needs two or more operator markers.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass

# One entry of /etc/passwd: name:password:uid:gid:gecos:home:shell (seven fields).
_PASSWD_ENTRY = re.compile(
    r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}\$?:[^:]*:[0-9]{1,10}:[0-9]{1,10}:[^:]*:[^:]*:[^:]*"
)
# One entry of /etc/group: name:password:gid:members (four fields).
_GROUP_ENTRY = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}:[^:]*:[0-9]{1,10}:[^:]*")
# The superuser entry with a shadowed password field; the literal is the quoted anchor.
_PASSWD_ROOT = ("root:x:0:0:", "root:*:0:0:")
_GROUP_ROOT = ("root:x:0:", "root:*:0:")
_IPV4 = re.compile(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}")
# At least two colons, as every IPv6 text form has; "cafe:" is not an address.
_IPV6 = re.compile(r"(?=[^:]*:[^:]*:)[0-9A-Fa-f:.]{2,45}(?:%[A-Za-z0-9_.-]{1,32})?")
_HOSTNAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}")
_LOOPBACK = ("127.0.0.1", "::1")
_PROC_VERSION = re.compile(r"Linux version [0-9]+\.[0-9]+\S* \(.+\) .*#[0-9]+.*")
_INI_LINE = re.compile(r"(?:;.*|\[[^\]\r\n]{1,64}\]|[^=\[;][^=]{0,127}=.*)")
_WIN_INI_SECTIONS = ("[fonts]", "[extensions]", "[mci extensions]", "[files]", "[Mail]")
_XML_PROLOGUE = re.compile(
    r"(?:\s|<\?xml[^>]{0,256}\?>|<!--(?:(?!-->).){0,4096}-->|<!DOCTYPE[^>]{0,1024}>)*",
    re.DOTALL,
)
_WEB_XML_SCHEMAS = (
    "https://jakarta.ee/xml/ns/jakartaee",
    "http://xmlns.jcp.org/xml/ns/javaee",
    "http://java.sun.com/xml/ns/javaee",
    "http://java.sun.com/xml/ns/j2ee",
    "http://java.sun.com/dtd/web-app_2_3.dtd",
    "http://java.sun.com/j2ee/dtds/web-app_2_2.dtd",
)
_SEMVER = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]{1,64})?")
_PACKAGE_SECTIONS = ("dependencies", "devDependencies", "scripts")


def _lines(text: str) -> list[str] | None:
    """Body lines without line terminators; None for text no plain system file holds."""
    if not isinstance(text, str) or not text.strip():
        return None
    text = text.removeprefix("\ufeff")
    if any(ch in text for ch in ("\x00", "\ufffd")) or re.search(r"[\x01-\x08\x0b-\x1f\x7f]",
                                                                   text.replace("\r\n", "\n")):
        return None
    return [line.rstrip("\r") for line in text.split("\n")]


def _colon_file(
    text: str, entry: re.Pattern[str], roots: tuple[str, ...], comments: bool
) -> tuple[str, ...] | None:
    """A passwd- or group-format file: every line an entry (or blank, or a `#` comment when
    the platform allows one), at least two entries, one of them the superuser entry."""
    lines = _lines(text)
    if lines is None:
        return None
    entries = 0
    anchor = None
    for line in lines:
        if not line.strip() or (comments and line.startswith("#")):
            continue
        if entry.fullmatch(line) is None:
            return None
        entries += 1
        anchor = anchor or next((root for root in roots if line.startswith(root)), None)
    return (anchor,) if entries >= 2 and anchor is not None else None


def _passwd(text: str) -> tuple[str, ...] | None:
    return _colon_file(text, _PASSWD_ENTRY, _PASSWD_ROOT, comments=True)


def _group(text: str) -> tuple[str, ...] | None:
    return _colon_file(text, _GROUP_ENTRY, _GROUP_ROOT, comments=True)


def _hosts(text: str) -> tuple[str, ...] | None:
    """Every non-comment line is an address followed by host names; at least two entries, and
    a loopback address maps `localhost`."""
    lines = _lines(text)
    if lines is None:
        return None
    entries = 0
    loopback = False
    for line in lines:
        fields = line.split("#", 1)[0].split()
        if not fields:
            continue
        address, names = fields[0], fields[1:]
        if (
            not names
            or (_IPV4.fullmatch(address) is None and _IPV6.fullmatch(address) is None)
            or any(_HOSTNAME.fullmatch(name) is None for name in names)
        ):
            return None
        entries += 1
        loopback = loopback or (address in _LOOPBACK and "localhost" in names)
    return ("localhost",) if entries >= 2 and loopback else None


def _proc_version(text: str) -> tuple[str, ...] | None:
    """The single kernel banner line of Linux `/proc/version`."""
    lines = _lines(text)
    if lines is None:
        return None
    content = [line for line in lines if line.strip()]
    if len(content) != 1 or _PROC_VERSION.fullmatch(content[0]) is None:
        return None
    return ("Linux version",)


def _win_ini(text: str) -> tuple[str, ...] | None:
    """An INI file whose every line is a comment, a section header or a key, with at least two
    of the stock Windows `win.ini` sections."""
    lines = _lines(text)
    if lines is None:
        return None
    sections = []
    for line in lines:
        if not line.strip():
            continue
        if _INI_LINE.fullmatch(line) is None:
            return None
        if line in _WIN_INI_SECTIONS and line not in sections:
            sections.append(line)
    return tuple(sections) if len(sections) >= 2 else None


def _web_xml(text: str) -> tuple[str, ...] | None:
    """A Java EE / Jakarta deployment descriptor: only an XML prologue precedes the `web-app`
    root element, its start tag or DOCTYPE names a servlet schema, and the body ends with the
    root's end tag. Regular expressions only: an XML parser would expand entities."""
    if _lines(text) is None:
        return None
    body = text.removeprefix("\ufeff").strip()
    start = body.find("<web-app")
    if start < 0 or not body.endswith("</web-app>"):
        return None
    if _XML_PROLOGUE.fullmatch(body[:start]) is None:
        return None
    if body[start + len("<web-app")] not in " \t\r\n>":
        return None
    tag_end = body.find(">", start)
    header = body[: tag_end + 1]
    schema = next((value for value in _WEB_XML_SCHEMAS if value in header), None)
    return ("<web-app", schema, "</web-app>") if schema is not None else None


def _package_json(text: str) -> tuple[str, ...] | None:
    """A Node.js manifest: one JSON object with a string name, a semantic version and at least
    one dependency or script table. The anchors are the literal JSON keys."""
    if _lines(text) is None:
        return None
    try:
        document = json.loads(text.removeprefix("\ufeff"))
    except (ValueError, RecursionError):
        return None
    if (
        not isinstance(document, dict)
        or not isinstance(document.get("name"), str)
        or not isinstance(document.get("version"), str)
        or _SEMVER.fullmatch(document["version"]) is None
    ):
        return None
    sections = [key for key in _PACKAGE_SECTIONS if isinstance(document.get(key), dict)]
    anchors = ('"name"', '"version"', *(f'"{key}"' for key in sections))
    if not sections or any(anchor not in text for anchor in anchors):
        return None
    return anchors


@dataclass(frozen=True)
class FileSignature:
    """How the host recognises one well-known file returned whole in a response body."""

    signature_id: str
    label: str
    recognise: Callable[[str], tuple[str, ...] | None]

    def match(self, text: object) -> tuple[str, ...] | None:
        """The fixed anchors to quote when `text` is this file in full, else None."""
        if not isinstance(text, str):
            return None
        anchors = self.recognise(text)
        if anchors is None or not anchors or any(anchor not in text for anchor in anchors):
            return None
        return anchors


_POSIX = {
    "/etc/passwd": FileSignature("posix-passwd", "POSIX /etc/passwd 계정 목록 형식", _passwd),
    "/etc/group": FileSignature("posix-group", "POSIX /etc/group 그룹 목록 형식", _group),
    "/etc/hosts": FileSignature("hosts-table", "/etc/hosts 호스트 표 형식", _hosts),
    "/proc/version": FileSignature(
        "linux-proc-version", "Linux /proc/version 커널 배너", _proc_version
    ),
    "/WEB-INF/web.xml": FileSignature(
        "java-web-xml", "Java 웹 애플리케이션 배포 서술자(WEB-INF/web.xml)", _web_xml
    ),
    "/package.json": FileSignature(
        "node-package-json", "Node.js package.json 매니페스트", _package_json
    ),
}
# Windows paths are case-insensitive; the system directory has had two names.
_WINDOWS = {
    "/windows/win.ini": FileSignature("windows-win-ini", "Windows win.ini 형식", _win_ini),
    "/winnt/win.ini": FileSignature("windows-win-ini", "Windows win.ini 형식", _win_ini),
}


def signature_for(target_path: str) -> FileSignature | None:
    """The built-in signature of a configured target path, or None when there is none."""
    if not isinstance(target_path, str):
        return None
    return _POSIX.get(target_path) or _WINDOWS.get(target_path.lower())


def known_targets() -> tuple[str, ...]:
    """Every target path with a built-in signature, for documentation and tests."""
    return (*_POSIX, *_WINDOWS)
