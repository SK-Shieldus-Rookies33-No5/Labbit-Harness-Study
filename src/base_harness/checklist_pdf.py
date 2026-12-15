"""Offline catalog for the Labbit checklist table layout and its host-evidence projection."""

from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import re
import signal
import stat
import subprocess
import time
import unicodedata
import xml.etree.ElementTree as ET
from bisect import bisect_right
from collections import Counter, defaultdict
from collections.abc import Sequence
from contextlib import ExitStack, suppress
from dataclasses import asdict, dataclass, field
from itertools import pairwise
from statistics import median
from typing import Any, Literal

from . import pdf_process
from .errors import ConfigError
from .verdict_tiers import VALID_PAIRS

Scope = Literal["common", "web_only", "app_only", "appendix_mobile", "unknown"]
Target = Literal["web", "mobile", "all"]
Verdict = Literal["PASS", "FAIL", "REVIEW"]
MatrixVerdict = Literal["PASS", "FAIL", "REVIEW", "NOT_APPLICABLE"]
MatrixTier = Literal[
    "specialist_verifier", "host_contract", "llm_assessed", "unassessed", "not_applicable"
]
MAX_PDF_BYTES = 8 << 20
MAX_XML_BYTES = 16 << 20


class ChecklistPdfError(ConfigError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _error(reason: str, message: str = "") -> ChecklistPdfError:
    return ChecklistPdfError(f"checklist_pdf_{reason}", message or reason.replace("_", " "))


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass(frozen=True, slots=True)
class ChecklistItem:
    item_id: str
    section: str
    number: str
    title: str
    description: str
    web_mapping: str
    mobile_mapping: str
    pages: tuple[int, ...]
    scope: Scope
    applicable: bool
    inapplicable_reason: str | None = None


@dataclass(frozen=True, slots=True)
class ChecklistCatalog:
    source_name: str
    pdf_sha256: str
    page_count: int
    target_kind: Target
    items: tuple[ChecklistItem, ...]
    schema_version: str = field(default="checklist-pdf-1", init=False)
    catalog_digest: str = field(init=False)

    def __post_init__(self):
        if self.target_kind not in ("web", "mobile", "all"):
            raise _error("invalid_target")
        payload = dict(
            pdf_sha256=self.pdf_sha256,
            target_kind=self.target_kind,
            items=[asdict(item) for item in self.items],
        )
        object.__setattr__(
            self, "catalog_digest", hashlib.sha256(_json(payload).encode()).hexdigest()
        )

    def to_dict(self) -> dict[str, Any]:
        return json.loads(_json(asdict(self)))

    @classmethod
    def from_dict(cls, data: Any) -> ChecklistCatalog:
        """Reconstruct and verify a serialized catalog (`checklist_catalog.json`)."""
        if not isinstance(data, dict) or data.get("schema_version") != "checklist-pdf-1":
            raise _error("invalid_catalog", "invalid checklist catalog schema")
        source_name = data.get("source_name")
        pdf_sha256 = data.get("pdf_sha256")
        page_count = data.get("page_count")
        target_kind = data.get("target_kind")
        raw_items = data.get("items")
        expected_digest = data.get("catalog_digest")
        if (
            not isinstance(source_name, str)
            or not source_name.strip()
            or not isinstance(pdf_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", pdf_sha256)
            or type(page_count) is not int
            or page_count < 1
            or target_kind not in ("web", "mobile", "all")
            or not isinstance(raw_items, list)
            or not isinstance(expected_digest, str)
        ):
            raise _error("invalid_catalog", "malformed checklist catalog fields")
        valid_scopes = ("common", "web_only", "app_only", "appendix_mobile", "unknown")
        items: list[ChecklistItem] = []
        for raw in raw_items:
            if not isinstance(raw, dict):
                raise _error("invalid_catalog", "malformed checklist catalog item")
            pages = raw.get("pages")
            if (
                not isinstance(pages, list)
                or any(type(p) is not int or p < 1 for p in pages)
                or not all(
                    isinstance(raw.get(k), str)
                    for k in (
                        "item_id", "section", "number", "title", "description",
                        "web_mapping", "mobile_mapping",
                    )
                )
                or raw.get("scope") not in valid_scopes
                or type(raw.get("applicable")) is not bool
                or (
                    raw.get("inapplicable_reason") is not None
                    and not isinstance(raw.get("inapplicable_reason"), str)
                )
            ):
                raise _error("invalid_catalog", "malformed checklist catalog item")
            items.append(
                ChecklistItem(
                    item_id=raw["item_id"],
                    section=raw["section"],
                    number=raw["number"],
                    title=raw["title"],
                    description=raw["description"],
                    web_mapping=raw["web_mapping"],
                    mobile_mapping=raw["mobile_mapping"],
                    pages=tuple(pages),
                    scope=raw["scope"],
                    applicable=raw["applicable"],
                    inapplicable_reason=raw.get("inapplicable_reason"),
                )
            )
        catalog = cls(
            source_name=source_name,
            pdf_sha256=pdf_sha256,
            page_count=page_count,
            target_kind=target_kind,
            items=tuple(items),
        )
        if catalog.catalog_digest != expected_digest:
            raise _error("invalid_catalog", "checklist catalog digest mismatch")
        return catalog

    def planner_summary(self, max_bytes: int = 1536) -> str:
        """A bounded JSON inventory of open identifiers in document order."""
        ids = [item.item_id for item in self.items if item.applicable]
        sample: list[str] = []
        summary = {"open": len(ids), "item_ids": sample}
        if len(_json(summary).encode()) > max_bytes:
            raise _error("summary_budget")
        for item_id in ids:
            sample.append(item_id)
            if len(_json(summary).encode()) > max_bytes:
                sample.pop()
                break
        return _json(summary)


@dataclass(frozen=True, slots=True)
class ChecklistEvidenceInput:
    """The adapter supplies only finalized findings with host-owned item attribution."""

    finding_id: str
    item_ids: tuple[str, ...]
    check: str
    verdict: Verdict
    assurance_tier: str
    scope_summary: str
    evidence_refs: tuple[str, ...] = ()
    obligation_id: str | None = None


@dataclass(frozen=True, slots=True)
class ChecklistObligation:
    item_id: str
    obligation_ids: tuple[str, ...]
    scope_equivalent: bool = False


@dataclass(frozen=True, slots=True)
class ChecklistMatrixRow:
    item_id: str
    section: str
    title: str
    pages: tuple[int, ...]
    verdict: MatrixVerdict
    assurance_tier: MatrixTier
    reason_code: str
    supporting_evidence: tuple[dict[str, Any], ...]


@dataclass(frozen=True, slots=True)
class ChecklistMatrix:
    catalog_digest: str
    rows: tuple[ChecklistMatrixRow, ...]


_STRENGTH = ("llm_assessed", "host_contract", "specialist_verifier")


def _decision(item, findings, mappings):
    if not item.applicable:
        return "NOT_APPLICABLE", "not_applicable", "CHECKLIST_NOT_APPLICABLE"
    assessed = [
        ev
        for ev in findings
        if ev.finding_id.strip() and ev.verdict in VALID_PAIRS.get(ev.assurance_tier, ())
    ]
    failures = [ev.assurance_tier for ev in assessed if ev.verdict == "FAIL"]
    if failures:
        return "FAIL", max(failures, key=_STRENGTH.index), "CHECKLIST_ITEM_FAILED"
    if (
        len(mappings) == 1
        and mappings[0].scope_equivalent is True
        and mappings[0].obligation_ids
        and all(x.strip() for x in mappings[0].obligation_ids)
        and all(ev.verdict == "PASS" for ev in findings)
        and len({ev.finding_id for ev in findings}) == len(set(findings))
    ):
        by_id = defaultdict(list)
        for ev in assessed:
            if (
                ev.assurance_tier in ("specialist_verifier", "host_contract")
                and ev.evidence_refs
                and all(ref.strip() for ref in ev.evidence_refs)
            ):
                by_id[ev.obligation_id].append(ev.assurance_tier)
        required = mappings[0].obligation_ids
        if all(by_id[oid] for oid in required):
            # The weakest necessary obligation limits the assurance of the whole item.
            strongest = (max(by_id[oid], key=_STRENGTH.index) for oid in required)
            return "PASS", min(strongest, key=_STRENGTH.index), "CHECKLIST_OBLIGATIONS_VERIFIED"
    return "REVIEW", "unassessed", "CHECKLIST_UNASSESSED"


def evaluate_checklist_matrix(
    catalog: ChecklistCatalog,
    evidence: Sequence[ChecklistEvidenceInput],
    obligations: Sequence[ChecklistObligation] = (),
) -> ChecklistMatrix:
    by_item = defaultdict(list)
    mappings = defaultdict(list)
    for ev in evidence:
        for item_id in dict.fromkeys(ev.item_ids):
            by_item[item_id].append(ev)
    for mapping in obligations:
        mappings[mapping.item_id].append(mapping)
    rows = []
    for item in catalog.items:
        findings = by_item[item.item_id]
        rows.append(
            ChecklistMatrixRow(
                item.item_id,
                item.section,
                item.title,
                item.pages,
                *_decision(item, findings, mappings[item.item_id]),
                tuple(asdict(ev) for ev in findings),
            )
        )
    return ChecklistMatrix(catalog.catalog_digest, tuple(rows))


def load_checklist_pdf_bytes(
    path: str | os.PathLike, anchor: str | os.PathLike | None = None
) -> bytes:
    """Walk original path components. With an anchor, the spelling must be relative."""
    try:
        raw = os.fspath(path)
        if not isinstance(raw, str) or not raw or "\0" in raw or raw.startswith("~"):
            raise _error("invalid_path")
        absolute = raw.startswith("/")
        if anchor is not None and absolute:
            raise _error("path_escape")
        parts = (raw[1:] if absolute else raw).split("/")
        if any(p in ("", "..") for p in parts) or not parts[-1].lower().endswith(".pdf"):
            raise _error("invalid_path")
        directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        with ExitStack() as stack:

            def opened(name, flags, parent=None):
                fd = os.open(name, flags, dir_fd=parent)
                stack.callback(os.close, fd)
                return fd

            parent = opened(anchor if anchor is not None else ("/" if absolute else "."), directory)
            for part in parts[:-1]:
                parent = opened(part, directory, parent)
            fd = opened(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, parent)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise _error("not_regular")
            if info.st_size > MAX_PDF_BYTES:
                raise _error("too_large")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(MAX_PDF_BYTES + 1)
            if len(data) > MAX_PDF_BYTES:
                raise _error("too_large")
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _error("symlink") from exc
        raise _error("invalid_path") from exc
    except (TypeError, ValueError) as exc:
        raise _error("invalid_path") from exc
    if not re.match(rb"%PDF-(?:1\.[0-7]|2\.0)\b", data) or b"%%EOF" not in data[-1024:]:
        raise _error("unreadable")
    return data


def _run(args, data, deadline, limit):
    try:
        child = subprocess.Popen(
            ("/usr/bin/prlimit", "--as=268435456", "--cpu=10:10", "--", *args),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env={"LC_ALL": "C", "PATH": ""},
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        raise _error("parser_unavailable") from exc
    with child:
        try:
            return pdf_process.exchange(child, data, deadline, limit)
        except pdf_process.ExchangeError as exc:
            raise _error(exc.reason) from None
        except OSError as exc:
            raise _error("unreadable") from exc
        finally:
            if child.returncode is None:
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)


def parse_checklist_pdf(
    path: str | os.PathLike, anchor: str | os.PathLike | None = None, target_kind: Target = "web"
) -> ChecklistCatalog:
    data = load_checklist_pdf_bytes(path, anchor)
    deadline = time.monotonic() + 20
    info = _run(("/usr/bin/pdfinfo", "-"), data, deadline, 16384)
    if re.findall(rb"^Encrypted:[ \t]*([^\r\n]*)", info, re.M) != [b"no"]:
        raise _error("encrypted", "PDF encryption status must be explicitly no")
    pages = re.findall(rb"^Pages:[ \t]*([^\r\n]*)", info, re.M)
    if len(pages) != 1 or not re.fullmatch(rb"[1-9][0-9]{0,2}", pages[0]) or int(pages[0]) > 200:
        raise _error("page_count")
    xml = _run(
        ("/usr/bin/pdftotext", "-bbox-layout", "-enc", "UTF-8", "-", "-"),
        data,
        deadline,
        MAX_XML_BYTES,
    )
    return parse_checklist_pdf_xml(
        xml,
        source_name=os.path.basename(path),
        pdf_sha256=hashlib.sha256(data).hexdigest(),
        page_count=int(pages[0]),
        target_kind=target_kind,
    )


@dataclass(frozen=True, slots=True)
class _Word:
    text: str
    left: float
    right: float
    center: float
    height: float


def _key(text):
    return "".join(unicodedata.normalize("NFKC", text).split())


def _coord(elem, name):
    value = float(elem.attrib[name])
    if not math.isfinite(value):
        raise _error("layout_unrecognized", "Non-finite PDF coordinate")
    return value


def _read_pages(xml, page_count):
    if len(xml) > MAX_XML_BYTES:
        raise _error("limit_exceeded")
    try:
        raw = xml.decode("utf-8") if isinstance(xml, bytes) else xml
        if len(raw.encode()) > MAX_XML_BYTES or raw.count("<doc>") != 1 or raw.count("</doc>") != 1:
            raise _error("invalid_xml")
        doc = raw[raw.index("<doc>") : raw.index("</doc>") + 6]
        if "<!" in doc or "<?" in doc:
            raise _error("invalid_xml")
        root = ET.fromstring(doc)
        if (root.text or "").strip():
            raise _error("invalid_xml", "Text outside a page")
        elems = list(root)
        if (
            not 0 < len(elems) <= 200
            or any(p.tag != "page" for p in elems)
            or page_count is not None
            and page_count != len(elems)
        ):
            raise _error("page_count")
        pages = []
        total = 0
        for elem in elems:
            width, height = _coord(elem, "width"), _coord(elem, "height")
            if min(width, height) <= 0:
                raise _error("layout_unrecognized")
            words = []
            for node in elem.iter():
                if node.tail and node.tail.strip():
                    raise _error("invalid_xml", "Text outside a word")
                if node.tag != "word":
                    if (
                        (node.tag == "page" and node is not elem)
                        or node.tag not in ("page", "flow", "block", "line")
                        or (node.text or "").strip()
                    ):
                        raise _error("invalid_xml", "Unsupported table markup")
                    continue
                total += 1
                if total > 200_000:
                    raise _error("limit_exceeded")
                x, y, r, b = (_coord(node, k) for k in ("xMin", "yMin", "xMax", "yMax"))
                if not (
                    0 <= x < r <= width
                    and 0 <= y < b <= height
                    and (node.text or "").strip()
                    and not len(node)
                ):
                    raise _error("layout_unrecognized", "Invalid word box")
                # Coordinates in the supported print template's horizontal units.
                words.append(
                    _Word(
                        node.text,
                        x * 595.92 / width,
                        r * 595.92 / width,
                        (y + b) / 2,
                        round(b - y, 1),
                    )
                )
            pages.append((height, words))
        return pages
    except (UnicodeError, ET.ParseError, ValueError, KeyError, OverflowError) as exc:
        raise _error("invalid_xml") from exc


def _groups(words, offsets):
    """Greedy line membership within 4pt of the first corrected center; stable xy ties."""

    def order(w):
        return w.center - offsets.get(w.height, 0), w.left, w.right, w.text

    groups = []
    for w in sorted(words, key=order):
        y = order(w)[0]
        if not groups or y - groups[-1][0] > 4:
            groups.append((y, []))
        groups[-1][1].append(w)
    return [(y, sorted(line, key=lambda w: (w.left, w.right, w.text))) for y, line in groups]


def _lines(pages):
    freq = Counter(w.height for _, words in pages for w in words)
    if not freq:
        raise _error("layout_unrecognized")
    ref = min(freq, key=lambda h: (-freq[h], h))
    samples = defaultdict(list)
    for _, words in pages:
        for _, line in _groups(words, {}):
            centers = [w.center for w in line if w.height == ref]
            if centers:
                base = median(centers)
                for w in line:
                    if w.height != ref:
                        samples[w.height].append(w.center - base)
    offsets = {h: median(values) for h, values in samples.items()}
    result = [_groups(words, offsets) for _, words in pages]
    gaps = Counter(
        round(y2 - y1, 2)
        for page in result
        for (y1, _), (y2, _) in pairwise(page)
        if 10 <= y2 - y1 <= 20
    )
    pitch = min(gaps, key=lambda p: (-gaps[p], p)) if gaps else 15.35
    return result, pitch


def _text(words):
    chunks = []
    previous = None
    for w in words:
        if previous and w.left - previous.right > 1:
            chunks.append(" ")
        chunks.append(w.text)
        previous = w
    return "".join(chunks)


# The supported print layouts have fixed gutters relative to page width. Using
# independently known gutters prevents a centered heading from moving body text
# into its neighbour. Other templates require a separate validated layout.
_COMMON = (72, 160, 248, 335, 436, 525)
_WEB = (72, 160, 279, 417, 525)
_APP = (72, 160, 257, 404, 525)
_MOB = (72, 187, 274, 525)
_HEADERS = {
    _COMMON: (("번호", "점검항목", "설명", "웹매핑기준", "모바일매핑기준"),),
    _WEB: (
        ("번호", "점검항목", "설명", "매핑기준"),
        ("번호", "점검항목", "설명", "웹전용매핑기준"),
    ),
    _APP: (("번호", "점검항목", "설명", "앱전용매핑기준"),),
}
_LABELS = {"I.웹/앱공통": "common", "II.웹전용": "web_only", "III.앱전용": "app_only"}


def _join_cell(lines, right_edge):
    parts = []
    previous = None
    for line in lines:
        if previous:
            glyph_width = (previous.right - previous.left) / len(previous.text)
            # A full-width character at each side of a tight wrap is usually
            # one Korean word split by the renderer. Other wraps keep a space.
            tight_wrap = (
                right_edge - previous.right < glyph_width + 5
                and unicodedata.east_asian_width(previous.text[-1]) == "W"
                and unicodedata.east_asian_width(line[0].text[0]) == "W"
            )
            if not tight_wrap:
                parts.append(" ")
        parts.append(_text(line))
        previous = line[-1]
    return "".join(parts)


def _cells(band, edges):
    columns = [[] for _ in edges[1:]]
    for _, words in band:
        line = [[] for _ in columns]
        for w in words:
            col = bisect_right(edges, w.left) - 1
            if not 0 <= col < len(columns) or w.right > edges[col + 1]:
                raise _error("layout_unrecognized", "Word outside a unique table cell")
            line[col].append(w)
        for cell, group in zip(columns, line, strict=True):
            if group:
                cell.append(group)
    return [_join_cell(lines, right) for lines, right in zip(columns, edges[1:], strict=True)]


def _header(line):
    for edges, patterns in _HEADERS.items():
        try:
            names = tuple(_key(v) for v in _cells([line], edges))
        except ChecklistPdfError:
            continue
        if names in patterns:
            return edges
    raise _error("layout_unrecognized", "Incomplete or unsupported table header")


class _Table:
    def __init__(self, target_kind):
        self.target = target_kind
        self.section = ""
        self.scope = "unknown"
        self.counts = Counter()
        self.expected = {}
        self.count_stage = None
        self.edges = None
        self.appendix = False
        self.items = []

    def preamble(self, key):
        if key in ("최종항목수", "구분항목수") or re.fullmatch(r"(?:[IVX]+\..+|합계)[0-9]+", key):
            labels = ("최종항목수", "구분항목수", *_LABELS, "합계")
            index = self.count_stage or 0
            if index >= len(labels):
                raise _error("count_mismatch")
            label = labels[index]
            if index < 2:
                valid = key == label
            else:
                match = re.fullmatch(re.escape(label) + r"([1-9][0-9]{0,2})", key)
                valid = bool(match)
                if match:
                    self.expected[label.split(".")[0]] = int(match[1])
            if not valid:
                raise _error("count_mismatch")
            self.count_stage = index + 1
            return True
        if self.count_stage not in (None, 6):
            raise _error("count_mismatch")
        return False

    def heading(self, section, key):
        if (
            self.appendix
            or section in self.counts
            or (self.section and not self.counts[self.section])
        ):
            raise _error("layout_unrecognized", "Invalid section transition")
        self.section = section
        self.scope = _LABELS.get(key.removesuffix("항목"), "unknown")
        self.edges = None

    def add(self, item_id, number, cells, page):
        scope = "appendix_mobile" if self.appendix else self.scope
        excluded = (self.target == "web" and scope in ("app_only", "appendix_mobile")) or (
            self.target == "mobile" and scope == "web_only"
        )
        if len(self.items) >= 512:
            raise _error("limit_exceeded")
        self.items.append(
            ChecklistItem(
                item_id,
                self.section,
                number,
                *cells,
                (page,),
                scope,
                not excluded,
                f"{scope}_scope" if excluded else None,
            )
        )
        self.counts[self.section] += 1

    def band(self, band, page, continuation):
        # The appendix lacks a caption. Require the completed approved app
        # section, a fresh three-cell layout and MOB-01 in its identifier cell.
        tokens = [w for _, line in band for w in line]
        transition = (
            self.scope == "app_only"
            and self.counts["III"] == self.expected.get("III", 8)
            and any(w.text == "[MOB-01]" and 187 <= w.left < w.right <= 274 for w in tokens)
        )
        if transition and any(
            w.text.isascii() and w.text.isdigit() and w.left < 160 for w in tokens
        ):
            transition = False
        if self.appendix or transition:
            title, ident, description = _cells(band, _MOB)
            index = self.counts["appendix:MOB"] + 1
            if ident != f"[MOB-{index:02}]" or not title or not any(w.left < 160 for w in tokens):
                raise _error("layout_unrecognized", "Invalid appendix identifier or title")
            self.appendix = True
            self.section = "appendix:MOB"
            self.add(ident[1:-1], f"{index:02}", [title, description, "", ""], page)
            return
        if self.edges is None:
            raise _error("layout_unrecognized", "Body before table header")
        number, title, description, *mapping = _cells(band, self.edges)
        if self.edges == _APP:
            mapping.insert(0, "")
        elif self.edges == _WEB:
            mapping.append("")
        cells = [title, description, *mapping]
        if number:
            if number != str(self.counts[self.section] + 1):
                raise _error("layout_unrecognized", "Nonsequential row number")
            self.add(f"{self.section}-{number}", number, cells, page)
        elif (
            continuation
            and self.items
            and self.items[-1].section == self.section
            and self.items[-1].pages[-1] == page - 1
        ):
            old = self.items[-1]
            merged = [
                " ".join(filter(None, pair))
                for pair in zip(
                    (old.title, old.description, old.web_mapping, old.mobile_mapping),
                    cells,
                    strict=True,
                )
            ]
            self.items[-1] = ChecklistItem(
                old.item_id,
                old.section,
                old.number,
                *merged,
                (*old.pages, page),
                old.scope,
                old.applicable,
                old.inapplicable_reason,
            )
        else:
            raise _error("layout_unrecognized", "Row fragment without adjacent owner")

    def page(self, lines, page, threshold):
        if not lines:
            raise _error("layout_unrecognized", "Empty page")
        band = []
        continued = False
        needs_header = bool(self.section and not self.appendix)
        for pos, line in enumerate(lines):
            y, words = line
            key = _key(_text(words))
            if not self.section and self.preamble(key):
                continue
            heading = re.fullmatch(r"([IVX]{1,8})\.(.+)", key)
            if heading and words[0].left < 75:
                if band:
                    self.band(band, page, continued)
                    band = []
                self.heading(heading[1], key)
                needs_header = True
                continued = False
            elif key.startswith("번호") and self.section and words[0].left < 160:
                edges = _header(line)
                if self.appendix or not needs_header or (self.edges and self.edges != edges):
                    raise _error("layout_unrecognized", "Unexpected table header")
                if (
                    (self.scope == "common" and edges != _COMMON)
                    or (self.scope == "app_only" and edges != _APP)
                    or (self.scope == "web_only" and edges != _WEB)
                ):
                    raise _error("layout_unrecognized", "Header disagrees with section")
                continued = pos == 0 and self.edges == edges
                self.edges = edges
                needs_header = False
                if pos == len(lines) - 1:
                    raise _error("layout_unrecognized", "Header without body")
            elif self.section:
                if needs_header:
                    raise _error("layout_unrecognized", "Missing continuation header")
                if band and y - band[-1][0] > threshold:
                    self.band(band, page, continued)
                    band = []
                    continued = False
                band.append(line)
            elif key.startswith("번호"):
                raise _error("layout_unrecognized", "Table without section")
        if band:
            self.band(band, page, continued)


def parse_checklist_pdf_xml(
    xml: bytes | str,
    *,
    source_name: str,
    pdf_sha256: str,
    page_count: int | None = None,
    target_kind: Target = "web",
) -> ChecklistCatalog:
    """Parse Poppler bbox output. The caller supplies provenance for these extracted bytes."""
    pages = _read_pages(xml, page_count)
    page_lines, pitch = _lines(pages)
    table = _Table(target_kind)
    for i, ((height, _), lines) in enumerate(zip(pages, page_lines, strict=True), 1):
        body = []
        for y, words in lines:
            if (
                y >= height - 60
                and words[0].left < 50
                and words[-1].left > 540
                and _key(_text(words[:-1])) == "종합_최종수정"
                and words[-1].text == str(i)
            ):
                continue
            body.append((y, words))
        table.page(body, i, pitch * 1.19)
    if not table.items or not table.counts[table.section]:
        raise _error("layout_unrecognized")
    if table.expected:
        observed = {k: v for k, v in table.counts.items() if k != "appendix:MOB"}
        if table.expected != {**observed, "합계": sum(observed.values())}:
            raise _error("count_mismatch")
    # This edition declares only its numbered total in print. Its appendix
    # denominator is known independently, including the headerless final page.
    pinned = pdf_sha256 == "e9795a3fd41a7abed8cf4db4d511aa853544421438dab404d53f14d757631c01"
    if pinned and (
        len(pages) != 26 or table.counts != {"I": 53, "II": 2, "III": 8, "appendix:MOB": 17}
    ):
        raise _error("count_mismatch")
    if table.appendix and table.counts["appendix:MOB"] != 17:
        raise _error("count_mismatch", "Incomplete MOB appendix")
    for item in table.items:
        if not item.title:
            raise _error("layout_unrecognized", "Empty item title")
        if any(
            len(v.encode()) > 8192
            for v in (item.title, item.description, item.web_mapping, item.mobile_mapping)
        ):
            raise _error("limit_exceeded")
    return ChecklistCatalog(source_name, pdf_sha256, len(pages), target_kind, tuple(table.items))
