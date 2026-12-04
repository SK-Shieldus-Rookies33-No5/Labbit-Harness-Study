"""The sample oracle uses rendered grid lines, independent of bbox baseline/pitch grouping.

At 72 dpi the gray horizontal rules delimit each row. The vertical rules delimit
each cell, including the three-column appendix. The fixture records NFKC text in
reading order without whitespace (Korean word wraps lose the original spaces).
"""

import hashlib
import json
import os
import sys
import time
import unicodedata
from collections import Counter
from dataclasses import FrozenInstanceError, asdict, replace
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest
from ui_pdf_fixture import synthetic_pdf

from base_harness import checklist_pdf as cp

SAMPLE = Path("/home/ctype/workspace/LLM-Scanner/Labbit보안점검기준표.pdf")
PIN = "e9795a3fd41a7abed8cf4db4d511aa853544421438dab404d53f14d757631c01"
FIXTURE = Path(__file__).parent / "fixtures/checklist_pdf/labbit-cells.json"
POPLER = pytest.mark.skipif(
    not all(Path("/usr/bin", name).exists() for name in ("pdfinfo", "pdftotext", "prlimit")),
    reason="Poppler and prlimit required",
)


@pytest.mark.skipif(not SAMPLE.exists(), reason="operator-provided Labbit PDF unavailable")
@POPLER
@pytest.mark.parametrize(("target", "active"), [("web", 55), ("mobile", 78), ("all", 80)])
def test_sample(target, active):
    catalog = cp.parse_checklist_pdf(SAMPLE.name, SAMPLE.parent, target)
    assert (catalog.pdf_sha256, catalog.page_count, catalog.source_name) == (PIN, 26, SAMPLE.name)
    assert sum(i.applicable for i in catalog.items) == active
    assert Counter(i.scope for i in catalog.items) == dict(
        common=53, web_only=2, app_only=8, appendix_mobile=17
    )
    expected = json.loads(FIXTURE.read_text())
    assert [i.item_id for i in catalog.items] == list(expected)
    assert list(expected)[-17:] == [f"MOB-{i:02}" for i in range(1, 18)]
    assert sum(len(i.pages) > 1 for i in catalog.items) == 17
    for i in catalog.items:
        fields = (i.title, i.description, i.web_mapping, i.mobile_mapping)
        cells = ["".join(unicodedata.normalize("NFKC", v).split()) for v in fields]
        assert [*cells, list(i.pages)] == expected[i.item_id], i.item_id


def page(doc):
    return ET.SubElement(doc, "page", width="596", height="843")


def word(p, text, x, y, width=30, height=12):
    el = ET.SubElement(
        p, "word", xMin=str(x), xMax=str(x + width), yMin=str(y), yMax=str(y + height)
    )
    el.text = text
    return el


def header(p, y=130, shift=0):
    for x, label in zip(
        (78, 166, 254, 341, 442),
        ("번호", "점검 항목", "설명", "웹 매핑 기준", "모바일 매핑 기준"),
        strict=True,
    ):
        word(p, label, x + shift, y)


def row(p, number, y):
    return [
        word(p, t, x, y)
        for t, x in zip(
            (str(number), "Title", "Description", "Web", "Mobile"),
            (78, 166, 254, 341, 442),
            strict=True,
        )
    ]


def document(label="Ⅰ. 웹/앱 공통 항목", shift=0):
    doc = ET.Element("doc")
    p = page(doc)
    word(p, label, 72, 80)
    header(p, shift=shift)
    row(p, 1, 160)
    return doc


def parse(doc, **kwargs):
    return cp.parse_checklist_pdf_xml(
        ET.tostring(doc), source_name="test.pdf", pdf_sha256="1" * 64, **kwargs
    )


@pytest.mark.parametrize("shift", [0, 12])
def test_centered_repeated_header_with_font_and_adjacent_continuation(shift):
    doc = document(shift=shift)
    second = page(doc)
    header(second, shift=shift)
    word(second, "[MOB-99]", 254, 163, height=8)
    word(second, "continued", 442, 160, height=18)
    row(second, 2, 192)
    a, b = parse(doc).items
    assert (a.item_id, a.pages, a.description, a.web_mapping, a.mobile_mapping) == (
        "I-1",
        (1, 2),
        "Description [MOB-99]",
        "Web",
        "Mobile continued",
    )
    assert (b.item_id, b.pages, b.description) == ("I-2", (2,), "Description")


def test_unapproved_heading_is_active_and_footer_band_keeps_body_words():
    doc = document("Ⅲ. 앱전용 아님")
    word(doc[0], "legitimate", 254, 802)
    # Move the complete row into the footer band; keep the extra text on the same line.
    for w in list(doc[0])[6:-1]:
        w.set("yMin", "802")
        w.set("yMax", "814")
    doc[0][-1].set("xMin", "296")
    doc[0][-1].set("xMax", "325")
    (item,) = parse(doc).items
    assert (item.scope, item.applicable, item.description) == (
        "unknown",
        True,
        "Description legitimate",
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "shift",
        "wrap",
        "missing",
        "changed",
        "empty",
        "header_only",
        "orphan",
        "cross_gutter",
        "unowned",
        "gap",
        "partial_count",
    ],
)
def test_ambiguous_layout_rejected(mutation):
    doc = document()
    p = doc[0]
    if mutation == "shift":
        p[3].set("xMin", "340")
        p[3].set("xMax", "364")
    elif mutation == "wrap":
        p[3].set("yMin", "144")
        p[3].set("yMax", "156")
    elif mutation in ("missing", "changed", "empty", "header_only"):
        second = page(doc)
        if mutation in ("changed", "header_only"):
            header(second)
        if mutation == "changed":
            second[3].text = "모바일 매핑 기준"
        if mutation in ("missing", "changed"):
            row(second, 2, 160)
    elif mutation == "orphan":
        word(p, "unowned", 254, 200)
    elif mutation == "cross_gutter":
        word(p, "ambiguous", 150, 160)
    elif mutation == "unowned":
        word(p, "margin", 537, 160)
    elif mutation == "gap":
        row(p, 3, 200)
    else:
        p.insert(0, word(ET.Element("scratch"), "최종 항목 수", 72, 30))
    with pytest.raises(cp.ChecklistPdfError):
        parse(doc)


@pytest.mark.parametrize(
    ("name", "value"), [("xMin", "nan"), ("yMax", "inf"), ("xMax", "77"), ("yMin", "1000")]
)
def test_invalid_bbox(name, value):
    doc = document()
    doc[0][-1].set(name, value)
    with pytest.raises(cp.ChecklistPdfError):
        parse(doc)


@pytest.mark.parametrize(
    "raw", [b"<doc><!ENTITY bad 'bad'></doc>", b"<doc>\xff</doc>", b"<doc><page></doc>"]
)
def test_malformed_xml(raw):
    with pytest.raises(cp.ChecklistPdfError):
        cp.parse_checklist_pdf_xml(raw, source_name="t.pdf", pdf_sha256="0" * 64)


def test_catalog_contract_and_summary():
    catalog = parse(document())
    payload = catalog.to_dict()
    canonical = {k: payload[k] for k in ("pdf_sha256", "items", "target_kind")}
    encoded = json.dumps(
        canonical, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode()
    assert payload["catalog_digest"] == hashlib.sha256(encoded).hexdigest()
    assert payload["schema_version"] == "checklist-pdf-1"
    assert replace(catalog, source_name="other.pdf").catalog_digest == catalog.catalog_digest
    assert replace(catalog, target_kind="all").catalog_digest != catalog.catalog_digest
    with pytest.raises(FrozenInstanceError):
        catalog.items[0].title = "edited"
    payload["items"].clear()
    assert len(catalog.items) == 1
    summary = catalog.planner_summary(80)
    assert json.loads(summary) == {"open": 1, "item_ids": ["I-1"]}
    bounded = catalog.planner_summary(len(summary.encode()) - 1)
    assert json.loads(bounded) == {"open": 1, "item_ids": []}
    with pytest.raises(cp.ChecklistPdfError):
        catalog.planner_summary(1)


FAKE = b"%PDF-1.7\noriginal\n%%EOF"


@pytest.mark.parametrize(
    "kind",
    [
        "symlink",
        "dir_link",
        "escape",
        "interior_parent",
        "absolute",
        "empty",
        "empty_component",
        "nul",
        "directory",
        "fifo",
        "oversize",
        "invalid_header",
        "missing_eof",
    ],
)
def test_descriptor_admission(tmp_path, kind):
    (tmp_path / "real").mkdir()
    (tmp_path / "real/item.pdf").write_bytes(FAKE)
    path = "item.pdf"
    if kind == "symlink":
        (tmp_path / path).symlink_to("real/item.pdf")
    elif kind == "dir_link":
        (tmp_path / "link").symlink_to("real", target_is_directory=True)
        path = "link/item.pdf"
    elif kind in ("escape", "interior_parent", "absolute", "empty", "empty_component", "nul"):
        path = {
            "escape": "../item.pdf",
            "interior_parent": "real/../real/item.pdf",
            "absolute": str(tmp_path / "real/item.pdf"),
            "empty": "",
            "empty_component": "real//item.pdf",
            "nul": "real/it\0em.pdf",
        }[kind]
    elif kind == "directory":
        (tmp_path / path).mkdir()
    elif kind == "fifo":
        os.mkfifo(tmp_path / path)
    elif kind == "oversize":
        with (tmp_path / path).open("wb") as stream:
            stream.truncate(cp.MAX_PDF_BYTES + 1)
    else:
        (tmp_path / path).write_bytes(b"x\n%%EOF" if kind == "invalid_header" else b"%PDF-1.7")
    with pytest.raises(cp.ChecklistPdfError):
        cp.load_checklist_pdf_bytes(path, tmp_path)
    assert cp.load_checklist_pdf_bytes("real/item.pdf", tmp_path) == FAKE


def test_over_limit_even_when_stat_underreports(tmp_path, monkeypatch):
    (tmp_path / "t.pdf").write_bytes(FAKE)
    monkeypatch.setattr(cp, "MAX_PDF_BYTES", len(FAKE) - 1)
    stat_result = (tmp_path / "t.pdf").stat()
    from types import SimpleNamespace

    monkeypatch.setattr(
        cp.os, "fstat", lambda fd: SimpleNamespace(st_size=0, st_mode=stat_result.st_mode)
    )
    with pytest.raises(cp.ChecklistPdfError, match="too large"):
        cp.load_checklist_pdf_bytes("t.pdf", tmp_path)


def test_both_children_receive_same_opened_bytes_after_replacement(tmp_path, monkeypatch):
    path = tmp_path / "item.pdf"
    path.write_bytes(FAKE)
    calls = []

    def run(args, data, deadline, limit):
        calls.append((args, data))
        if len(calls) == 1:
            path.write_bytes(b"replacement")
            return b"Pages: 1\nEncrypted: no\n"
        return ET.tostring(document())

    monkeypatch.setattr(cp, "_run", run)
    catalog = cp.parse_checklist_pdf(path)
    assert calls[0][1] is calls[1][1] and calls[0][1] == FAKE
    assert calls[0][0][-1] == "-" and calls[1][0][-2:] == ("-", "-")
    assert catalog.pdf_sha256 == hashlib.sha256(FAKE).hexdigest()


@pytest.mark.parametrize(
    "info",
    [
        b"",
        b"Encrypted: unknown",
        b"Encrypted: yes",
        b"Encrypted: no\nEncrypted: no",
        b"Encrypted: no\nPages: 2",
    ],
)
def test_pdfinfo_rejects_ambiguity_and_mismatched_pages(tmp_path, monkeypatch, info):
    (tmp_path / "item.pdf").write_bytes(FAKE)
    info = (b"Pages: 1\n" if b"Pages:" not in info else b"") + info

    def run(args, *rest):
        return info if args[0].endswith("pdfinfo") else ET.tostring(document())

    monkeypatch.setattr(cp, "_run", run)
    with pytest.raises(cp.ChecklistPdfError):
        cp.parse_checklist_pdf("item.pdf", tmp_path)


@POPLER
@pytest.mark.parametrize(("password", "code"), [(b"", "encrypted"), (b"secret", "unreadable")])
def test_real_encrypted_pdf(tmp_path, password, code):
    path = tmp_path / "encrypted.pdf"
    path.write_bytes(synthetic_pdf(user_password=password))
    with pytest.raises(cp.ChecklistPdfError) as exc:
        cp.parse_checklist_pdf(path)
    assert exc.value.code == "checklist_pdf_" + code


@pytest.mark.parametrize(
    ("args", "duration", "code"),
    [
        (("/bin/sleep", "5"), 0.1, "parser_timeout"),
        (("/bin/cat",), 5, "limit_exceeded"),
        (("/missing-poppler-test",), 5, "parser_unavailable"),
        ((sys.executable, "-c", "import sys;sys.stderr.write('x'*8193)"), 5, "limit_exceeded"),
    ],
)
def test_bounded_child(args, duration, code):
    with pytest.raises(cp.ChecklistPdfError) as exc:
        cp._run(args, b"too large", time.monotonic() + duration, 2)
    assert exc.value.code == "checklist_pdf_" + code


def finding(verdict="PASS", tier="specialist_verifier", oid="a", item="I-1"):
    return cp.ChecklistEvidenceInput(
        "finding-" + str(oid),
        (item,),
        "same-family",
        verdict,
        tier,
        "one parameter only",
        ("snapshot-1",),
        oid,
    )


def mapping(*ids, equivalent=True):
    return cp.ChecklistObligation("I-1", ids, equivalent)


@pytest.mark.parametrize(
    ("findings", "obligations"),
    [
        ([finding()], []),
        ([finding()], [mapping()]),
        ([finding()], [mapping("a", equivalent=False)]),
        ([finding()], [mapping("a", "b")]),
        ([finding()], [mapping("a"), mapping("b")]),
        ([finding("REVIEW", "unassessed")], [mapping("a")]),
        ([finding("PASS", "not_recorded")], [mapping("a")]),
        ([finding("FAIL", "not_recorded")], [mapping("a")]),
        ([finding("PASS", "llm_assessed")], [mapping("a")]),
        ([finding(), finding("REVIEW", "unassessed", "b")], [mapping("a")]),
        ([replace(finding(), evidence_refs=())], [mapping("a")]),
    ],
)
def test_verified_units_require_full_control_closure(findings, obligations):
    matrix = cp.evaluate_checklist_matrix(parse(document()), findings, obligations)
    (primary,) = matrix.rows
    assert (primary.verdict, primary.assurance_tier, primary.reason_code) == (
        "REVIEW",
        "unassessed",
        "CHECKLIST_UNASSESSED",
    )
    assert primary.supporting_evidence == tuple(asdict(ev) for ev in findings)


@pytest.mark.parametrize(
    ("left", "right", "tier"),
    [
        ("specialist_verifier", "specialist_verifier", "specialist_verifier"),
        ("host_contract", "host_contract", "host_contract"),
        ("host_contract", "specialist_verifier", "host_contract"),
    ],
)
def test_verified_complete_pass_uses_weakest_required_basis(left, right, tier):
    evidence = [finding(tier=left), finding(tier=right, oid="b")]
    (result,) = cp.evaluate_checklist_matrix(parse(document()), evidence, [mapping("a", "b")]).rows
    assert (result.verdict, result.assurance_tier) == ("PASS", tier)
    assert result.supporting_evidence == tuple(asdict(ev) for ev in evidence)


@pytest.mark.parametrize("tier", ["specialist_verifier", "host_contract", "llm_assessed"])
def test_attributed_failure_and_no_cross_control_family_inference(tier):
    doc = document()
    row(doc[0], 2, 200)
    evidence = [
        finding(),
        finding("FAIL", tier, "b"),
        replace(finding("FAIL", "specialist_verifier", "unattributed"), item_ids=()),
    ]
    a, b = cp.evaluate_checklist_matrix(parse(doc), evidence, [mapping("a")]).rows
    assert (a.verdict, a.assurance_tier, len(a.supporting_evidence)) == ("FAIL", tier, 2)
    assert (b.verdict, b.assurance_tier, b.supporting_evidence) == ("REVIEW", "unassessed", ())


def test_strongest_attributed_failure_and_inapplicable_precedence():
    catalog = parse(document())
    evidence = [
        finding("FAIL", tier) for tier in ("host_contract", "specialist_verifier", "llm_assessed")
    ]
    (row,) = cp.evaluate_checklist_matrix(catalog, evidence).rows
    assert (row.verdict, row.assurance_tier) == ("FAIL", "specialist_verifier")
    inactive = replace(catalog, items=(replace(catalog.items[0], applicable=False),))
    (row,) = cp.evaluate_checklist_matrix(inactive, evidence).rows
    assert (row.verdict, row.assurance_tier) == ("NOT_APPLICABLE", "not_applicable")


def test_ambiguous_finding_identity_cannot_satisfy_two_obligations():
    basis = finding()
    (row,) = cp.evaluate_checklist_matrix(
        parse(document()), [basis, replace(basis, obligation_id="b")], [mapping("a", "b")]
    ).rows
    assert (row.verdict, row.assurance_tier) == ("REVIEW", "unassessed")


def test_missing_appendix_tail_and_duplicate_id_rejected():
    doc = ET.Element("doc")
    p = page(doc)
    word(p, "Ⅲ. 앱 전용 항목", 72, 40)
    for text, x in zip(
        ("번호", "점검 항목", "설명", "앱 전용 매핑 기준"), (78, 166, 262, 410), strict=True
    ):
        word(p, text, x, 70)
    for index in range(1, 9):
        y = 70 + index * 32
        word(p, str(index), 78, y)
        word(p, "app", 166, y)
        word(p, "[MOB-99]", 290, y)
    for page_index in range(2):
        if page_index:
            p = page(doc)
        for index in range(1, 8) if not page_index else range(8, 18):
            y = 400 + (index - 1) * 32 if not page_index else 50 + (index - 8) * 32
            word(p, "title", 78, y)
            word(p, f"[MOB-{index:02}]", 193, y)
    catalog = parse(doc)
    assert len(catalog.items) == 25
    assert catalog.items[-1].pages == (2,)
    assert catalog.items[7].description == "[MOB-99]"
    p[-1].text = "[MOB-16]"
    with pytest.raises(cp.ChecklistPdfError):
        parse(doc)
    for w in list(p)[-2:]:
        p.remove(w)
    with pytest.raises(cp.ChecklistPdfError, match="Incomplete MOB appendix"):
        parse(doc)


def test_anchored_and_absolute_paths_reject_parent_and_leaf_symlinks(tmp_path):
    directory = tmp_path / "source"
    directory.mkdir()
    (directory / "item.pdf").write_bytes(FAKE)
    (tmp_path / "file.pdf").symlink_to(directory / "item.pdf")
    (tmp_path / "dir").symlink_to(directory)
    for relative in ("file.pdf", "dir/item.pdf"):
        for path, anchor in ((relative, tmp_path), (tmp_path / relative, None)):
            with pytest.raises(cp.ChecklistPdfError):
                cp.parse_checklist_pdf(path, anchor)


def test_timed_out_runner_uses_confined_child_and_reaps_process_group(monkeypatch):
    launch = cp.subprocess.Popen
    children = []

    def record(argv, **kwargs):
        assert argv[:4] == ("/usr/bin/prlimit", "--as=268435456", "--cpu=10:10", "--")
        assert kwargs["env"] == {"LC_ALL": "C", "PATH": ""}
        assert kwargs["cwd"] == "/" and kwargs["close_fds"] and kwargs["start_new_session"]
        child = launch(argv, **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(cp.subprocess, "Popen", record)
    with pytest.raises(cp.ChecklistPdfError, match="timeout"):
        cp._run(("/bin/sleep", "5"), b"input", time.monotonic() + 0.1, 128)
    (child,) = children
    assert child.returncode is not None
    with pytest.raises(ProcessLookupError):
        os.killpg(child.pid, 0)


def test_printed_section_denominator_and_total_must_match():
    doc = document()
    prefix = ET.Element("scratch")
    for n, label in enumerate(
        (
            "최종 항목 수",
            "구분 항목 수",
            "Ⅰ. 웹/앱 공통 1",
            "Ⅱ. 웹 전용 1",
            "Ⅲ. 앱 전용 1",
            "합계 3",
        )
    ):
        word(prefix, label, 72, 10 + n * 10, height=8)
    doc[0][:0] = list(prefix)
    for section, label, starts, mapping_label in [
        ("Ⅱ", "웹 전용", (78, 166, 285, 423), "매핑 기준"),
        ("Ⅲ", "앱 전용", (78, 166, 262, 410), "앱 전용 매핑 기준"),
    ]:
        p = page(doc)
        word(p, f"{section}. {label} 항목", 72, 70)
        for x, text in zip(starts, ("번호", "점검 항목", "설명", mapping_label), strict=True):
            word(p, text, x, 110)
        for x, text in zip(starts, ("1", "title", "desc", "mapping"), strict=True):
            word(p, text, x, 140)
    result = parse(doc)
    assert [i.applicable for i in result.items] == [True, True, False]
    assert parse(doc).to_dict() == result.to_dict()
    doc[0][5].text = "합계 4"
    with pytest.raises(cp.ChecklistPdfError, match="count mismatch"):
        parse(doc)


def test_unrecognized_footer_does_not_swallow_unowned_text():
    doc = document()
    word(doc[0], "종합_최종수정", 27, 802)
    word(doc[0], "important", 320, 802)
    word(doc[0], "1", 560, 802)
    with pytest.raises(cp.ChecklistPdfError, match="outside a unique table cell"):
        parse(doc)
