"""A seed page can yield bounded follow-up inputs without broad crawling."""

from __future__ import annotations

import json

import pytest

from base_harness.tools.builtin.xss.linked_candidates import select_linked_get_candidates
from base_harness.tools.builtin.xss.surface_map import xss_surface_map_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

SEED = "https://lab.example.invalid/exam17/noticelist.php?keyword=a"
DETAIL = "/exam17/noticeview.php"


def _mapped_candidates(html: str) -> list[dict]:
    store = TransactionStore()
    store.add(
        "run",
        {
            "run_id": "run",
            "transaction_id": "seed",
            "request": {
                "method": "GET",
                "url": SEED,
                "headers": [],
                "body": {"state": "not_applicable", "text": "", "truncated": False},
            },
            "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "text/html"}],
                "body": {"state": "captured", "text": html, "truncated": False},
            },
            "execution": {"error": None, "timeout": False},
        },
    )
    result = xss_surface_map_tool(store).handler(
        {"response_call_ids": ["seed"], "limit": 50},
        ToolContext("run", "map", frozenset({"seed"})),
    )
    assert not result.is_error
    return json.loads(result.content)["candidates"]


def test_selects_original_record_key_from_same_run_surface_map() -> None:
    html = (
        '<a href="/exam17/noticeview.php?board_id=17&amp;pageIndex=1&amp;keyword=a">'
        "notice</a>"
    )
    candidates = select_linked_get_candidates(
        seed_url=SEED,
        seed_html=html,
        surface_candidates=_mapped_candidates(html),
        allowed_paths=(DETAIL,),
        limit=1,
    )
    assert candidates == [
        {
            "url": "https://lab.example.invalid/exam17/noticeview.php?board_id=17&pageIndex=1&keyword=a",
            "parameter": "board_id",
            "original_value": "17",
            "surface_candidate_id": candidates[0]["surface_candidate_id"],
            "evidence_call_ids": ["seed"],
            "operator_allowed_path": DETAIL,
        }
    ]
    assert candidates[0]["surface_candidate_id"].startswith("input_")


def test_resolves_relative_link_against_first_html_base_even_when_base_follows_link() -> None:
    html = (
        '<a href="noticeview.php?board_id=17">notice</a>'
        '<base href="/records/">'
        '<base href="/ignored/">'
    )
    candidates = select_linked_get_candidates(
        seed_url=SEED,
        seed_html=html,
        surface_candidates=_mapped_candidates(html),
        allowed_paths=("/records/noticeview.php",),
    )
    assert [(item["url"], item["parameter"], item["original_value"]) for item in candidates] == [
        ("https://lab.example.invalid/records/noticeview.php?board_id=17", "board_id", "17")
    ]


def test_cross_origin_html_base_never_resolves_relative_link_against_seed() -> None:
    html = '<base href="https://elsewhere.invalid/"><a href="noticeview.php?board_id=17">notice</a>'
    mapped_without_base = _mapped_candidates('<a href="noticeview.php?board_id=17">notice</a>')
    assert (
        select_linked_get_candidates(
            seed_url=SEED,
            seed_html=html,
            surface_candidates=mapped_without_base,
            allowed_paths=(DETAIL,),
        )
        == []
    )


def test_rejects_external_unapproved_side_effect_and_sensitive_links() -> None:
    html = """<a href="https://elsewhere.invalid/exam17/noticeview.php?board_id=17">external</a>
    <a href="/exam17/other.php?board_id=17">unapproved</a>
    <a href="/exam17/noticeedit.php?board_id=17">edit</a>
    <a href="/exam17/noticeview.php?board_id=17&token=abc123">secret</a>
    <a href="/exam17/noticeview.php?board_id=17&action=delete">action</a>
    <a href="/exam17/noticeview.php?board_id=%3Cscript%3E">payload</a>
    <a href="/exam17/noticeview.php?board_id=17&board_id=18">duplicate</a>
    <a href="javascript:alert(1)">instruction</a>"""
    assert (
        select_linked_get_candidates(
            seed_url=SEED,
            seed_html=html,
            surface_candidates=_mapped_candidates(html),
            allowed_paths=(DETAIL, "/exam17/noticeedit.php"),
        )
        == []
    )


def test_surface_map_and_observed_link_must_both_support_candidate() -> None:
    html = '<a href="/exam17/noticeview.php?board_id=17">notice</a>'
    assert (
        select_linked_get_candidates(
            seed_url=SEED,
            seed_html=html,
            surface_candidates=[],
            allowed_paths=(DETAIL,),
        )
        == []
    )


def test_rejects_unbounded_or_malformed_selection_configuration() -> None:
    with pytest.raises(ValueError, match="candidate limit"):
        select_linked_get_candidates(
            seed_url=SEED,
            seed_html="",
            surface_candidates=[],
            allowed_paths=(DETAIL,),
            limit=21,
        )
    with pytest.raises(ValueError, match="exact"):
        select_linked_get_candidates(
            seed_url=SEED,
            seed_html="",
            surface_candidates=[],
            allowed_paths=("/exam17/../noticeview.php",),
        )
