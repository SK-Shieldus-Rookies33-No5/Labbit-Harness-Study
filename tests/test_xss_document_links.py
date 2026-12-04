"""Visible document GET leads stay passive and keep raw query values private."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import quote_plus

import pytest

from base_harness.tools.builtin.xss.document_links import (
    collect_visible_document_links,
    correlate_input_link_changes,
)

ORIGIN = "https://bank.example.test"
DISPLAY = ORIGIN + "/#/support/notices/public-1"
PRINT = ORIGIN + "/api/notices/public-1/print"
ACCENT = PRINT + "?accent=%232f5f9e"
MARKER = "XSSMARKER_2026"
SIGNATURE = "a" * 64


@dataclass
class SnapshotPage:
    rows: list[dict]
    evaluations: int = 0

    def evaluate(self, script: str) -> list[dict]:
        assert "document.querySelectorAll('a[href]')" in script
        assert "fetch(" not in script and ".click(" not in script
        assert script.index(".filter(row => row.visible)") < script.rindex(".slice(0, 128)")
        self.evaluations += 1
        return self.rows


def row(index: int, href: str, *, visible: bool = True) -> dict:
    return {"index": index, "href": href, "visible": visible}


def collect(*rows: dict):
    page = SnapshotPage(list(rows))
    result = collect_visible_document_links(page, DISPLAY)
    assert page.evaluations == 1
    return result


def test_visible_same_origin_document_link_exposes_only_path_and_query_keys() -> None:
    links = collect(
        row(0, ORIGIN + "/#/support/notices"),
        row(1, ACCENT),
        row(2, ORIGIN + "/api/notices/hidden/print?accent=secret", visible=False),
    )
    assert len(links) == 1
    link = links[0]
    assert link.href == ACCENT
    assert link.anchor_index == 1
    assert link.query_keys == ("accent",)
    projection = link.public()
    assert projection["document_url"] == PRINT
    assert projection["query_keys"] == ["accent"]
    assert projection["requires_repeat_safe_approval"] is True
    assert "2f5f9e" not in str(projection)
    assert "secret" not in str(projection)


def test_korean_caption_and_space_are_private_but_do_not_hide_document_link() -> None:
    caption = "공지사항 안내"
    original = PRINT + "?caption=" + quote_plus(caption) + "&accent=%232f5f9e"
    before = collect(row(3, original))
    assert len(before) == 1
    assert before[0].query_keys == ("caption", "accent")
    assert caption not in str(before[0].public())
    after = collect(row(3, PRINT + f"?caption={quote_plus(caption)}&accent={MARKER}"))
    changes = correlate_input_link_changes(
        before, after,
        input_index=1, input_signature=SIGNATURE, marker=MARKER,
        network_requests_during_change=0, display_url_unchanged=True,
    )
    assert len(changes) == 1
    assert changes[0].changed_query_key == "accent"
    assert caption not in str(changes[0].public())


@pytest.mark.parametrize("href", [
    "javascript:alert(1)",
    "data:text/html,hi",
    "https://other.example.test/api/notices/public-1/print",
    "https://user:pass@bank.example.test/api/notices/public-1/print",
    ORIGIN + "/#/support/notices/public-1",
    ORIGIN + "/api/notices/public-1/print#top",
    ORIGIN + "/api/notices/public-1/print?token=private",
    ORIGIN + "/api/notices/public-1/print?caption=a&caption=b",
    ORIGIN + "/api/notices/public-1/print?caption=a;b",
    ORIGIN + "/api/notices/public-1/print?caption=%0A",
    ORIGIN + "/api/notices/public-1/print?caption=%EF%BF%BD",
    ORIGIN + "/api/notices/public-1/print?caption=%E2%80%AE",
    ORIGIN + "/api/notices/public-1/print?caption=%ZZ",
    ORIGIN + "/api/notices/public-1/print?caption=Bearer+secret",
    ORIGIN + "/api/../logout?caption=ok",
    ORIGIN + "/api/%2e%2e/logout?caption=ok",
    ORIGIN + "/api/%0A/print?caption=ok",
    ORIGIN + "/api//notices/public-1/print?caption=ok",
    ORIGIN + "/auth/session/export?caption=ok",
    ORIGIN + "/api/notices/123456789012/print?caption=ok",
    ORIGIN + "/api/notices/4c0e4826a5fbc096af1f8472180c9b4e/print?caption=ok",
    ORIGIN + "/api/notices/550e8400-e29b-41d4-a716-446655440000/print?caption=ok",
])
def test_rejects_untrusted_or_sensitive_document_links(href: str) -> None:
    assert collect(row(0, href)) == ()


def test_snapshot_bounds_and_link_cap() -> None:
    links = collect(*(row(i, PRINT + f"?caption=label{i}") for i in range(40)))
    assert len(links) == 24
    assert [item.anchor_index for item in links] == list(range(24))
    with pytest.raises(ValueError, match="invalid visible anchor snapshot"):
        collect_visible_document_links(SnapshotPage([row(i, PRINT) for i in range(129)]), DISPLAY)


def test_visible_anchor_after_128_hidden_anchors_is_not_dropped() -> None:
    # The JavaScript filters visibility before returning the first 128 rows.
    links = collect(row(128, ACCENT))
    assert len(links) == 1
    assert links[0].anchor_index == 128


def test_one_local_input_change_identifies_only_the_new_query_key() -> None:
    before = collect(row(3, ACCENT))
    after = collect(row(3, PRINT + f"?caption={MARKER}&accent=%232f5f9e"))
    changes = correlate_input_link_changes(
        before, after,
        input_index=0, input_signature=SIGNATURE, marker=MARKER,
        network_requests_during_change=0, display_url_unchanged=True,
    )
    assert len(changes) == 1
    change = changes[0]
    assert change.changed_query_key == "caption"
    assert change.before_href == ACCENT
    assert change.after_href == PRINT + f"?caption={MARKER}&accent=%232f5f9e"
    public = change.public()
    assert public["document_url"] == PRINT
    assert public["query_keys"] == ["caption", "accent"]
    assert public["input_index"] == 0
    assert public["input_signature"] == SIGNATURE
    assert public["before_href_sha256"] != public["after_href_sha256"]
    assert "2f5f9e" not in str(public)
    assert MARKER not in str(public)


def test_one_local_input_change_identifies_replaced_query_key() -> None:
    before = collect(row(3, ACCENT))
    after = collect(row(3, PRINT + f"?accent={MARKER}"))
    changes = correlate_input_link_changes(
        before, after,
        input_index=1, input_signature=SIGNATURE, marker=MARKER,
        network_requests_during_change=0, display_url_unchanged=True,
    )
    assert len(changes) == 1
    assert changes[0].changed_query_key == "accent"


def test_reordered_or_second_changed_anchor_cannot_be_attributed() -> None:
    before = collect(
        row(3, ACCENT),
        row(4, PRINT + "?caption=other"),
    )
    after = collect(
        row(3, PRINT + f"?caption={MARKER}"),
        row(4, ACCENT),
    )
    assert correlate_input_link_changes(
        before, after,
        input_index=0, input_signature=SIGNATURE, marker=MARKER,
        network_requests_during_change=0, display_url_unchanged=True,
    ) == ()


def test_capped_snapshot_cannot_prove_one_input_link_change() -> None:
    before = collect(*(row(i, PRINT + f"?caption=label{i}") for i in range(24)))
    after = collect(
        row(0, PRINT + f"?caption={MARKER}"),
        *(row(i, PRINT + f"?caption=label{i}") for i in range(1, 24)),
    )
    assert correlate_input_link_changes(
        before, after,
        input_index=0, input_signature=SIGNATURE, marker=MARKER,
        network_requests_during_change=0, display_url_unchanged=True,
    ) == ()


@pytest.mark.parametrize("after_href", [
    PRINT + f"?caption={MARKER}&accent=other",
    PRINT + f"?caption={MARKER}&accent={MARKER}",
    PRINT + "?caption=unrelated&accent=%232f5f9e",
    ORIGIN + f"/api/other/public-1/print?caption={MARKER}&accent=%232f5f9e",
    "https://other.example.test/api/notices/public-1/print?caption=" + MARKER,
])
def test_change_requires_exact_single_marker_field_and_same_path(after_href: str) -> None:
    before = collect(row(3, ACCENT))
    after = collect(row(3, after_href))
    assert correlate_input_link_changes(
        before, after,
        input_index=0, input_signature=SIGNATURE, marker=MARKER,
        network_requests_during_change=0, display_url_unchanged=True,
    ) == ()


@pytest.mark.parametrize(("request_count", "unchanged", "signature"), [
    (1, True, SIGNATURE),
    (0, False, SIGNATURE),
    (0, True, "not-a-digest"),
])
def test_change_requires_quiet_network_and_stable_route(
    request_count: int, unchanged: bool, signature: str,
) -> None:
    before = collect(row(3, ACCENT))
    after = collect(row(3, PRINT + f"?accent={MARKER}"))
    assert correlate_input_link_changes(
        before, after,
        input_index=1, input_signature=signature, marker=MARKER,
        network_requests_during_change=request_count,
        display_url_unchanged=unchanged,
    ) == ()
