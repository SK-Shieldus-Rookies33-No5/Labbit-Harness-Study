"""Offline contracts for the curated XSS execution-signal portfolio."""

import pytest

from base_harness.tools.builtin.xss.payload_portfolio import (
    MAX_EXPANDED_PROBES,
    VettedTemplate,
    candidate_templates,
)

PROBE_ID = "__xss_probe_abcdef012345"


def test_catalog_is_ordered_unique_and_limited_to_automatic_local_signals() -> None:
    html = candidate_templates("html_text")
    assert len(html) == MAX_EXPANDED_PROBES > 16
    assert len({item.template_id for item in html}) == len(html)
    assert html[0].template_id == "script_plain_v1"
    assert {item.tag for item in html} == {
        "script", "img", "svg", "audio", "video", "iframe", "details"
    }
    assert {item.variant_kind for item in html} >= {
        "base", "tag_case", "tag_space", "attr_quote", "attr_order",
        "entity_handler", "event_alt", "tag_slash",
    }
    for item in html:
        rendered = item.render(PROBE_ID)
        assert rendered.count(PROBE_ID) == 1
        assert len(rendered) < 512
        assert "window." + PROBE_ID + "=1" in rendered
        assert not any(
            forbidden in rendered.lower()
            for forbidden in ("alert(", "document.cookie", "fetch(", "http://", "https://")
        )
        assert item.trigger == "automatic"
        assert item.family == item.tag


@pytest.mark.parametrize("context", ["dom_query", "dom_fragment"])
def test_dom_contexts_exclude_script_tags(context: str) -> None:
    candidates = candidate_templates(context)
    assert candidates
    assert all(item.tag not in {"script", "svg"} for item in candidates)


@pytest.mark.parametrize("quote", ["'", '"'])
def test_attribute_templates_use_measured_quote(quote: str) -> None:
    for item in candidate_templates("quoted_attr"):
        assert item.render(PROBE_ID, quote).startswith(quote + ">")


def test_invalid_context_probe_and_quote_are_rejected() -> None:
    with pytest.raises(ValueError, match="context"):
        candidate_templates("script_text")
    item = candidate_templates("html_text")[0]
    with pytest.raises(ValueError, match="probe"):
        item.render("window.alert(1)")
    with pytest.raises(ValueError, match="quote"):
        item.render(PROBE_ID, "`")


def test_invalid_variant_metadata_is_rejected() -> None:
    with pytest.raises(ValueError, match="template"):
        VettedTemplate(
            "invalid_variant_v1", frozenset({"html_text"}), "img",
            '<img onerror="__HARNESS_SIGNAL__">', variant_kind="unknown",
        )
