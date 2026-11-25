"""Fixed textarea/title close-tag probes are local and browser-executable."""

from __future__ import annotations

import pytest

from base_harness.tools.builtin.xss.xss_raw_text import (
    RawTextTemplate,
    candidate_raw_text_templates,
)

PROBE_ID = "__xss_probe_abcdef012345"


def test_raw_text_catalog_uses_exact_tags_and_unique_local_signals() -> None:
    for enclosing_tag in ("textarea", "title"):
        templates = candidate_raw_text_templates(enclosing_tag)
        assert len(templates) == 4
        assert [item.tag for item in templates] == ["script", "img", "svg", "img"]
        assert len({item.template_id for item in templates}) == len(templates)
        assert templates[-1].template_id == (
            f"raw_text_{enclosing_tag}_img_mixed_close_variable_v1"
        )
        for item in templates:
            payload = item.render(PROBE_ID)
            assert payload.lower().startswith(f"</{enclosing_tag}>")
            assert payload.count(PROBE_ID) == 1
            assert len(payload) < 256
            assert "window." + PROBE_ID + "=1" in payload
            assert not any(
                term in payload.lower()
                for term in ("alert(", "document.cookie", "fetch(", "http://", "https://")
            )


def test_raw_text_catalog_rejects_unknown_context_or_probe_id() -> None:
    with pytest.raises(ValueError, match="enclosing tag"):
        candidate_raw_text_templates("style")
    with pytest.raises(ValueError, match="probe ID"):
        candidate_raw_text_templates("textarea")[0].render("alert(1)")
    with pytest.raises(ValueError, match="template"):
        RawTextTemplate(
            "raw_text_title_img_mixed_close_variable_v1",
            "title", "img", "</title><script>__HARNESS_SIGNAL__</script>",
        )


def test_raw_text_probes_execute_without_external_requests() -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except Exception as exc:  # Browser binaries or OS permissions may be absent.
            pytest.skip(f"local Chromium unavailable: {type(exc).__name__}")
        try:
            context = browser.new_context()
            external_requests: list[str] = []
            context.on(
                "request",
                lambda request: external_requests.append(request.url)
                if request.url.startswith(("http://", "https://"))
                else None,
            )
            context.route("**/*", lambda route: route.abort())
            page = context.new_page()
            serial = 0
            for enclosing_tag in ("textarea", "title"):
                for template in candidate_raw_text_templates(enclosing_tag):
                    serial += 1
                    probe_id = f"__xss_probe_{serial:012x}"
                    payload = template.render(probe_id)
                    document = (
                        f"<html><head><title>{payload}</title></head><body></body></html>"
                        if enclosing_tag == "title"
                        else f"<html><body><textarea>{payload}</textarea></body></html>"
                    )
                    page.set_content(document)
                    try:
                        page.wait_for_function(
                            "(id) => window[id] === 1", arg=probe_id, timeout=1500
                        )
                    except sync_api.TimeoutError as exc:
                        pytest.fail(
                            f"{enclosing_tag}: {template.template_id} did not execute: {exc}"
                        )
            assert not external_requests
            context.close()
        finally:
            browser.close()
