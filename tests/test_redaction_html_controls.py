"""Sensitive HTML control values stay out of exported traffic records."""

from __future__ import annotations

from base_harness.redaction import MASK, harvest_record_secrets, mask_record


def _record(html: str) -> dict:
    return {
        "transaction_id": "page",
        "request": {"method": "GET", "url": "https://site.test/form", "headers": []},
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "text": html},
        },
    }


def test_sensitive_html_input_and_meta_values_are_masked() -> None:
    raw = _record(
        '<form><input type="hidden" name="csrf_token" value="opaque&amp;secret-123">'
        '<input name="keyword" value="public-marker">'
        '<meta name="csrf-token" content="meta-secret-456"></form>'
    )
    public = mask_record(raw)
    html = public["response"]["body"]["text"]
    assert 'name="csrf_token" value="' + MASK + '"' in html
    assert 'name="csrf-token" content="' + MASK + '"' in html
    assert 'name="keyword" value="public-marker"' in html
    assert "opaque&amp;secret-123" not in html
    assert "meta-secret-456" not in html
    assert "opaque&amp;secret-123" in raw["response"]["body"]["text"]
    assert "opaque&amp;secret-123" in harvest_record_secrets([raw])


def test_html_redaction_ignores_non_control_text() -> None:
    raw = _record('<script>const sample = "<input name=csrf_token value=fake>";</script>')
    public = mask_record(raw)
    assert public["response"]["body"]["text"] == raw["response"]["body"]["text"]
