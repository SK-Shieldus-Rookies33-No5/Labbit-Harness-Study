"""Conservative probe portfolio and read-only stored GET planning contracts."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from base_harness.tools.builtin.xss.probe_plan import xss_probe_plan_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

MARKER = "MARKER_XSS_2468"
ORIGIN = "https://example.invalid:8443"
SEARCH = ORIGIN + "/arbitrary/search"
READ = ORIGIN + "/memo"
WRITE = READ + "?memo=" + MARKER


def _record(
    url: str, body: str, *, auth_context_id: str = "", headers: list[dict] | None = None
) -> dict:
    return {
        "run_id": "run",
        "transaction_id": "baseline",
        "request": {
            "method": "GET",
            "url": url,
            "auth_context_id": auth_context_id,
            "headers": headers or [],
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "execution": {"error": None, "timeout": False},
    }


def _run(
    url: str,
    body: str,
    *,
    mode: str = "reflected",
    parameter: str = "q",
    stored_write_url: str | None = None,
    trusted_write: tuple[str, ...] = (),
    auth_context_id: str = "",
    request_headers: list[dict] | None = None,
) -> tuple[dict, TransactionStore]:
    store = TransactionStore()
    store.add(
        "run",
        _record(url, body, auth_context_id=auth_context_id, headers=request_headers),
    )
    tool = xss_probe_plan_tool(
        store,
        repeat_safe_targets=(SEARCH, READ),
        stored_write_targets=trusted_write,
        id_factory=lambda: "abcdef0123456789",
    )
    args = {
        "mode": mode,
        "marker_call_id": "baseline",
        "marker": MARKER,
        "parameter": parameter,
    }
    if stored_write_url is not None:
        args["stored_write_url"] = stored_write_url
    output = tool.handler(args, ToolContext("run", "plan", frozenset({"baseline"})))
    assert not output.is_error
    assert output.findings == ()
    return json.loads(output.content), store


@pytest.mark.parametrize(
    ("quote", "template_id"),
    [
        ('"', "data_attr_double_img_onerror_variable_v1"),
        ("'", "data_attr_single_img_onerror_variable_v1"),
    ],
)
def test_exact_quoted_data_attribute_has_one_fixed_reflected_probe(
    quote: str, template_id: str
) -> None:
    body = f"<section data-note={quote}{MARKER}{quote}>text</section>"
    result, store = _run(SEARCH + "?q=" + MARKER, body)
    assert result["plan_status"] == "ready"
    assert result["original_context"]["attribute"] == "data-note"
    assert result["max_probe_requests"] == len(result["probes"]) == 1
    probe = result["probes"][0]
    assert probe["template_id"] == template_id
    assert probe["value"].startswith(quote + "><img src=")
    assert probe["value"].endswith('onerror="window.__xss_probe_abcdef012345=1">')
    assert probe["expected_browser_signal"]["dom_tag"] == "img"
    assert parse_qs(urlsplit(probe["request_arguments"]["url"]).query) == {
        "q": [probe["value"]]
    }
    assert result["xss_verdict"] == "REVIEW"
    assert store.get("run", "plan") is None


@pytest.mark.parametrize(
    ("quote", "template_id"),
    [
        ('"', "input_value_double_img_onerror_variable_v1"),
        ("'", "input_value_single_img_onerror_variable_v1"),
    ],
)
def test_exact_quoted_input_value_has_one_fixed_reflected_probe(
    quote: str, template_id: str
) -> None:
    body = f"<input name='q' value={quote}{MARKER}{quote}>"
    result, _ = _run(SEARCH + "?q=" + MARKER, body)
    assert result["plan_status"] == "ready"
    assert result["original_context"] == {
        "context": "attribute_value",
        "tag": "input",
        "attribute": "value",
        "count": 1,
    }
    assert result["max_probe_requests"] == len(result["probes"]) == 1
    probe = result["probes"][0]
    assert probe["template_id"] == template_id
    assert probe["value"].startswith(quote + "><img src=")
    assert probe["expected_browser_signal"]["dom_tag"] == "img"
    assert parse_qs(urlsplit(probe["request_arguments"]["url"]).query)["q"] == [
        probe["value"]
    ]


@pytest.mark.parametrize(
    "body",
    [
        f'<input data-note="{MARKER}">',
        f"<input value={MARKER}>",
        f'<input value="prefix-{MARKER}">',
        f'<input value="{MARKER}" value="other">',
        f'<input onclick="{MARKER}">',
        f'<section data-note={MARKER}>text</section>',
        f'<section data-note="prefix-{MARKER}">text</section>',
        f'<section onclick="{MARKER}">text</section>',
        f'<script>const x = "{MARKER}"</script>',
        f'<section data-note="{MARKER}"><p>{MARKER}</p></section>',
        f"<p>{MARKER} and {MARKER}</p>",
    ],
)
def test_unhandled_reflection_contexts_still_review(body: str) -> None:
    result, _ = _run(SEARCH + "?q=" + MARKER, body)
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == "XSS_CONTEXT_TEMPLATE_UNAVAILABLE"
    assert result["probes"] == []


def test_stored_get_plan_requires_exact_write_approval_and_sends_nothing() -> None:
    result, store = _run(
        READ,
        "<main>no probe</main>",
        mode="stored",
        parameter="memo",
        stored_write_url=WRITE,
        trusted_write=(READ,),
    )
    assert result["plan_status"] == "approval_required"
    assert result["xss_verdict"] == "REVIEW"
    assert result["max_probe_requests"] == len(result["probes"]) == 1
    probe = result["probes"][0]
    assert probe["template_id"] == "stored_get_img_onerror_variable_v1"
    assert probe["request_tool"] == "xss_stored_get_write"
    assert probe["request_arguments"]["method"] == "GET"
    assert parse_qs(urlsplit(probe["request_arguments"]["url"]).query) == {
        "memo": [probe["value"]]
    }
    assert probe["read_request_arguments"] == {"url": READ, "method": "GET"}
    assert "xss_verify_stored_generic" in result["next_tools"]
    assert result["missing_evidence"]
    assert store.get("run", "plan") is None
    assert store.ids("run") == ["baseline"]


@pytest.mark.parametrize(
    ("read_url", "write_url", "trusted_write", "auth_id", "reason"),
    [
        (READ, WRITE, (), "", "XSS_STORED_WRITE_TARGET_UNTRUSTED"),
        (READ + "?view=all", WRITE, (READ,), "", "XSS_STORED_URL_CONTRACT_INVALID"),
        (READ, WRITE + "&other=x", (READ,), "", "XSS_MARKER_INPUT_MISMATCH"),
        (
            READ,
            ORIGIN + "/%2e%2e/memo?memo=" + MARKER,
            (READ,),
            "",
            "XSS_STORED_URL_CONTRACT_INVALID",
        ),
        (READ, WRITE, (READ,), "viewer", "XSS_STORED_AUTH_CONTEXT_UNSUPPORTED"),
        (
            READ,
            "https://elsewhere.invalid/memo?memo=" + MARKER,
            (READ,),
            "",
            "XSS_STORED_ORIGIN_MISMATCH",
        ),
    ],
)
def test_stored_get_plan_blocks_uncertain_or_unauthorized_contracts(
    read_url: str,
    write_url: str,
    trusted_write: tuple[str, ...],
    auth_id: str,
    reason: str,
) -> None:
    result, store = _run(
        read_url,
        "<main>no probe</main>",
        mode="stored",
        parameter="memo",
        stored_write_url=write_url,
        trusted_write=trusted_write,
        auth_context_id=auth_id,
    )
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == reason
    assert result["probes"] == []
    assert store.ids("run") == ["baseline"]


def test_stored_baseline_must_not_contain_marker() -> None:
    result, _ = _run(
        READ,
        "<main>" + MARKER + "</main>",
        mode="stored",
        parameter="memo",
        stored_write_url=WRITE,
        trusted_write=(READ,),
    )
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == "XSS_STORED_BASELINE_INCOMPLETE"


def test_stored_get_plan_rejects_raw_credential_headers() -> None:
    result, _ = _run(
        READ,
        "<main>no probe</main>",
        mode="stored",
        parameter="memo",
        stored_write_url=WRITE,
        trusted_write=(READ,),
        request_headers=[{"name": "Cookie", "value": "session=secret"}],
    )
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == "XSS_STORED_AUTH_CONTEXT_UNSUPPORTED"
