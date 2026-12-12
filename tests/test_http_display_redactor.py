from copy import deepcopy

import pytest

from base_harness.tools.builtin.common import http
from base_harness.tools.transactions import Record, TransactionStore
from base_harness.types import ToolContext


def capture(transaction_id: str, token: str, text: str, *, truncated: bool = False) -> Record:
    return {
        "transaction_id": transaction_id,
        "request": {"headers": [{"name": "Authorization", "value": token}]},
        "response": {
            "status": 200,
            "headers": [],
            "body": {"text": text, "bytes": len(text.encode()), "truncated": truncated},
        },
        "execution": {"error": None},
        "timing": {"duration_ms": 10},
    }


def test_capture_distinguishes_missing_response_from_empty_error_status_response() -> None:
    record = capture("a", "token", "")
    record["response"]["status"] = 503
    success = http.CapturedRecord.from_record(record)
    assert isinstance(success, http._ResponseCapture)
    assert success.body_text == ""
    assert success.response["status"] == 503

    failed = http.CapturedRecord.from_record({
        **record, "response": None, "execution": {"error": "ReadTimeout"},
    })
    assert isinstance(failed, http._FailedCapture)
    assert failed.error == "ReadTimeout"


@pytest.mark.parametrize(
    ("text", "truncated", "shown"),
    [
        (r'{"message":"A\"BC"}', False, '{"message": "[masked]"}'),
        (r'{"message":"A\"BC"}', True, '{"message": "[masked'),
        ('visible:A"BCA"B', True, "visible:[masked]"),
    ],
)
def test_masked_display_copy_preserves_raw_capture(text, truncated, shown) -> None:
    record = capture("a", 'A"BC', text, truncated=truncated)
    before = deepcopy(record)
    redactor = http.DisplayRedactor.from_records(record)
    response = redactor.display_response(record["response"])
    assert response == {
        **before["response"],
        "body": {**before["response"]["body"], "text": shown},
    }
    assert record == before


@pytest.mark.parametrize(
    ("test_body", "verdict"),
    [("right!", "identical"), ("left!!", "differs in withheld content")],
)
def test_compare_uses_both_records_secrets_and_original_body_equality(test_body, verdict) -> None:
    baseline = capture("base", "left!!", "right!")
    test = capture("test", "right!", test_body)
    store = TransactionStore()
    store.add("run", deepcopy(baseline))
    store.add("run", deepcopy(test))
    result = http._compare_tool(store).handler(
        {"baseline_id": "base", "test_id": "test"}, ToolContext("run", "compare", timeout_s=1)
    )
    assert result.content == (
        "status: baseline=200 test=200 (same)\n"
        "body_bytes: baseline=6 test=6 (same)\n"
        "duration_ms: baseline=10 test=10 (single samples; not a timing test)\n"
        f"body: {verdict}"
    )
    assert store.get("run", "base") == baseline
    assert store.get("run", "test") == test
