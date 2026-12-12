import json
from collections.abc import Callable
from copy import deepcopy

import httpx
import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.sqli.capture_review import sqli_review_captures_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext, ToolStatus

_URL = "https://fixture.invalid/search?q=ordinary&token=private-marker&private-marker=x"


def _record(
    transaction_id: str,
    *,
    url: str = _URL,
    media_type: str = "application/json",
    request_body: str = '{"category":"test-category","password":"private-password"}',
) -> dict:
    return {
        "transaction_id": transaction_id,
        "run_id": "worker",
        "request": {
            "method": "POST",
            "url": url,
            "headers": [
                {"name": "Content-Type", "value": media_type},
                {"name": "Cookie", "value": "theme=dark-mode; session=private-cookie"},
                {"name": "Authorization", "value": "Bearer private-auth"},
                {"name": "X-Region", "value": "test-region"},
            ],
            "body": {"state": "captured", "text": request_body, "truncated": False},
            "auth_context_id": "reader",
        },
        "response": {
            "headers": [],
            "status": 200,
            "body": {"state": "captured", "text": "original-body", "truncated": False},
        },
        "execution": {"error": None, "timeout": False, "redirects": []},
    }


def _review(*records: dict, exclude_ids: tuple[str, ...] = ()):
    store = TransactionStore()
    for record in records:
        store.add("worker", record)
    evidence_ids = frozenset(record["transaction_id"] for record in records) - set(exclude_ids)
    return sqli_review_captures_tool(store).handler(
        {"baseline_transaction_id": "normal"},
        ToolContext("worker", "review", evidence_ids),
    )


@pytest.mark.parametrize(
    ("media_type", "body", "expected"),
    [
        ("application/json", '{"category":"test-category"}', "json_body"),
        ("application/vnd.fixture+json", '{"category":"test-category"}', "json_body"),
        ("application/x-www-form-urlencoded", "category=test-category", "form_body"),
    ],
)
def test_inventory_reports_names_without_values(media_type, body, expected):
    result = _review(_record("normal", media_type=media_type, request_body=body))
    assert not result.is_error
    assert result.findings == ()
    assert {
        (field["location"], field["name"])
        for field in json.loads(result.content)["baseline_input_names"]
    } == {
        ("query", "q"),
        ("header", "content-type"),
        ("header", "x-region"),
        ("cookie", "theme"),
        (expected, "category"),
    }
    for text in (
        "private-marker",
        "private-cookie",
        "private-auth",
        "test-category",
        "test-region",
        "dark-mode",
        "original-body",
        "ordinary",
    ):
        assert text not in result.content


def test_preserves_attempt_order_and_marks_control_changes():
    baseline = _record("normal")
    variant = _record("different", url=_URL.replace("ordinary", "alternate"))
    variant["response"]["body"]["text"] = "alternate-body"
    failure = _record("failed")
    failure["response"] = None
    failure["execution"]["error"] = "mock transport failure"
    truncated = _record("truncated")
    truncated["response"]["body"]["truncated"] = True
    partial = _record("partial")
    partial["response"]["status"] = 206
    redirect = _record("redirect")
    redirect["response"]["status"] = 302
    changed_session = _record("changed-session")
    changed_session["request"]["auth_context_id"] = "other-reader"
    restoration = deepcopy(baseline)
    restoration["transaction_id"] = "restore"
    other_path = _record("other-path", url="https://fixture.invalid/account")
    samples = json.loads(
        _review(
            baseline,
            variant,
            failure,
            truncated,
            partial,
            redirect,
            changed_session,
            other_path,
            restoration,
            exclude_ids=("failed",),
        ).content
    )["samples"]
    assert [(item["transaction_id"], item["state"]) for item in samples] == [
        ("normal", "captured"),
        ("different", "captured"),
        ("failed", "failed"),
        ("truncated", "incomplete"),
        ("partial", "incomplete"),
        ("redirect", "redirect_or_cache_response"),
        ("changed-session", "captured"),
        ("restore", "captured"),
    ]
    assert samples[1]["header_context_matches_baseline"]
    assert not samples[1]["request_matches_baseline"]
    assert not samples[1]["response_matches_baseline"]
    assert samples[1]["changed_input_names"] == [{"location": "query", "name": "q"}]
    assert samples[1]["one_input_changed"]
    assert not samples[-2]["header_context_matches_baseline"]
    assert samples[-2]["changed_input_count"] == 0
    assert samples[-1]["request_matches_baseline"]
    assert samples[-1]["response_matches_baseline"]


def test_json_body_change_identifies_one_input_without_disclosing_values():
    baseline = _record("normal")
    variant = _record(
        "variant",
        request_body='{"category":"other-category","password":"private-password"}',
    )
    result = _review(baseline, variant)
    sample = json.loads(result.content)["samples"][1]
    assert sample["one_input_changed"]
    assert sample["changed_input_names"] == [{"location": "json_body", "name": "category"}]
    assert "other-category" not in result.content


@pytest.mark.parametrize(
    "invalidate",
    [
        lambda item: item["response"]["body"].update(truncated=True),
        lambda item: item["response"].update(status=404),
        lambda item: item["execution"].update(timeout=True),
    ],
)
def test_rejects_unusable_baseline(invalidate: Callable):
    baseline = _record("normal")
    invalidate(baseline)
    assert _review(baseline).is_error
    assert _review(_record("normal"), exclude_ids=("normal",)).is_error


def test_default_registration_uses_only_local_captures_under_existing_policy():
    requests = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request.url)
        return httpx.Response(200, text="normal")

    registry = ToolRegistry()
    limits = ToolLimits()
    registry.register_all(
        default_tools(
            TransactionStore(),
            limits,
            transport=httpx.MockTransport(respond),
        )
    )
    executor = DefaultToolExecutor(
        registry,
        DefaultPolicyGuard(PolicyConfig(allowed_hosts=("fixture.invalid",))),
        limits,
    )
    capture = executor.execute(
        ToolCall("normal", "http_request", {"url": _URL}),
        ToolContext("worker", "normal"),
    )
    assert capture.ok

    review = ToolCall("review", "sqli_review_captures", {"baseline_transaction_id": "normal"})
    assert executor.execute(review, ToolContext("worker", "review", frozenset({"normal"}))).ok
    assert not executor.execute(review, ToolContext("other", "review", frozenset({"normal"}))).ok
    assert len(requests) == 1


# --- Actionable baseline errors (run 7bf1258c: sqli workers passed an earlier worker's
# transaction ID and got one sentence that did not say so).


def test_baseline_from_another_worker_is_named_and_reviews_nothing():
    store = TransactionStore()
    store.add("earlier", _record("normal"))
    result = sqli_review_captures_tool(store).handler(
        {"baseline_transaction_id": "normal"},
        ToolContext("worker", "review", frozenset({"normal"})),
    )
    assert result.is_error and result.findings == ()
    assert result.content.startswith("Use a complete baseline HTTP capture from this worker")
    assert "[not_this_worker]" in result.content
    # Paired allow case: the same record sent by this worker is reviewed.
    assert not _review(_record("normal")).is_error


def test_unusable_own_baseline_names_its_state():
    result = _review(_record("normal"), exclude_ids=("normal",))
    assert result.is_error and "[unavailable_as_evidence]" in result.content
    partial = _record("normal")
    partial["response"]["status"] = 206
    result = _review(partial)
    assert result.is_error and "[incomplete]" in result.content


@pytest.mark.parametrize(
    ("arguments", "diagnostic"),
    [
        ({}, "required baseline_transaction_id"),
        ({"baseline_transaction_id": []}, "baseline_transaction_id: type"),
        ({"baseline_transaction_id": ""}, "baseline_transaction_id: minLength"),
        ({"baseline_transaction_id": "x" * 257}, "baseline_transaction_id: maxLength"),
        (
            {"baseline_transaction_id": "normal", "private-key": "private-value"},
            "unexpected property",
        ),
        (
            {"baseline_transaction_id": {"private-key": "private-value"}},
            "baseline_transaction_id: type",
        ),
    ],
)
def test_invalid_review_arguments_name_schema_rules_without_echoing_inputs(arguments, diagnostic):
    store = TransactionStore()
    store.add("worker", _record("normal"))
    spec = sqli_review_captures_tool(store)
    registry = ToolRegistry()
    registry.register_all([spec])
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    context = ToolContext("worker", "review", frozenset({"normal"}))

    rejected = executor.execute(ToolCall("review", spec.name, arguments), context)
    assert rejected.status == ToolStatus.INVALID_ARGS
    assert "private-key" not in rejected.content
    assert "private-value" not in rejected.content
    assert diagnostic in rejected.content

    accepted = executor.execute(
        ToolCall("review", spec.name, {"baseline_transaction_id": "normal"}), context
    )
    assert accepted.ok
    assert json.loads(accepted.content)["baseline_transaction_id"] == "normal"
