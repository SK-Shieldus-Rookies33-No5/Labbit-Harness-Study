"""Offline CVE triage must never equate a fingerprint with a confirmed finding."""

from __future__ import annotations

import copy
import json

import pytest

from base_harness.config import ToolLimits
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.cve import cve_applicability_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def _arguments() -> dict:
    return {
        "cve_id": "CVE-2026-12345",
        "advisory": {
            "source_url": "https://vendor.example/advisories/CVE-2026-12345",
            "product": "Widget",
            "aliases": ["Widget Server"],
            "affected_ranges": [{"introduced": "1.2.0", "fixed_exclusive": "1.3.0"}],
            "required_features": ["preview"],
            "required_auth_level": "user",
        },
        "observed": {
            "product": "Widget",
            "version": "1.2.1",
            "feature_states": {"preview": "enabled"},
            "reachability": "reachable",
            "auth_level": "user",
            "evidence_call_ids": ["http-1"],
        },
    }


def _store(body: str = "Widget/1.2.1") -> TransactionStore:
    store = TransactionStore()
    store.add(
        "run",
        {
            "transaction_id": "http-1",
            "request": {"method": "GET", "url": "https://lab.example.test/status"},
            "response": {
                "status": 200,
                "headers": [],
                "body": {"state": "captured", "text": body, "truncated": False},
            },
        },
    )
    return store


def _triage(arguments: dict, store: TransactionStore | None = None) -> dict:
    tool = cve_applicability_tool(store or _store())
    output = tool.handler(arguments, ToolContext("run", "triage", frozenset({"http-1"})))
    assert not output.is_error
    assert output.findings == ()
    result = json.loads(output.content)
    assert result["advisory_source_verified"] is False
    assert result["exploit_verified"] is False
    assert result["vulnerability_verdict"] == "REVIEW"
    return result


def test_registered_tool_returns_candidate_only_for_anchored_match():
    assert "cve_applicability" in {
        tool.name for tool in default_tools(TransactionStore(), ToolLimits())
    }
    result = _triage(_arguments())
    assert result["applicability"] == "candidate"
    assert result["evidence_refs"] == ["http-1"]
    assert result["missing_evidence"] == []


@pytest.mark.parametrize(
    ("body", "changes", "reason"),
    [
        (
            "Widget/1.3.0",
            {"observed": {"version": "1.3.0"}},
            "CVE_VERSION_OUTSIDE_AFFECTED_RANGE",
        ),
        (
            "OtherApp/1.2.1",
            {"observed": {"product": "OtherApp"}},
            "CVE_PRODUCT_MISMATCH",
        ),
    ],
)
def test_not_applicable_requires_disproving_fact(body, changes, reason):
    args = _arguments()
    for section, fields in changes.items():
        args[section].update(fields)
    result = _triage(args, _store(body))
    assert result["applicability"] == "not_applicable"
    assert result["reason_code"] == reason


def test_model_supplied_disabled_feature_cannot_prove_not_applicable():
    args = _arguments()
    args["observed"]["feature_states"]["preview"] = "disabled"
    result = _triage(args)
    assert result["applicability"] == "review"
    assert result["reason_code"] == "CVE_REQUIRED_FEATURE_DISABLED_UNVERIFIED"
    assert result["missing_evidence"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("feature_states", {"preview": "unknown"}),
        ("reachability", "unknown"),
        ("auth_level", "unknown"),
    ],
)
def test_uncertain_prerequisite_stays_review(field, value):
    args = _arguments()
    args["observed"][field] = value
    result = _triage(args)
    assert result["applicability"] == "review"
    assert result["reason_code"] == "CVE_PREREQUISITES_UNCONFIRMED"
    assert result["missing_evidence"]


def test_missing_or_untrusted_evidence_stays_review():
    args = _arguments()
    for store, context in [
        (_store("Widget/10.1.2.1"), ToolContext("run", "triage", frozenset({"http-1"}))),
        (_store("OtherApp/1.2.1"), ToolContext("run", "triage", frozenset({"http-1"}))),
        (_store(), ToolContext("other-run", "triage", frozenset({"http-1"}))),
        (_store(), ToolContext("run", "triage")),
    ]:
        output = cve_applicability_tool(store).handler(args, context)
        result = json.loads(output.content)
        assert result["applicability"] == "review"
        assert result["reason_code"] == "CVE_PRODUCT_VERSION_EVIDENCE_MISSING"


def test_malformed_or_incomplete_http_record_does_not_crash_or_count_as_evidence():
    for response in [
        "unexpected string",
        {"status": 200, "body": "unexpected string"},
        {"status": 200, "body": {"state": "captured", "text": "Widget/1.2.1", "truncated": True}},
    ]:
        store = TransactionStore()
        store.add("run", {"transaction_id": "http-1", "response": response})
        result = _triage(_arguments(), store)
        assert result["applicability"] == "review"
        assert result["reason_code"] == "CVE_PRODUCT_VERSION_EVIDENCE_MISSING"


def test_ambiguous_vendor_version_and_invalid_advisory_source_stay_review():
    args = _arguments()
    args["observed"]["version"] = "1.2.1-vendor7"
    assert _triage(args)["reason_code"] == "CVE_VERSION_ORDER_UNCERTAIN"

    args = _arguments()
    args["advisory"]["source_url"] = "https://vendor.example/advisory?token=secret"
    assert _triage(args)["reason_code"] == "CVE_ADVISORY_SOURCE_INVALID"

    args = _arguments()
    args["advisory"]["affected_ranges"] = [{"introduced": "1.3.0", "fixed_exclusive": "1.2.0"}]
    assert _triage(args)["reason_code"] == "CVE_VERSION_ORDER_UNCERTAIN"


def test_invalid_input_is_rejected_without_echoing_untrusted_values():
    args = copy.deepcopy(_arguments())
    args["observed"]["unexpected"] = "do not echo this"
    output = cve_applicability_tool(_store()).handler(args, ToolContext("run", "triage"))
    assert output.is_error
    assert "do not echo this" not in output.content
