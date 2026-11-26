"""Captured requests, explicit policies and lifecycle records drive API verdicts."""

import json

from base_harness.tools.builtin.common.api_checks import (
    api_verify_field_rule_tool,
    api_verify_public_access_tool,
    api_verify_rate_limit_tool,
    api_verify_response_fields_tool,
)
from base_harness.tools.builtin.common.api_lifecycle import api_verify_lifecycle_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict


def capture(
    transaction_id,
    url,
    *,
    method="GET",
    request=None,
    response=None,
    status=200,
    auth=None,
    second=0,
):
    return {
        "schema_version": "base-harness-tx-1",
        "transaction_id": transaction_id,
        "run_id": "worker",
        "request": {
            "method": method,
            "url": url,
            "headers": [],
            "auth_context_id": auth,
            "body": {
                "state": "captured" if request is not None else "not_applicable",
                "text": json.dumps(request) if request is not None else "",
                "truncated": False,
            },
        },
        "response": {
            "status": status,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "body": {
                "state": "captured",
                "text": json.dumps(response),
                "truncated": False,
            },
        },
        "execution": {
            "sent_at": f"2026-01-01T00:00:{second:02d}Z",
            "redirects": [],
            "error": None,
            "timeout": False,
        },
    }


def setup(*records):
    store = TransactionStore()
    for record in records:
        store.add("worker", record)
    context = ToolContext(
        "worker", "check", frozenset(record["transaction_id"] for record in records)
    )
    return store, context


def verdict(output):
    assert not output.is_error, output.content
    return output.findings[0].verdict


def test_public_access_detects_private_data_and_denial():
    url = "https://bank.test/accounts"
    store, context = setup(
        capture("anon", url, response={"accounts": [1]}),
        capture("user", url, response={"accounts": [1]}, auth="account-a"),
    )
    args = {
        "anonymous_transaction_id": "anon",
        "authenticated_transaction_id": "user",
        "expected_access": "private",
        "response_pointer": "/accounts",
        "policy_reference": "approved access matrix",
    }
    assert verdict(api_verify_public_access_tool(store).handler(args, context)) is Verdict.FAIL
    store, context = setup(
        capture("anon", url, response={"error": "unauthorized"}, status=401),
        capture("user", url, response={"accounts": [1]}, auth="account-a"),
    )
    assert verdict(api_verify_public_access_tool(store).handler(args, context)) is Verdict.PASS


def test_field_rule_requires_changed_field_and_observed_state():
    url = "https://bank.test/settings"
    store, context = setup(
        capture("base", url, method="PUT", request={"limit": 1},
                response={"limit": 1}, auth="a"),
        capture("altered", url, method="PUT", request={"limit": 100},
                response={"limit": 100}, auth="a", second=1),
        capture("after", url, response={"limit": 100}, auth="a", second=2),
    )
    args = {
        "baseline_transaction_id": "base",
        "altered_transaction_id": "altered",
        "followup_transaction_id": "after",
        "request_pointer": "/limit",
        "state_pointer": "/limit",
        "expected_behavior": "reject",
        "policy_reference": "limit policy",
    }
    assert verdict(api_verify_field_rule_tool(store).handler(args, context)) is Verdict.FAIL
    store, context = setup(
        capture("base", url, method="PUT", request={"limit": 1},
                response={"limit": 1}, auth="a"),
        capture("altered", url, method="PUT", request={"limit": 100},
                response={"error": "denied"}, status=403, auth="a", second=1),
        capture("after", url, response={"limit": 1}, auth="a", second=2),
    )
    assert verdict(api_verify_field_rule_tool(store).handler(args, context)) is Verdict.PASS


def test_rate_limit_and_enumeration_analyze_existing_requests_only():
    url = "https://bank.test/accounts"
    store, context = setup(*(capture(
        f"r{i}", url, response={"items": [1]}, second=i
    ) for i in range(3)))
    args = {
        "transaction_ids": ["r0", "r1", "r2"],
        "mode": "rate_limit",
        "window_seconds": 10,
        "allowed_successes": 2,
        "policy_reference": "gateway threshold",
    }
    assert verdict(api_verify_rate_limit_tool(store).handler(args, context)) is Verdict.FAIL
    store, context = setup(*(capture(
        f"r{i}", f"{url}/{i}", response={"id": i}, second=i
    ) for i in range(3)))
    args.update(mode="enumeration", id_location="path", path_index=1,
                response_pointer="/id")
    assert verdict(api_verify_rate_limit_tool(store).handler(args, context)) is Verdict.FAIL
    store, context = setup(
        capture("r0", f"{url}/0", response={"id": 0}),
        capture("r1", "https://bank.test/users/1", response={"id": 1}, second=1),
    )
    args["transaction_ids"] = ["r0", "r1"]
    assert api_verify_rate_limit_tool(store).handler(args, context).is_error


def test_response_field_allowlist_reports_paths_without_values():
    store, context = setup(capture(
        "profile", "https://bank.test/profile",
        response={"id": 1, "name": "A", "ssn": "secret-value"},
    ))
    output = api_verify_response_fields_tool(store).handler({
        "transaction_id": "profile",
        "allowed_leaf_pointers": ["/id", "/name"],
        "policy_reference": "approved response schema",
    }, context)
    assert verdict(output) is Verdict.FAIL
    assert "/ssn" in output.content
    assert "secret-value" not in output.content


def test_lifecycle_matches_templated_routes_and_flags_deprecated():
    spec = {
        "openapi": "3.0.0",
        "paths": {
            "/accounts/{id}": {"get": {}},
            "/legacy": {"get": {"deprecated": True}},
        },
    }
    store, context = setup(
        capture("spec", "https://bank.test/openapi.json", response=spec),
        capture("used", "https://bank.test/accounts/7", response={"id": 7}),
    )
    routes = [
        {"method": "GET", "path": "/accounts/{id}"},
        {"method": "GET", "path": "/legacy"},
    ]
    output = api_verify_lifecycle_tool(store).handler({
        "spec_transaction_id": "spec",
        "usage_transaction_ids": ["used"],
        "deployment_history": [
            {**route, "release_id": "v1", "active": True} for route in routes
        ],
        "managed_routes": routes,
        "policy_reference": "release registry",
    }, context)
    assert not output.is_error, output.content
    assert [finding.verdict for finding in output.findings] == [Verdict.PASS, Verdict.REVIEW]
    assert [finding.reason_code for finding in output.findings] == [
        "ACTIVE_MANAGED_ROUTE", "DEPRECATED_ROUTE_ACTIVE",
    ]


def test_lifecycle_flags_explicitly_retired_route_still_active():
    store, context = setup(capture(
        "spec", "https://bank.test/openapi.json",
        response={"openapi": "3.0.0", "paths": {"/v1/accounts": {"get": {}}}},
    ))
    route = {"method": "GET", "path": "/v1/accounts"}
    output = api_verify_lifecycle_tool(store).handler({
        "spec_transaction_id": "spec",
        "usage_transaction_ids": [],
        "deployment_history": [
            {**route, "release_id": "v1", "active": True, "retired": True}
        ],
        "managed_routes": [route],
        "policy_reference": "authoritative release registry",
    }, context)
    assert verdict(output) is Verdict.FAIL
    assert output.findings[0].reason_code == "RETIRED_ROUTE_ACTIVE"
