"""The two-principal plan emits executable calls without claiming evidence."""

import json

from jsonschema import Draft202012Validator

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.bola.access_plan import bola_plan_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def _auth() -> AuthContextStore:
    auth = AuthContextStore()
    auth.register(
        "owner",
        origin="https://site.test",
        principal_id="alice",
        headers={"Authorization": "Bearer owner-secret"},
    )
    auth.register(
        "requester",
        origin="https://site.test",
        principal_id="bob",
        headers={"Authorization": "Bearer requester-secret"},
    )
    return auth


def _args(**updates):
    args = {
        "operation": "read",
        "owner_context_id": "owner",
        "requester_context_id": "requester",
        "owner_url": "https://site.test/accounts/41",
        "requester_own_url": "https://site.test/accounts/42",
    }
    return {**args, **updates}


def _plan(auth, **updates):
    return bola_plan_tool(auth).handler(_args(**updates), ToolContext("run", "plan"))


def test_read_plan_uses_two_principals_and_common_http():
    auth = _auth()
    tools = default_tools(TransactionStore(), ToolLimits(), auth_store=auth)
    assert "bola_plan" in [tool.name for tool in tools]
    assert "bola_plan" not in [
        tool.name for tool in default_tools(TransactionStore(), ToolLimits())
    ]
    output = _plan(auth)
    assert not output.is_error and output.synthetic and not output.findings
    assert "owner-secret" not in output.content and "requester-secret" not in output.content
    document = json.loads(output.content)
    assert document["principal_attestation"] == "unverified"
    assert document["credential_relation"] == "distinct"
    steps = document["steps"]
    assert [step["label"] for step in steps] == [
        "owner_baseline",
        "requester_own_baseline",
        "cross_user_read",
    ]
    assert all(step["tool"] == "http_request" for step in steps)
    assert [step["arguments"]["auth_context_id"] for step in steps] == [
        "owner",
        "requester",
        "requester",
    ]
    common = {tool.name: tool for tool in tools}
    for step in steps:
        assert Draft202012Validator(common[step["tool"]].parameters).is_valid(step["arguments"])


def test_browser_login_tokens_without_trusted_principals_can_be_planned():
    auth = AuthContextStore()
    auth.register("owner", origin="https://site.test", headers={"Authorization": "Bearer owner"})
    auth.register(
        "requester", origin="https://site.test", headers={"Authorization": "Bearer requester"}
    )
    output = _plan(auth)
    assert not output.is_error and output.synthetic and not output.findings
    document = json.loads(output.content)
    assert document["principal_attestation"] == "unverified"
    assert document["credential_relation"] == "unverified"
    assert [step["label"] for step in document["steps"]] == [
        "owner_baseline", "requester_own_baseline", "cross_user_read"
    ]


def test_write_plan_requires_approval_and_includes_restoration():
    auth = _auth()
    output = _plan(
        auth,
        operation="write",
        write_method="PATCH",
        test_body='{"name":"probe"}',
        restore_body='{"name":"original"}',
    )
    assert not output.is_error and output.synthetic
    steps = json.loads(output.content)["steps"]
    assert [step["tool"] for step in steps] == [
        "http_request",
        "http_request",
        "http_send",
        "http_request",
        "http_send",
        "http_request",
    ]
    tools = {
        tool.name: tool for tool in default_tools(TransactionStore(), ToolLimits(), auth_store=auth)
    }
    for step in steps:
        assert Draft202012Validator(tools[step["tool"]].parameters).is_valid(step["arguments"])
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("site.test",)))
    assert not guard.check(tools["http_send"], steps[2]["arguments"]).allowed


def test_plan_rejects_invalid_identity_origin_and_object_pair():
    auth = _auth()
    auth.register(
        "same_credential",
        origin="https://site.test",
        principal_id="alice",
        headers={"Authorization": "Bearer owner-secret"},
    )
    auth.register(
        "other_origin",
        origin="https://other.test",
        principal_id="carol",
        headers={"Authorization": "Bearer other-secret"},
    )
    cases = [
        {"requester_context_id": "same_credential"},
        {"requester_context_id": "other_origin"},
        {"requester_own_url": "https://other.test/accounts/42"},
        {"requester_own_url": "https://site.test/accounts/41"},
        {"requester_own_url": "https://site.test/users/42"},
        {
            "requester_own_url": "https://site.test/accounts/42",
            "owner_url": "https://site.test@evil.test/accounts/41",
        },
    ]
    assert all(_plan(auth, **case).is_error for case in cases)


def test_plan_rejects_unrestorable_or_sensitive_write():
    auth = _auth()
    assert _plan(
        auth, operation="write", write_method="DELETE", test_body="x", restore_body="y"
    ).is_error
    assert _plan(auth, operation="write", write_method="PATCH", test_body="x").is_error
    assert _plan(
        auth,
        operation="write",
        write_method="PATCH",
        test_body="Bearer secret-token",
        restore_body="original",
    ).is_error


def test_rejected_context_is_not_echoed():
    output = _plan(_auth(), requester_context_id="credential-passed-by-mistake")
    assert output.is_error and "credential-passed-by-mistake" not in output.content


def test_write_bodies_reject_sensitive_fields_and_ambiguous_json():
    for key in ("test_body", "restore_body"):
        for value in (
            '{"data":[{"pass\\u0077ord":"private-value"}]}',
            '{"id":1,"id":2}',
            "not-json",
            '{"n":NaN}',
            '{"v":"Bearer\\u0020private-value"}',
        ):
            bodies = {"test_body": "{}", "restore_body": "{}", key: value}
            output = _plan(_auth(), operation="write", write_method="PATCH", **bodies)
            assert output.is_error and "private-value" not in output.content


def test_same_object_or_ambiguous_path_cannot_establish_distinct_objects():
    for path in ("41?view=summary", "%34%31", "%2e%2e", "42%2Fprivate", "%252f", "/42"):
        assert _plan(_auth(), requester_own_url=f"https://site.test/accounts/{path}").is_error


def test_one_query_object_id_difference_is_supported():
    output = _plan(
        _auth(),
        owner_url="https://site.test/accounts?id=41&view=full",
        requester_own_url="https://site.test/accounts?id=42&view=full",
    )
    assert not output.is_error
    steps = json.loads(output.content)["steps"]
    assert steps[0]["arguments"]["url"].endswith("?id=41&view=full")
    assert steps[1]["arguments"]["url"].endswith("?id=42&view=full")


def test_query_object_id_pair_rejects_ambiguous_changes():
    owner = "https://site.test/accounts?id=41&view=full"
    for requester in (
        "https://site.test/accounts?id=42&view=summary",
        "https://site.test/accounts?id=42&id=43&view=full",
        "https://site.test/accounts?id=&view=full",
        "https://site.test/accounts?view=full&id=42",
    ):
        assert _plan(_auth(), owner_url=owner, requester_own_url=requester).is_error


def test_sensitive_url_data_is_rejected_without_echoing_the_value():
    for suffix in (
        "?%74oken=private-value",
        "?note=Bearer+private-value",
        "%20Basic%20private-value",
    ):
        output = _plan(_auth(), owner_url="https://site.test/accounts/41" + suffix)
        assert output.is_error and "private-value" not in output.content


def test_invalid_query_syntax_is_rejected_even_when_paths_differ():
    auth = _auth()
    for query in (
        "=41",
        "id=%G1",
        "id=%FF",
        "id=4%001",
        "id=41&id=42",
        "id=41;token=private-value",
    ):
        owner = f"https://site.test/accounts/41?{query}"
        for requester in (
            owner.replace("/41?", "/42?"),
            owner + "x",
        ):
            output = _plan(auth, owner_url=owner, requester_own_url=requester)
            assert output.is_error and "private-value" not in output.content


def test_shared_path_cannot_use_a_sensitive_query_value_as_identity():
    output = _plan(
        _auth(),
        owner_url="https://site.test/accounts?%74oken=private-value",
        requester_own_url="https://site.test/accounts?%74oken=other-value",
    )
    assert output.is_error
    assert "private-value" not in output.content and "other-value" not in output.content


def test_path_difference_requires_the_same_raw_query():
    output = _plan(
        _auth(),
        owner_url="https://site.test/accounts/41?view=full",
        requester_own_url="https://site.test/accounts/42?view=%66ull",
    )
    assert output.is_error
