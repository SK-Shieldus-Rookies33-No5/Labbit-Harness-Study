"""Scripted account handoff; all HTTP stays inside MockTransport."""

import json
from uuid import NAMESPACE_DNS, uuid5

import httpx
import pytest
from jsonschema import Draft202012Validator

from base_harness.app import _task_tooling
from base_harness.config import PolicyConfig, ToolLimits
from base_harness.planner.planning import Planner
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools import auth as auth_module
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.bola.case import bola_case_tools
from base_harness.tools.builtin.common import browser_login
from base_harness.tools.builtin.common.auth_handoff import (
    CONTEXT_ID_AS_ACCOUNT_MESSAGE,
    auth_context_handoff_tool,
)
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext
from base_harness.worker_profiles import load_snapshot

ORIGIN = "https://bank.test"


def test_handoff_rejects_credential_bearing_origin_without_echoing_it() -> None:
    handoff = auth_context_handoff_tool(AuthContextStore(), TransactionStore())
    result = handoff.handler(
        {
            "action": "acquire",
            "origin": "https://fixture-user:fixture-password@bank.test",
            "account_id": "owner",
        },
        ToolContext("worker", "invalid-origin"),
    )
    assert result.is_error
    assert result.content == "Invalid HTTP origin"


def test_uuid_alias_handoff_across_workers_keeps_bola_review(monkeypatch) -> None:
    """A /me UUID supports reuse, while an unconfirmed access policy cannot earn a verdict."""
    auth, traffic = AuthContextStore(), TransactionStore()
    aliases = ("owner-alias", "requester-alias", "bystander-alias")
    principals = {alias: str(uuid5(NAMESPACE_DNS, alias)) for alias in aliases}
    assert all(principals[alias] != alias for alias in aliases)
    logins: list[str] = []

    def fake_login(args, *_args, **_kwargs):
        logins.append(args["user_id"])
        return "private-token-for-" + args["user_id"]

    monkeypatch.setattr(browser_login, "_browser_login", fake_login)

    def respond(request: httpx.Request) -> httpx.Response:
        alias = request.headers["Authorization"].removeprefix("Bearer private-token-for-")
        if request.url.path == "/api/users/me":
            return httpx.Response(200, json={"id": principals[alias]})
        object_id = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(
            200,
            headers={"Cache-Control": "no-store"},
            json={"id": object_id},
        )

    login = browser_login.browser_login_tool(
        auth, PolicyConfig(allowed_hosts=("bank.test",)), traffic
    )
    get = http_tools(
        traffic, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
    )[0]
    handoff = auth_context_handoff_tool(auth, traffic)
    contexts: dict[str, str] = {}
    for index, alias in enumerate(aliases):
        worker = f"login-worker-{index}"
        traffic.bind_worker(worker, "shared-run")
        result = login.handler(
            {"url": ORIGIN + "/login", "context_id": alias, "user_id": alias,
             "password": "private-password"},
            ToolContext(worker, "login"),
        )
        assert not result.is_error
        context_id = json.loads(result.content)["auth_context_id"]
        contexts[alias] = context_id
        identity = get.handler(
            {"url": ORIGIN + "/api/users/me", "auth_context_id": context_id},
            ToolContext(worker, "identity"),
        )
        assert not identity.is_error
        published = handoff.handler(
            {"action": "publish", "origin": ORIGIN, "account_id": alias,
             "auth_context_id": context_id, "transaction_id": "identity",
             "identity_field": "id"},
            ToolContext(worker, "publish"),
        )
        assert not published.is_error
        assert auth.principal_id(context_id) == ""
        assert "private-token" not in published.content

    traffic.bind_worker("case-worker", "shared-run")
    for alias in aliases:
        acquired = handoff.handler(
            {"action": "acquire", "origin": ORIGIN, "account_id": alias},
            ToolContext("case-worker", "acquire-" + alias),
        )
        assert not acquired.is_error
        assert json.loads(acquired.content)["auth_context_id"] == contexts[alias]
    assert logins == list(aliases)
    assert auth.credential_relation(contexts[aliases[0]], contexts[aliases[1]]) == "unverified"

    owner_id, requester_id = principals[aliases[0]], principals[aliases[1]]
    for call_id, alias, object_id in (
        ("owner", aliases[0], owner_id),
        ("requester", aliases[1], requester_id),
        ("cross", aliases[1], owner_id),
    ):
        result = get.handler(
            {"url": ORIGIN + "/objects/" + object_id,
             "auth_context_id": contexts[alias]},
            ToolContext("case-worker", call_id),
        )
        assert not result.is_error
    verdict = bola_case_tools(traffic, auth)[0].handler(
        {"operation": "read", "transaction_ids": ["owner", "requester", "cross"],
         "owner_context_id": contexts[aliases[0]],
         "requester_context_id": contexts[aliases[1]],
         "object_pointer": "/id", "location": "path", "path_index": 1},
        ToolContext("case-worker", "verify", frozenset({"owner", "requester", "cross"})),
    )
    assert not verdict.is_error
    assert verdict.findings[0].verdict == "REVIEW"
    assert "private-token" not in verdict.content


def test_publish_requires_login_context_id_before_identity_state_changes() -> None:
    auth, traffic = AuthContextStore(), TransactionStore()
    traffic.bind_worker("worker", "run")
    auth.begin_account_login("run", ORIGIN, "owner")
    auth.register("owner", origin=ORIGIN, headers={"Authorization": "Bearer secret"})
    auth.finish_account_login("run", ORIGIN, "owner", "owner")
    identity = http_tools(
        traffic,
        ToolLimits(),
        auth_store=auth,
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200, json={"id": str(uuid5(NAMESPACE_DNS, "owner"))}
            )
        ),
    )[0]
    assert not identity.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner"},
        ToolContext("worker", "identity"),
    ).is_error
    handoff = auth_context_handoff_tool(auth, traffic)
    publish = {
        "action": "publish",
        "origin": ORIGIN,
        "account_id": "owner",
        "transaction_id": "identity",
        "identity_field": "id",
    }
    validator = Draft202012Validator(handoff.parameters)
    assert any("auth_context_id" in error.message for error in validator.iter_errors(publish))
    missing = handoff.handler(publish, ToolContext("worker", "publish-missing"))
    assert missing.is_error
    assert missing.content == "publish requires auth_context_id from browser_login or revalidate"
    with pytest.raises(AuthContextError):
        auth.acquire_account("run", ORIGIN, "owner")

    publish["auth_context_id"] = "owner"
    assert validator.is_valid(publish)
    for field in ("auth_context_id", "origin", "account_id", "transaction_id", "identity_field"):
        blank = {**publish, field: " \t "}
        assert not validator.is_valid(blank), field
        rejected = handoff.handler(blank, ToolContext("worker", f"publish-blank-{field}"))
        assert rejected.is_error
        assert field in rejected.content
        with pytest.raises(AuthContextError):
            auth.acquire_account("run", ORIGIN, "owner")

    # No replacement GET is needed: malformed publish calls left its proof usable.
    assert not handoff.handler(
        publish, ToolContext("worker", "publish-valid")
    ).is_error
    assert auth.acquire_account("run", ORIGIN, "owner") == "owner"


def test_three_accounts_login_once_across_workers_and_refresh_safely(monkeypatch) -> None:
    auth, traffic = AuthContextStore(), TransactionStore()
    logins: list[str] = []
    expired_accounts: set[str] = set()
    seen_paths: list[str] = []

    def fake_login(args, policy, timeout, **kwargs):
        logins.append(args["user_id"])
        return "secret-for-" + args["user_id"]

    monkeypatch.setattr(browser_login, "_browser_login", fake_login)

    def respond(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        account = request.headers["Authorization"].removeprefix("Bearer secret-for-")
        if request.url.path == "/object-denied" or (
            request.url.path == "/api/users/me" and account in expired_accounts
        ):
            return httpx.Response(401)
        return httpx.Response(200, json={"id": str(uuid5(NAMESPACE_DNS, account))})

    login_tool = browser_login.browser_login_tool(
        auth, PolicyConfig(allowed_hosts=("bank.test",)), traffic
    )
    handoff = auth_context_handoff_tool(auth, traffic)
    request_tool = http_tools(
        traffic, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
    )[0]
    original: dict[str, str] = {}
    for index, account in enumerate(("owner", "requester", "bystander")):
        worker = f"worker-{index}"
        traffic.bind_worker(worker, "planner-run")
        result = login_tool.handler(
            {
                "url": ORIGIN + "/login",
                "context_id": account,
                "user_id": account,
                "password": "private-password",
            },
            ToolContext(worker, "login"),
        )
        assert not result.is_error
        context_id = json.loads(result.content)["auth_context_id"]
        original[account] = context_id
        response = request_tool.handler(
            {"url": ORIGIN + "/api/users/me", "auth_context_id": context_id},
            ToolContext(worker, "identity"),
        )
        assert not response.is_error
        published = handoff.handler(
            {
                "action": "publish",
                "origin": ORIGIN,
                "account_id": account,
                "auth_context_id": context_id,
                "transaction_id": "identity",
                "identity_field": "id",
            },
            ToolContext(worker, "publish"),
        )
        assert not published.is_error
        assert auth.principal_id(context_id) == ""

    for index in range(3, 12):
        worker = f"worker-{index}"
        traffic.bind_worker(worker, "planner-run")
        for account in ("owner", "requester", "bystander"):
            reused = handoff.handler(
                {"action": "acquire", "origin": ORIGIN, "account_id": account},
                ToolContext(worker, "acquire-" + account),
            )
            assert not reused.is_error
            assert json.loads(reused.content)["auth_context_id"] == original[account]
        assert handoff.handler(
            {"action": "acquire", "origin": ORIGIN, "account_id": "other"},
            ToolContext(worker, "wrong-account"),
        ).is_error
    assert logins == ["owner", "requester", "bystander"]
    assert auth.credential_relation(original["owner"], original["requester"]) == "unverified"

    # A later worker revalidates the same account instead of logging in again.
    original_clock = auth_module.time.monotonic
    now = original_clock()
    monkeypatch.setattr(auth_module.time, "monotonic", lambda: now + 301)
    assert handoff.handler(
        {"action": "acquire", "origin": ORIGIN, "account_id": "owner"},
        ToolContext("worker-11", "stale-owner"),
    ).is_error
    candidate = handoff.handler(
        {"action": "revalidate", "origin": ORIGIN, "account_id": "owner"},
        ToolContext("worker-11", "revalidate-owner"),
    )
    assert json.loads(candidate.content)["auth_context_id"] == original["owner"]
    before = len(seen_paths)
    request_tool.handler(
        {"url": ORIGIN + "/objects/1", "auth_context_id": original["owner"]},
        ToolContext("worker-11", "blocked-object"),
    )
    assert len(seen_paths) == before
    assert handoff.handler(
        {
            "action": "publish",
            "origin": ORIGIN,
            "account_id": "owner",
            "auth_context_id": original["owner"],
            "transaction_id": "identity",
            "identity_field": "id",
        },
        ToolContext("worker-0", "replayed-identity"),
    ).is_error
    request_tool.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": original["owner"]},
        ToolContext("worker-11", "owner-identity-again"),
    )
    request_tool.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": original["owner"]},
        ToolContext("worker-11", "second-identity"),
    )
    assert seen_paths.count("/api/users/me") == 4
    assert not handoff.handler(
        {
            "action": "publish",
            "origin": ORIGIN,
            "account_id": "owner",
            "auth_context_id": original["owner"],
            "transaction_id": "owner-identity-again",
            "identity_field": "id",
        },
        ToolContext("worker-11", "owner-publish-again"),
    ).is_error
    assert not handoff.handler(
        {"action": "acquire", "origin": ORIGIN, "account_id": "owner"},
        ToolContext("worker-11", "owner-fresh"),
    ).is_error
    assert logins == ["owner", "requester", "bystander"]
    monkeypatch.setattr(auth_module.time, "monotonic", original_clock)

    # An object-level 401 is a BOLA denial and does not invalidate the session.
    denied = request_tool.handler(
        {"url": ORIGIN + "/object-denied", "auth_context_id": original["requester"]},
        ToolContext("worker-1", "object-denied"),
    )
    assert "HTTP/1.1 401 Unauthorized" in denied.content
    identity = request_tool.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": original["requester"]},
        ToolContext("worker-1", "identity-still-valid"),
    )
    assert "HTTP/1.1 200 OK" in identity.content
    acquired = handoff.handler(
        {"action": "acquire", "origin": ORIGIN, "account_id": "requester"},
        ToolContext("worker-11", "still-valid"),
    )
    assert json.loads(acquired.content)["auth_context_id"] == original["requester"]
    expired_accounts.add("requester")
    request_tool.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": original["requester"]},
        ToolContext("worker-1", "expired"),
    )
    assert handoff.handler(
        {"action": "acquire", "origin": ORIGIN, "account_id": "requester"},
        ToolContext("worker-11", "expired-acquire"),
    ).is_error
    assert not handoff.handler(
        {"action": "acquire", "origin": ORIGIN, "account_id": "owner"},
        ToolContext("worker-11", "owner-acquire"),
    ).is_error
    expired_accounts.clear()
    refreshed = login_tool.handler(
        {
            "url": ORIGIN + "/login",
            "context_id": "requester-refresh",
            "user_id": "requester",
            "password": "private-password",
        },
        ToolContext("worker-11", "refresh"),
    )
    assert not refreshed.is_error
    refreshed_id = json.loads(refreshed.content)["auth_context_id"]
    assert refreshed_id != original["requester"]
    request_tool.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": refreshed_id},
        ToolContext("worker-11", "refreshed-identity"),
    )
    assert not handoff.handler(
        {
            "action": "publish",
            "origin": ORIGIN,
            "account_id": "requester",
            "auth_context_id": refreshed_id,
            "transaction_id": "refreshed-identity",
            "identity_field": "id",
        },
        ToolContext("worker-11", "refreshed-publish"),
    ).is_error
    assert (
        json.loads(
            handoff.handler(
                {"action": "acquire", "origin": ORIGIN, "account_id": "requester"},
                ToolContext("worker-11", "refreshed-acquire"),
            ).content
        )["auth_context_id"]
        == refreshed_id
    )
    assert logins == ["owner", "requester", "bystander", "requester"]
    assert login_tool.handler(
        {
            "url": ORIGIN + "/login",
            "context_id": "requester-again",
            "user_id": "requester",
            "password": "private-password",
        },
        ToolContext("worker-11", "again"),
    ).is_error


def test_publish_rejects_untrusted_or_invalid_identity_without_binding(monkeypatch) -> None:
    auth, traffic = AuthContextStore(), TransactionStore()
    traffic.bind_worker("one", "run")
    monkeypatch.setattr(browser_login, "_browser_login", lambda *args, **kwargs: "private-token")
    login = browser_login.browser_login_tool(
        auth, PolicyConfig(allowed_hosts=("bank.test",)), traffic
    )
    result = login.handler(
        {
            "url": ORIGIN + "/login",
            "context_id": "owner",
            "user_id": "owner",
            "password": "private-password",
        },
        ToolContext("one", "login"),
    )
    context_id = json.loads(result.content)["auth_context_id"]
    # An echo/object response carrying the same ID cannot certify the token.
    dispatched: list[str] = []
    echo = http_tools(
        traffic,
        ToolLimits(),
        auth_store=auth,
        transport=httpx.MockTransport(
            lambda req: (
                dispatched.append(req.url.path),
                httpx.Response(200, json={"id": "owner"}),
            )[1]
        ),
    )[0]
    echo.handler(
        {"url": ORIGIN + "/echo?id=owner", "auth_context_id": context_id},
        ToolContext("one", "echo"),
    )
    assert dispatched == []
    handoff = auth_context_handoff_tool(auth, traffic)
    assert handoff.handler(
        {
            "action": "publish",
            "origin": ORIGIN,
            "account_id": "owner",
            "auth_context_id": context_id,
            "transaction_id": "echo",
            "identity_field": "id",
        },
        ToolContext("one", "echo-publish"),
    ).is_error
    request = http_tools(
        traffic,
        ToolLimits(),
        auth_store=auth,
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"id": "not-a-uuid"})
        ),
    )[0]
    request.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": context_id},
        ToolContext("one", "identity"),
    )
    assert handoff.handler(
        {
            "action": "publish",
            "origin": ORIGIN,
            "account_id": "owner",
            "auth_context_id": context_id,
            "transaction_id": "identity",
            "identity_field": "id",
        },
        ToolContext("one", "publish"),
    ).is_error
    traffic.bind_worker("two", "run")
    assert handoff.handler(
        {"action": "acquire", "origin": ORIGIN, "account_id": "owner"},
        ToolContext("two", "acquire"),
    ).is_error


def test_distinct_account_aliases_cannot_share_principal_uuid() -> None:
    auth = AuthContextStore()
    principal = str(uuid5(NAMESPACE_DNS, "same-principal"))
    for account in ("owner", "requester"):
        auth.begin_account_login("run", ORIGIN, account)
        auth.register(account, origin=ORIGIN, headers={"Authorization": "Bearer " + account})
        auth.finish_account_login("run", ORIGIN, account, account)
        auth.inject(
            account,
            ORIGIN + "/api/users/me",
            {},
            identity_proof_id=account + ":identity",
        )
        auth.finish_identity_attempt(account, account + ":identity", complete=True)
        if account == "owner":
            auth.verify_account(
                "run",
                ORIGIN,
                account,
                account,
                principal_id=principal,
                proof_id=account + ":identity",
            )
        else:
            with pytest.raises(AuthContextError, match="another account"):
                auth.verify_account(
                    "run",
                    ORIGIN,
                    account,
                    account,
                    principal_id=principal,
                    proof_id=account + ":identity",
                )
    with pytest.raises(AuthContextError):
        auth.acquire_account("run", ORIGIN, "requester")


def test_planned_login_worker_publishes_and_next_worker_acquires(monkeypatch) -> None:
    """Exercise planner task selection and real per-worker restricted catalogs."""
    auth, traffic = AuthContextStore(), TransactionStore()
    logins: list[str] = []

    def fake_login(args, *_args, **_kwargs):
        logins.append(args["user_id"])
        return "private-token"

    monkeypatch.setattr(browser_login, "_browser_login", fake_login)
    policy = PolicyConfig(allowed_hosts=("bank.test",))
    catalog = ToolRegistry()
    catalog.register_all(
        [
            browser_login.browser_login_tool(auth, policy, traffic),
            http_tools(
                traffic,
                ToolLimits(),
                auth_store=auth,
                transport=httpx.MockTransport(
                    lambda request: httpx.Response(
                        200, json={"id": str(uuid5(NAMESPACE_DNS, "owner"))}
                    )
                ),
            )[0],
            auth_context_handoff_tool(auth, traffic),
        ]
    )
    plan = Planner(None, catalog).parse(
        "BOLA check",
        json.dumps(
            {
                "tasks": [
                    {
                        "id": "login",
                        "task": "Authenticate owner",
                        "instructions": "owner",
                        "tools": ["browser_login", "http_request", "auth_context_handoff"],
                        "max_steps": 4,
                        "max_tool_calls": 4,
                        "profile_id": "bola_idor",
                    },
                    {
                        "id": "case",
                        "task": "Use owner context",
                        "instructions": "owner",
                        "tools": ["http_request", "auth_context_handoff"],
                        "max_steps": 4,
                        "max_tool_calls": 4,
                        "profile_id": "bola_idor",
                    },
                ]
            }
        ),
    )
    snapshot = load_snapshot()
    executor = DefaultToolExecutor(catalog, DefaultPolicyGuard(policy), ToolLimits())
    selected = [
        _task_tooling(
            snapshot,
            snapshot.profiles[task.profile_id],
            task.tools,
            task.max_tool_calls,
            catalog,
            executor,
        )[0]
        for task in plan.tasks
    ]
    traffic.bind_worker("login-worker", "planner-run")
    traffic.bind_worker("case-worker", "planner-run")
    logged_in = (
        selected[0]
        .get("browser_login")
        .handler(
            {
                "url": ORIGIN + "/login",
                "context_id": "owner",
                "user_id": "owner",
                "password": "private",
            },
            ToolContext("login-worker", "login"),
        )
    )
    assert not logged_in.is_error
    context_id = json.loads(logged_in.content)["auth_context_id"]
    selected[0].get("http_request").handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": context_id},
        ToolContext("login-worker", "identity"),
    )
    assert (
        not selected[0]
        .get("auth_context_handoff")
        .handler(
            {
                "action": "publish",
                "origin": ORIGIN,
                "account_id": "owner",
                "auth_context_id": context_id,
                "transaction_id": "identity",
                "identity_field": "id",
            },
            ToolContext("login-worker", "publish"),
        )
        .is_error
    )
    acquired = (
        selected[1]
        .get("auth_context_handoff")
        .handler(
            {"action": "acquire", "origin": ORIGIN, "account_id": "owner"},
            ToolContext("case-worker", "acquire"),
        )
    )
    assert json.loads(acquired.content)["auth_context_id"] == context_id
    assert logins == ["owner"]


@pytest.mark.parametrize("failure", ["timeout", "budget", "malformed"])
def test_failed_identity_attempt_can_retry_without_object_access(failure: str) -> None:
    auth, traffic = AuthContextStore(), TransactionStore()
    traffic.bind_worker("worker", "run")
    auth.begin_account_login("run", ORIGIN, "owner")
    auth.register("owner", origin=ORIGIN, headers={"Authorization": "Bearer secret"})
    auth.finish_account_login("run", ORIGIN, "owner", "owner")

    def bad_response(request: httpx.Request) -> httpx.Response:
        if failure == "timeout":
            raise httpx.ReadTimeout("synthetic timeout")
        return httpx.Response(200, text='{"id":')

    first = http_tools(
        traffic,
        ToolLimits(),
        auth_store=auth,
        transport=httpx.MockTransport(bad_response),
        network_budget=NetworkRequestBudget(0) if failure == "budget" else None,
    )[0]
    first.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner"},
        ToolContext("worker", "first"),
    )
    handoff = auth_context_handoff_tool(auth, traffic)
    if failure == "malformed":
        assert handoff.handler(
            {
                "action": "publish",
                "origin": ORIGIN,
                "account_id": "owner",
                "auth_context_id": "owner",
                "transaction_id": "first",
                "identity_field": "id",
            },
            ToolContext("worker", "bad-publish"),
        ).is_error

    dispatched: list[str] = []
    valid = http_tools(
        traffic,
        ToolLimits(),
        auth_store=auth,
        transport=httpx.MockTransport(
            lambda request: (
                dispatched.append(request.url.path),
                httpx.Response(200, json={"id": str(uuid5(NAMESPACE_DNS, "owner"))}),
            )[1]
        ),
    )[0]
    valid.handler(
        {"url": ORIGIN + "/objects/1", "auth_context_id": "owner"},
        ToolContext("worker", "blocked-object"),
    )
    assert dispatched == []
    valid.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner"},
        ToolContext("worker", "second"),
    )
    assert dispatched == ["/api/users/me"]
    assert not handoff.handler(
        {
            "action": "publish",
            "origin": ORIGIN,
            "account_id": "owner",
            "auth_context_id": "owner",
            "transaction_id": "second",
            "identity_field": "id",
        },
        ToolContext("worker", "good-publish"),
    ).is_error
    assert auth.acquire_account("run", ORIGIN, "owner") == "owner"


def test_identity_retry_is_bounded() -> None:
    auth, traffic = AuthContextStore(), TransactionStore()
    traffic.bind_worker("worker", "run")
    auth.begin_account_login("run", ORIGIN, "owner")
    auth.register("owner", origin=ORIGIN, headers={"Authorization": "Bearer secret"})
    auth.finish_account_login("run", ORIGIN, "owner", "owner")
    request = http_tools(
        traffic,
        ToolLimits(),
        auth_store=auth,
        transport=httpx.MockTransport(
            lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("synthetic timeout"))
        ),
    )[0]
    for index in range(3):
        request.handler(
            {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner"},
            ToolContext("worker", f"attempt-{index}"),
        )
    request.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner"},
        ToolContext("worker", "attempt-3"),
    )
    assert traffic.get("worker", "attempt-3")["execution"]["error"] == (
        "AuthContextError: identity check retry limit reached"
    )


def test_expired_context_revalidation_retries_after_timeout() -> None:
    auth, traffic = AuthContextStore(), TransactionStore()
    traffic.bind_worker("first-worker", "run")
    traffic.bind_worker("next-worker", "run")
    auth.begin_account_login("run", ORIGIN, "owner")
    auth.register("owner", origin=ORIGIN, headers={"Authorization": "Bearer secret"})
    auth.finish_account_login("run", ORIGIN, "owner", "owner")
    auth.inject(
        "owner",
        ORIGIN + "/api/users/me",
        {},
        identity_proof_id="first-worker:first-identity",
    )
    auth.finish_identity_attempt("owner", "first-worker:first-identity", complete=True)
    principal = str(uuid5(NAMESPACE_DNS, "owner"))
    auth.verify_account(
        "run",
        ORIGIN,
        "owner",
        "owner",
        principal_id=principal,
        proof_id="first-worker:first-identity",
        lease_seconds=0,
    )
    handoff = auth_context_handoff_tool(auth, traffic)
    assert not handoff.handler(
        {"action": "revalidate", "origin": ORIGIN, "account_id": "owner"},
        ToolContext("next-worker", "candidate"),
    ).is_error
    timeout_tool = http_tools(
        traffic,
        ToolLimits(),
        auth_store=auth,
        transport=httpx.MockTransport(
            lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("synthetic timeout"))
        ),
    )[0]
    timeout_tool.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner"},
        ToolContext("next-worker", "timed-out"),
    )
    valid_tool = http_tools(
        traffic,
        ToolLimits(),
        auth_store=auth,
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"id": principal})),
    )[0]
    valid_tool.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner"},
        ToolContext("next-worker", "retry"),
    )
    assert not handoff.handler(
        {
            "action": "publish",
            "origin": ORIGIN,
            "account_id": "owner",
            "auth_context_id": "owner",
            "transaction_id": "retry",
            "identity_field": "id",
        },
        ToolContext("next-worker", "publish"),
    ).is_error
    assert auth.acquire_account("run", ORIGIN, "owner") == "owner"


def test_unknown_context_identity_request_returns_tool_error_without_dispatch() -> None:
    auth, traffic = AuthContextStore(), TransactionStore()
    dispatched: list[str] = []
    request = http_tools(
        traffic,
        ToolLimits(),
        auth_store=auth,
        transport=httpx.MockTransport(
            lambda req: (dispatched.append(req.url.path), httpx.Response(200))[1]
        ),
    )[0]
    result = request.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "missing"},
        ToolContext("worker", "unknown-context"),
    )
    assert result.is_error
    assert dispatched == []
    record = traffic.get("worker", "unknown-context")
    assert record["response"] is None
    assert record["execution"]["error"] == "AuthContextError: unknown auth context"


def test_expired_account_refused_by_acquire_logs_in_again_through_browser_login(
    monkeypatch,
) -> None:
    """Live run bdb641b8: expired token and lease left neither acquire nor login available."""
    auth, traffic = AuthContextStore(), TransactionStore()
    logins: list[str] = []
    expired: set[str] = set()

    def fake_login(args, policy, timeout, **kwargs):
        logins.append(args["context_id"])
        return "secret-for-" + args["context_id"]

    monkeypatch.setattr(browser_login, "_browser_login", fake_login)

    def respond(request: httpx.Request) -> httpx.Response:
        token = request.headers["Authorization"].removeprefix("Bearer secret-for-")
        if token in expired:
            return httpx.Response(401, json={"code": "UNAUTHORIZED"})
        return httpx.Response(200, json={"id": str(uuid5(NAMESPACE_DNS, "test2"))})

    login_tool = browser_login.browser_login_tool(
        auth, PolicyConfig(allowed_hosts=("bank.test",)), traffic
    )
    handoff = auth_context_handoff_tool(auth, traffic)
    request_tool = http_tools(
        traffic, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
    )[0]
    for worker in ("worker-1", "worker-2"):
        traffic.bind_worker(worker, "planner-run")

    def login(worker: str, context_id: str):
        return login_tool.handler(
            {"url": ORIGIN + "/login", "context_id": context_id, "user_id": "test2",
             "password": "private-password"},
            ToolContext(worker, "login-" + context_id),
        )

    def publish(worker: str, context_id: str) -> None:
        call = "identity-" + context_id
        assert not request_tool.handler(
            {"url": ORIGIN + "/api/users/me", "auth_context_id": context_id},
            ToolContext(worker, call),
        ).is_error
        assert not handoff.handler(
            {"action": "publish", "origin": ORIGIN, "account_id": "test2",
             "auth_context_id": context_id, "transaction_id": call, "identity_field": "id"},
            ToolContext(worker, "publish-" + context_id),
        ).is_error

    def acquire(call: str):
        return handoff.handler(
            {"action": "acquire", "origin": ORIGIN, "account_id": "test2"},
            ToolContext("worker-2", call),
        )

    first = login("worker-1", "first")
    assert not first.is_error
    first_id = json.loads(first.content)["auth_context_id"]
    publish("worker-1", first_id)
    # While the context is verified a second login is refused and acquire is the way in.
    duplicate = login("worker-2", "duplicate")
    assert duplicate.is_error
    assert duplicate.content.startswith(
        "account context already exists; use auth_context_handoff with action='acquire'"
    )
    assert json.loads(acquire("active").content)["auth_context_id"] == first_id
    assert logins == ["first"]

    # The token expires on object calls (not identity checks, so nothing invalidates the
    # context) and the five minute lease runs out.
    expired.add("first")
    denied = request_tool.handler(
        {"url": ORIGIN + "/api/accounts", "auth_context_id": first_id},
        ToolContext("worker-2", "object-401"),
    )
    assert "HTTP/1.1 401 Unauthorized" in denied.content
    now = auth_module.time.monotonic()
    monkeypatch.setattr(auth_module.time, "monotonic", lambda: now + 301)
    stale = acquire("stale")
    # The context still exists and can be revalidated: acquire names that step, not a login.
    assert stale.is_error and stale.content == (
        "Account context lease expired; call auth_context_handoff with action='revalidate' "
        "(not browser_login)"
    )
    revalidate = handoff.handler(
        {"action": "revalidate", "origin": ORIGIN, "account_id": "test2"},
        ToolContext("worker-2", "revalidate"),
    )
    assert json.loads(revalidate.content)["auth_context_id"] == first_id
    # The identity GET of the expired token answers 401 and invalidates the context; only
    # then does acquire report no context, and a new login is the way back in.
    identity = request_tool.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": first_id},
        ToolContext("worker-2", "identity-revalidate"),
    )
    assert "HTTP/1.1 401 Unauthorized" in identity.content
    gone = acquire("gone")
    assert gone.is_error and gone.content == (
        "No verified account context is available: the account context was invalidated; "
        "browser_login may log the account in again"
    )

    again = login("worker-2", "second")
    assert not again.is_error, again.content
    second_id = json.loads(again.content)["auth_context_id"]
    assert second_id != first_id
    publish("worker-2", second_id)
    assert json.loads(acquire("fresh").content)["auth_context_id"] == second_id
    assert logins == ["first", "second"]
    assert "secret-for" not in again.content + stale.content + duplicate.content + gone.content


def test_handoff_explains_context_id_passed_as_account_id_and_trailing_slash_origin():
    auth = AuthContextStore()
    traffic = TransactionStore()
    traffic.bind_worker("worker-1", "parent-run")
    traffic.bind_worker("worker-2", "parent-run")
    handoff = auth_context_handoff_tool(auth, traffic)

    auth.begin_account_login("parent-run", ORIGIN, "test1")
    ctx_id = "parent-run-test1"
    auth.register(ctx_id, origin=ORIGIN, headers={"Authorization": "Bearer secret-tok"})
    auth.finish_account_login("parent-run", ORIGIN, "test1", ctx_id)

    # Worker mistakenly passes auth_context_id in account_id for acquire and revalidate
    for action in ("acquire", "revalidate"):
        wrong = handoff.handler(
            {"action": action, "origin": ORIGIN, "account_id": ctx_id},
            ToolContext("worker-2", f"wrong-{action}"),
        )
        assert wrong.is_error
        # BUG-15: fixed text only; the bound account's label is never echoed.
        assert wrong.content == CONTEXT_ID_AS_ACCOUNT_MESSAGE
        assert "test1" not in wrong.content.replace(ctx_id, "")
        assert "secret-tok" not in wrong.content

    # Worker passes trailing slash in origin
    slash = handoff.handler(
        {"action": "acquire", "origin": ORIGIN + "/", "account_id": "test1"},
        ToolContext("worker-2", "trailing-slash"),
    )
    assert slash.is_error
    assert "canonical" in slash.content
    assert ORIGIN in slash.content

    # Unknown account: the no-context refusal names the missing state, not the account
    unknown = handoff.handler(
        {"action": "acquire", "origin": ORIGIN, "account_id": "nonexistent"},
        ToolContext("worker-2", "unknown"),
    )
    assert unknown.is_error and unknown.content == (
        "No verified account context is available: no login or published context exists for "
        "this account_id on this origin; use the account label the planner listed or this tool "
        "returned, or log in with browser_login"
    )
    assert "nonexistent" not in unknown.content


def test_acquire_names_the_next_step_for_each_account_context_state(monkeypatch) -> None:
    """Run a6049572: an expired-lease acquire read as "not logged in" sent seven workers to a
    browser_login that refused them. Each refusal now names the step that can succeed."""
    auth, traffic = AuthContextStore(), TransactionStore()
    for worker in ("login-worker", "next-worker"):
        traffic.bind_worker(worker, "run")
    handoff = auth_context_handoff_tool(auth, traffic)
    principal = str(uuid5(NAMESPACE_DNS, "owner"))
    request_tool = http_tools(
        traffic, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"id": principal})),
    )[0]

    def call(action: str, call_id: str, account: str = "owner", **extra):
        return handoff.handler(
            {"action": action, "origin": ORIGIN, "account_id": account, **extra},
            ToolContext("next-worker", call_id),
        )

    def publish(worker: str, call_id: str) -> None:
        assert not request_tool.handler(
            {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner-ctx"},
            ToolContext(worker, call_id),
        ).is_error
        published = handoff.handler(
            {"action": "publish", "origin": ORIGIN, "account_id": "owner",
             "auth_context_id": "owner-ctx", "transaction_id": call_id, "identity_field": "id"},
            ToolContext(worker, "publish-" + call_id),
        )
        assert not published.is_error, published.content

    no_context = (
        "No verified account context is available: no login or published context exists for "
        "this account_id on this origin; use the account label the planner listed or this tool "
        "returned, or log in with browser_login"
    )
    invalidated = (
        "No verified account context is available: the account context was invalidated; "
        "browser_login may log the account in again"
    )
    awaiting = (
        "Account context is logged in but awaiting publication by its login worker; retry "
        "auth_context_handoff with action='acquire' shortly (not browser_login)"
    )
    lease_expired = (
        "Account context lease expired; call auth_context_handoff with action='revalidate' "
        "(not browser_login)"
    )
    # Never logged in: the no-context refusal names the missing state, and a login is allowed.
    assert call("acquire", "missing").content == no_context
    assert auth.account_context_state("run", ORIGIN, "owner") == "missing"

    # Logged in, not yet published: acquire says wait, and browser_login is refused alike.
    auth.begin_account_login("run", ORIGIN, "owner")
    auth.register("owner-ctx", origin=ORIGIN, headers={"Authorization": "Bearer secret"})
    auth.finish_account_login("run", ORIGIN, "owner", "owner-ctx", worker_run_id="login-worker")
    assert call("acquire", "unpublished").content == awaiting
    with pytest.raises(AuthContextError, match="action='acquire'"):
        auth.begin_account_login("run", ORIGIN, "owner")

    publish("login-worker", "identity-1")
    assert json.loads(call("acquire", "fresh").content)["auth_context_id"] == "owner-ctx"

    # The lease runs out. The context is not invalidated, so revalidate is the way back.
    now = auth_module.time.monotonic()
    monkeypatch.setattr(auth_module.time, "monotonic", lambda: now + 301)
    expired = call("acquire", "expired")
    assert expired.is_error and expired.content == lease_expired
    assert "secret" not in expired.content
    assert json.loads(call("revalidate", "revalidate").content)["auth_context_id"] == "owner-ctx"
    # While the revalidation is pending the same step is named again (revalidate is idempotent).
    assert call("acquire", "pending").content == lease_expired
    assert auth.account_context_state("run", ORIGIN, "owner") == "revalidation_pending"
    publish("next-worker", "identity-2")
    assert json.loads(call("acquire", "renewed").content)["auth_context_id"] == "owner-ctx"

    # Another account of the same run keeps the generic refusal.
    assert call("acquire", "other", account="someone-else").content == no_context

    # Invalidated: nothing is left to revalidate, so the no-context refusal says why (a login
    # may follow).
    auth.invalidate("owner-ctx")
    assert call("acquire", "invalidated").content == invalidated
    assert auth.account_context_state("run", ORIGIN, "owner") == "invalidated"
    auth.begin_account_login("run", ORIGIN, "owner")  # no longer refused


def test_abandoned_unpublished_login_is_no_wait_hint() -> None:
    """Past the publish grace nobody can acquire it and a login is allowed: say no context."""
    auth, traffic = AuthContextStore(), TransactionStore()
    traffic.bind_worker("next-worker", "run")
    handoff = auth_context_handoff_tool(auth, traffic)
    auth.begin_account_login("run", ORIGIN, "owner")
    auth.register("owner-ctx", origin=ORIGIN, headers={"Authorization": "Bearer secret"})
    auth.finish_account_login("run", ORIGIN, "owner", "owner-ctx")
    auth._get("owner-ctx").account_login_at -= 301
    assert auth.account_context_state("run", ORIGIN, "owner") == "unpublished_expired"
    refused = handoff.handler(
        {"action": "acquire", "origin": ORIGIN, "account_id": "owner"},
        ToolContext("next-worker", "abandoned"),
    )
    assert refused.content == (
        "No verified account context is available: the account's login was never published "
        "in time; browser_login may log it in again"
    )
    auth.begin_account_login("run", ORIGIN, "owner")


def test_acquire_reads_the_context_and_its_state_in_one_locked_step(monkeypatch) -> None:
    """Astra 6.2: acquire and the hint come from one read under the store lock, so a login or
    publication landing in between never yields a stale "no context"."""
    auth, traffic = AuthContextStore(), TransactionStore()
    traffic.bind_worker("next-worker", "run")
    handoff = auth_context_handoff_tool(auth, traffic)
    reads: list[bool] = []
    locked_state = auth._account_state_locked

    def spy(key, now):
        reads.append(auth._lock._is_owned())
        return locked_state(key, now)

    monkeypatch.setattr(auth, "_account_state_locked", spy)
    monkeypatch.setattr(auth, "account_context_state", lambda *a: pytest.fail("second read"))
    monkeypatch.setattr(auth, "acquire_account", lambda *a: pytest.fail("second read"))

    def acquire(call_id: str):
        return handoff.handler(
            {"action": "acquire", "origin": ORIGIN, "account_id": "owner"},
            ToolContext("next-worker", call_id),
        )

    assert acquire("missing").content == (
        "No verified account context is available: no login or published context exists for "
        "this account_id on this origin; use the account label the planner listed or this tool "
        "returned, or log in with browser_login"
    )
    # A login is reserved but its browser has not returned: no context is bound yet.
    auth.begin_account_login("run", ORIGIN, "owner")
    waiting = acquire("in-progress")
    assert waiting.is_error and "awaiting publication" in waiting.content
    assert "action='acquire'" in waiting.content
    auth.register("owner-ctx", origin=ORIGIN, headers={"Authorization": "Bearer secret"})
    auth.finish_account_login("run", ORIGIN, "owner", "owner-ctx")
    assert "awaiting publication" in acquire("unpublished").content
    assert reads == [True, True, True]


@pytest.mark.parametrize("failed_identity_gets,exhausted", [(2, False), (3, True)])
def test_lease_expired_hint_needs_identity_attempts_left(
    monkeypatch, failed_identity_gets, exhausted,
) -> None:
    """Astra 6.2: with the identity retry budget spent, revalidate cannot succeed, so acquire
    says no context (a new login is allowed) instead of recommending revalidate."""
    auth, traffic = AuthContextStore(), TransactionStore()
    for worker in ("login-worker", "next-worker"):
        traffic.bind_worker(worker, "run")
    handoff = auth_context_handoff_tool(auth, traffic)
    principal = str(uuid5(NAMESPACE_DNS, "owner"))
    healthy = {"up": True}
    request_tool = http_tools(
        traffic, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"id": principal})
            if healthy["up"] else httpx.Response(503, json={"code": "DOWN"})
        ),
    )[0]
    auth.begin_account_login("run", ORIGIN, "owner")
    auth.register("owner-ctx", origin=ORIGIN, headers={"Authorization": "Bearer secret"})
    auth.finish_account_login("run", ORIGIN, "owner", "owner-ctx", worker_run_id="login-worker")
    assert not request_tool.handler(
        {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner-ctx"},
        ToolContext("login-worker", "identity-1"),
    ).is_error
    assert not handoff.handler(
        {"action": "publish", "origin": ORIGIN, "account_id": "owner",
         "auth_context_id": "owner-ctx", "transaction_id": "identity-1", "identity_field": "id"},
        ToolContext("login-worker", "publish"),
    ).is_error
    now = auth_module.time.monotonic()
    monkeypatch.setattr(auth_module.time, "monotonic", lambda: now + 301)

    def acquire(call_id: str) -> str:
        return handoff.handler(
            {"action": "acquire", "origin": ORIGIN, "account_id": "owner"},
            ToolContext("next-worker", call_id),
        ).content

    assert not handoff.handler(
        {"action": "revalidate", "origin": ORIGIN, "account_id": "owner"},
        ToolContext("next-worker", "revalidate"),
    ).is_error
    healthy["up"] = False
    for attempt in range(failed_identity_gets):
        request_tool.handler(
            {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner-ctx"},
            ToolContext("next-worker", f"identity-fail-{attempt}"),
        )
    lease_expired = (
        "Account context lease expired; call auth_context_handoff with action='revalidate' "
        "(not browser_login)"
    )
    if exhausted:
        assert auth.account_context_state("run", ORIGIN, "owner") == "revalidation_exhausted"
        assert acquire("spent") == (
            "No verified account context is available: the identity check retry limit was "
            "reached; browser_login may log the account in again"
        )
        # The identity retry really is spent, and browser_login is the way that remains.
        with pytest.raises(AuthContextError, match="retry limit"):
            auth.inject("owner-ctx", ORIGIN + "/api/users/me", {}, identity_proof_id="x:y")
        auth.begin_account_login("run", ORIGIN, "owner")
    else:
        assert acquire("one-left") == lease_expired
        healthy["up"] = True
        assert not request_tool.handler(
            {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner-ctx"},
            ToolContext("next-worker", "identity-last"),
        ).is_error
        assert not handoff.handler(
            {"action": "publish", "origin": ORIGIN, "account_id": "owner",
             "auth_context_id": "owner-ctx", "transaction_id": "identity-last",
             "identity_field": "id"},
            ToolContext("next-worker", "publish-last"),
        ).is_error
        assert '"owner-ctx"' in acquire("renewed")



def test_revalidate_and_publish_refusals_name_the_reason_without_credentials() -> None:
    """BUG-15: revalidate and publish refusals name the account state or the failed check
    (unknown account, awaiting publication, non-JSON or non-UUID identity, foreign
    transaction, fresh lease, invalidated) instead of one generic string, and never echo the
    account reference, the token or the identity response."""
    auth, traffic = AuthContextStore(), TransactionStore()
    for worker in ("login-worker", "next-worker"):
        traffic.bind_worker(worker, "run")
    handoff = auth_context_handoff_tool(auth, traffic)
    principal = str(uuid5(NAMESPACE_DNS, "owner"))
    reply = {"response": httpx.Response(200, json={"id": principal})}
    request_tool = http_tools(
        traffic, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(lambda _request: reply["response"]),
    )[0]
    no_context = "No verified account context is available"
    awaiting = (
        "Account context is logged in but awaiting publication by its login worker; retry "
        "auth_context_handoff with action='acquire' shortly (not browser_login)"
    )
    outputs: list[str] = []

    def call(action: str, call_id: str, worker: str = "next-worker", **extra) -> str:
        output = handoff.handler(
            {"action": action, "origin": ORIGIN, "account_id": "owner", **extra},
            ToolContext(worker, call_id),
        )
        assert output.is_error, output.content
        outputs.append(output.content)
        return output.content

    def publish(call_id: str, transaction_id: str) -> str:
        return call(
            "publish", call_id, worker="login-worker", auth_context_id="owner-ctx",
            transaction_id=transaction_id, identity_field="id",
        )

    def identity_get(call_id: str, response: httpx.Response) -> None:
        reply["response"] = response
        request_tool.handler(
            {"url": ORIGIN + "/api/users/me", "auth_context_id": "owner-ctx"},
            ToolContext("login-worker", call_id),
        )

    unknown = "account-" + "0" * 32
    assert call("revalidate", "r-unknown", account_id=unknown) == (
        f"{no_context}: no login or published context exists for this account_id on this "
        "origin; use the account label the planner listed or this tool returned, or log in "
        "with browser_login"
    )
    auth.begin_account_login("run", ORIGIN, "owner")
    assert call("revalidate", "r-in-progress") == awaiting
    auth.register(
        "owner-ctx", origin=ORIGIN, headers={"Authorization": "Bearer handoff-token-SECRET"}
    )
    auth.finish_account_login("run", ORIGIN, "owner", "owner-ctx", worker_run_id="login-worker")
    assert call("revalidate", "r-unpublished") == awaiting

    assert publish("p-foreign", "not-a-call") == (
        f"{no_context}: identity transaction is not in this worker"
    )
    identity_get("identity-html", httpx.Response(200, text="<p>handoff-body-SECRET</p>"))
    assert publish("p-html", "identity-html") == f"{no_context}: identity response is not JSON"
    identity_get("identity-alias", httpx.Response(200, json={"id": "handoff-body-SECRET"}))
    assert publish("p-alias", "identity-alias") == f"{no_context}: identity principal mismatch"
    identity_get("identity-ok", httpx.Response(200, json={"id": principal}))
    published = handoff.handler(
        {"action": "publish", "origin": ORIGIN, "account_id": "owner",
         "auth_context_id": "owner-ctx", "transaction_id": "identity-ok", "identity_field": "id"},
        ToolContext("login-worker", "p-ok"),
    )
    assert not published.is_error, published.content
    # The identity transaction is single-use: the store's fixed reason is passed on.
    assert publish("p-reuse", "identity-ok") == f"{no_context}: identity transaction already used"

    assert call("revalidate", "r-fresh") == (
        "Account context lease is still fresh and needs no revalidation; call "
        "auth_context_handoff with action='acquire'"
    )
    assert json.loads(handoff.handler(
        {"action": "acquire", "origin": ORIGIN, "account_id": "owner"},
        ToolContext("next-worker", "acquire"),
    ).content)["auth_context_id"] == "owner-ctx"
    auth.invalidate("owner-ctx")
    assert call("revalidate", "r-invalidated") == (
        f"{no_context}: the account context was invalidated; browser_login may log the "
        "account in again"
    )
    for content in outputs:
        assert "SECRET" not in content and unknown not in content



# --------------------------------------------------------------------------- Iter42 ensure


def _iter42_twins():
    """Twin stores with a published login and an expired one, for byte comparisons."""
    from base_harness.tools.builtin.common.auth_handoff import HostGetSender

    def never(*_args, **_kwargs):
        raise AssertionError("the three original actions must not use the host sender")

    wired_sender = HostGetSender(send=never, authorize=never)
    kits = []
    for sender in (None, wired_sender):
        auth, traffic = AuthContextStore(), TransactionStore()
        traffic.bind_worker("worker", "run")
        get = http_tools(traffic, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"id": str(uuid5(NAMESPACE_DNS, "owner"))})
        ))[0]
        kits.append((auth, traffic, get, auth_context_handoff_tool(auth, traffic, sender=sender)))
    return kits


def test_iter42_original_actions_are_byte_identical_with_and_without_ensure(monkeypatch):
    now = auth_module.time.monotonic()
    clock = [now]
    monkeypatch.setattr(auth_module.time, "monotonic", lambda: clock[0])
    outputs: list[list[tuple[str, bool]]] = []
    for auth, _traffic, get, handoff in _iter42_twins():
        clock[0] = now
        seen: list[tuple[str, bool]] = []

        def call(arguments, call_id, handoff=handoff, seen=seen):
            result = handoff.handler(arguments, ToolContext("worker", call_id))
            seen.append((result.content, result.is_error))

        acquire = {"action": "acquire", "origin": ORIGIN, "account_id": "owner"}
        revalidate = {"action": "revalidate", "origin": ORIGIN, "account_id": "owner"}
        call(acquire, "a0")  # missing
        auth.begin_account_login("run", ORIGIN, "owner")
        auth.register("owner-ctx", origin=ORIGIN, headers={"Authorization": "Bearer secret"})
        auth.finish_account_login("run", ORIGIN, "owner", "owner-ctx", worker_run_id="worker")
        call(acquire, "a1")  # awaiting publication
        assert not get.handler({"url": ORIGIN + "/api/users/me", "auth_context_id": "owner-ctx"},
                               ToolContext("worker", "id1")).is_error
        publish = {"action": "publish", "origin": ORIGIN, "account_id": "owner",
                   "auth_context_id": "owner-ctx", "transaction_id": "id1",
                   "identity_field": "id"}
        call(publish, "p1")
        call(publish, "p1-again")  # proof already used
        call(acquire, "a2")
        call(revalidate, "r0")  # lease still fresh
        clock[0] = now + 301
        call(acquire, "a3")  # lease expired
        call(revalidate, "r1")
        call({"action": "acquire", "origin": ORIGIN + "/", "account_id": "owner"}, "bad")
        outputs.append(seen)
    assert outputs[0] == outputs[1]
    assert sum(error for _, error in outputs[0]) == 6  # the refusals are compared too


def test_iter42_wired_schema_differs_only_by_ensure_and_optional_account():
    (_, _, _, legacy), (_, _, _, wired) = _iter42_twins()
    old, new = dict(legacy.parameters), dict(wired.parameters)
    assert old["properties"]["action"] == {"enum": ["publish", "acquire", "revalidate"]}
    assert new["properties"]["action"] == {
        "enum": ["publish", "acquire", "revalidate", "ensure"]}
    assert old["required"] == ["action", "origin", "account_id"]
    assert new["required"] == ["action", "origin"]
    for key in ("properties", "required"):
        old.pop(key), new.pop(key)
    assert old == new
    assert {k: v for k, v in legacy.parameters["properties"].items() if k != "action"} == {
        k: v for k, v in wired.parameters["properties"].items() if k != "action"}
    assert wired.description.startswith(legacy.description)
    assert "action='ensure'" in wired.description and "ensure" not in legacy.description
    assert (legacy.self_authorizing, wired.self_authorizing) == (False, True)


def test_iter42_publish_and_ensure_share_one_validator():
    """publish refuses a non-UUID identity with the validator's fixed reason (unchanged)."""
    from base_harness.tools.builtin.common import auth_handoff

    auth, traffic = AuthContextStore(), TransactionStore()
    traffic.bind_worker("worker", "run")
    auth.begin_account_login("run", ORIGIN, "owner")
    auth.register("owner-ctx", origin=ORIGIN, headers={"Authorization": "Bearer secret"})
    auth.finish_account_login("run", ORIGIN, "owner", "owner-ctx", worker_run_id="worker")
    get = http_tools(traffic, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(
        lambda request: httpx.Response(200, json={"id": "owner"})))[0]
    assert not get.handler({"url": ORIGIN + "/api/users/me", "auth_context_id": "owner-ctx"},
                           ToolContext("worker", "id1")).is_error
    record = traffic.get("worker", "id1")
    with pytest.raises(ValueError, match="identity principal mismatch"):
        auth_handoff._verified_principal(
            record, auth=auth, origin=ORIGIN, context_id="owner-ctx", identity_field="id")
    result = auth_context_handoff_tool(auth, traffic).handler(
        {"action": "publish", "origin": ORIGIN, "account_id": "owner",
         "auth_context_id": "owner-ctx", "transaction_id": "id1", "identity_field": "id"},
        ToolContext("worker", "p1"))
    assert result.content == "No verified account context is available: identity principal mismatch"
