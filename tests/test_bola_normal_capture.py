"""Bounded browser normal-flow observations never promote an unsent POST."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Barrier, Thread
from types import SimpleNamespace

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.bola.normal_capture import (
    BrowserObservation,
    NormalFlowApproval,
    NormalFlowApprovalLedger,
    NormalRequestPreview,
    NormalRequestPreviewRegistry,
    _playwright_observe,
    browser_observe_normal_request_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

POLICY = PolicyConfig(allowed_hosts=("bank.test",))


def _args(method: str = "GET") -> dict[str, object]:
    return {
        "login_url": "https://bank.test/api/login",
        "page_url": "https://bank.test/login",
        "action_page_url": "https://bank.test/accounts",
        "expected_url": "https://bank.test/api/accounts/a-1",
        "expected_method": method,
        "user_id": "test-a",
        "password": "private-password",
        "user_selector": "#user",
        "password_selector": "#password",
        "submit_selector": "#submit",
        "action_selectors": ["#view"],
        "storage_key": "auth",
        "token_field": "token",
        "context_label": "owner",
        "account_id": "test-a",
        "approval_ref": "operator-1",
        "resource_urls": ["https://bank.test/static/app.js"],
    }


def _approval_ledger(
    *,
    worker: str = "worker",
    intent: str = "bola-1",
    ref: str = "operator-1",
    expires: datetime | None = None,
    missing: tuple[str, str] | None = None,
    target_method: str = "GET",
) -> NormalFlowApprovalLedger:
    ledger = NormalFlowApprovalLedger()
    requests = (
        ("POST", "https://bank.test/api/login"),
        ("GET", "https://bank.test/login"),
        ("GET", "https://bank.test/accounts"),
        ("GET", "https://bank.test/static/app.js"),
        (target_method, "https://bank.test/api/accounts/a-1"),
    )
    for method, url in requests:
        if (method, url) == missing:
            continue
        ledger.grant(
            NormalFlowApproval(
                "run-1",
                worker,
                intent,
                ref,
                "test-a",
                method,
                url,
                1,
                expires or datetime.now(UTC) + timedelta(minutes=5),
            )
        )
    return ledger


def _reviewed(ledger: NormalFlowApprovalLedger):
    return lambda **_: tuple(ledger._grants.values())


def _playwright_lease(
    manifest: dict[tuple[str, str], int],
    target_method: str = "GET",
):
    lease = _approval_ledger(target_method=target_method).reserve(
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
        approval_ref="operator-1",
        account_id="test-a",
        requests=manifest,
        preview_method=target_method,
        preview_url="https://bank.test/api/accounts/a-1",
        login_url="https://bank.test/api/login",
    )
    assert lease is not None
    return lease


def _observed(method: str = "GET", *, authorized: bool = True) -> BrowserObservation:
    return BrowserObservation(
        method=method,
        url="https://bank.test/api/accounts/a-1",
        headers=(
            ("Authorization", "Bearer private-token" if authorized else "Bearer other"),
            ("Accept", "application/json"),
        ),
        body=b'{"accountId":"a-1","nickname":"new"}' if method == "POST" else b"",
        status=None,
        response_headers=(),
        response_body=b"",
        response_truncated=False,
        sent=False,
        requests_seen=5,
        target_requests_seen=1,
        token="private-token",
    )


def _mock_success(observation: BrowserObservation):
    def run(*call: object) -> BrowserObservation:
        lease = call[-1]
        assert lease.consume("POST", "https://bank.test/api/login")
        assert lease.mark_preview()
        return observation

    return run


def test_normal_get_is_only_private_preview_and_no_public_secret():
    traffic, auth = TransactionStore(), AuthContextStore()
    previews = NormalRequestPreviewRegistry()
    ledger = _approval_ledger(worker="worker-1")
    tool = browser_observe_normal_request_tool(
        traffic,
        auth,
        POLICY,
        previews=previews,
        runner=_mock_success(_observed()),
        approval_ledger=ledger,
        operator_review_provider=_reviewed(ledger),
        run_id="run-1",
        worker_run_id="worker-1",
        intent_id="bola-1",
    )
    output = tool.handler(_args(), ToolContext("worker-1", "tx-get"))
    assert not output.is_error
    assert ledger.login_attempts("run-1", "test-a") == 1
    public = json.loads(output.content)
    assert public["source_kind"] == "browser_request_lead"
    assert public["source_eligible"] is False
    assert public["sent"] is False
    assert "private-token" not in output.content
    assert "private-password" not in output.content
    assert traffic.get("worker-1", "tx-get") is None
    preview = previews.get("worker-1", "tx-get")
    assert preview is not None and preview.method == "GET"
    assert preview.request_sha256 == public["request_sha256"]
    assert preview.auth_snapshot_id == auth.snapshot_id(
        "worker-1-owner", "https://bank.test/api/accounts/a-1"
    )


def test_normal_get_wrong_auth_or_claimed_sent_response_never_registers_lead():
    for observation in (
        _observed(authorized=False),
        replace(_observed(), sent=True, status=200, response_body=b"forged"),
    ):
        traffic, auth = TransactionStore(), AuthContextStore()
        ledger = _approval_ledger()
        tool = browser_observe_normal_request_tool(
            traffic,
            auth,
            POLICY,
            runner=_mock_success(observation),
            approval_ledger=ledger,
            operator_review_provider=_reviewed(ledger),
            run_id="run-1",
            worker_run_id="worker",
            intent_id="bola-1",
        )
        output = tool.handler(_args(), ToolContext("worker", "tx"))
        assert output.is_error
        assert traffic.get("worker", "tx") is None
        assert not auth.exists("worker-owner")


def test_post_is_aborted_and_only_private_preview_is_retained():
    traffic, auth, previews = TransactionStore(), AuthContextStore(), NormalRequestPreviewRegistry()
    ledger = _approval_ledger(target_method="POST")
    tool = browser_observe_normal_request_tool(
        traffic,
        auth,
        POLICY,
        previews=previews,
        runner=_mock_success(_observed("POST")),
        approval_ledger=ledger,
        operator_review_provider=_reviewed(ledger),
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
    )
    output = tool.handler(_args("POST"), ToolContext("worker", "tx-post"))
    assert not output.is_error
    assert json.loads(output.content)["sent"] is False
    assert json.loads(output.content)["source_eligible"] is False
    assert traffic.get("worker", "tx-post") is None
    preview = previews.get("worker", "tx-post")
    assert preview is not None
    assert preview.raw_body == b'{"accountId":"a-1","nickname":"new"}'
    assert previews.get("other-worker", "tx-post") is None


def test_missing_exact_approval_or_scope_rejects_before_browser_runner():
    called = []
    ledger = _approval_ledger(missing=("GET", "https://bank.test/accounts"))
    tool = browser_observe_normal_request_tool(
        TransactionStore(),
        AuthContextStore(),
        POLICY,
        runner=lambda *_: called.append(True) or _observed(),
        approval_ledger=ledger,
        operator_review_provider=_reviewed(ledger),
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
    )
    assert tool.handler(_args(), ToolContext("worker", "tx")).is_error
    assert called == []
    scoped = _args()
    scoped["expected_url"] = "https://other.test/api/accounts/a-1"
    assert tool.handler(scoped, ToolContext("worker", "tx2")).is_error
    collision = _args()
    collision["expected_url"] = collision["action_page_url"]
    assert tool.handler(collision, ToolContext("worker", "tx3")).is_error
    assert called == []
    assert ledger.login_attempts("run-1", "test-a") == 0


def test_browser_start_failure_releases_all_unsent_grants():
    ledger = _approval_ledger()

    def fail_before_send(*_: object) -> BrowserObservation:
        raise RuntimeError("browser startup failed")

    tool = browser_observe_normal_request_tool(
        TransactionStore(),
        AuthContextStore(),
        POLICY,
        approval_ledger=ledger,
        operator_review_provider=_reviewed(ledger),
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
        runner=fail_before_send,
    )
    assert tool.handler(_args(), ToolContext("worker", "first")).is_error
    assert ledger.login_attempts("run-1", "test-a") == 0
    assert (
        ledger.used(
            NormalFlowApproval(
                "run-1",
                "worker",
                "bola-1",
                "operator-1",
                "test-a",
                "GET",
                "https://bank.test/login",
                1,
                datetime.now(UTC) + timedelta(minutes=5),
            )
        )
        == 0
    )
    # The same exact grants can be leased again after the failed startup.
    assert tool.handler(_args(), ToolContext("worker", "second")).is_error
    assert ledger.login_attempts("run-1", "test-a") == 0


def test_operator_review_missing_or_wrong_scope_ref_extra_get_denies_before_browser():
    called = []
    base = tuple(_approval_ledger()._grants.values())
    cases = (
        None,
        tuple(replace(item, intent_id="other") for item in base),
        tuple(replace(item, approval_ref="other") for item in base),
        tuple(replace(item, worker_run_id="other") for item in base),
        (*base, replace(base[0], method="GET", url="https://bank.test/extra")),
        tuple(replace(item, max_calls=2) for item in base),
        tuple(replace(item, expires_at=datetime.now(UTC) - timedelta(seconds=1)) for item in base),
    )
    for index, returned in enumerate(cases):
        ledger = NormalFlowApprovalLedger()
        tool = browser_observe_normal_request_tool(
            TransactionStore(),
            AuthContextStore(),
            POLICY,
            approval_ledger=ledger,
            run_id="run-1",
            worker_run_id="worker",
            intent_id="bola-1",
            operator_review_provider=(
                None if returned is None else lambda grants=returned, **_: grants
            ),
            runner=lambda *_: called.append(True) or _observed(),
        )
        output = tool.handler(_args(), ToolContext("worker", f"denied-{index}"))
        assert output.is_error
        assert ledger.login_attempts("run-1", "test-a") == 0
        assert ledger._grants == {}
    assert called == []


def test_operator_review_exact_manifest_registers_once_and_duplicate_denies():
    ledger = NormalFlowApprovalLedger()
    source = _approval_ledger()
    grants = tuple(source._grants.values())
    reviewed = []
    tool = browser_observe_normal_request_tool(
        TransactionStore(),
        AuthContextStore(),
        POLICY,
        approval_ledger=ledger,
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
        operator_review_provider=lambda **kwargs: reviewed.append(kwargs) or grants,
        runner=_mock_success(_observed()),
    )
    first = tool.handler(_args(), ToolContext("worker", "first"))
    assert not first.is_error
    assert reviewed[0]["allowed_requests"] == {
        ("POST", "https://bank.test/api/login"): 1,
        ("GET", "https://bank.test/login"): 1,
        ("GET", "https://bank.test/accounts"): 1,
        ("GET", "https://bank.test/static/app.js"): 1,
    }
    assert ledger.login_attempts("run-1", "test-a") == 1
    second = tool.handler(_args(), ToolContext("worker", "second"))
    assert second.is_error
    assert ledger.login_attempts("run-1", "test-a") == 1


def test_concurrent_operator_review_only_one_browser_attempt():
    ledger = NormalFlowApprovalLedger()
    grants = tuple(_approval_ledger()._grants.values())
    barrier = Barrier(2)
    browser_calls = []

    def review(**_: object):
        barrier.wait(timeout=5)
        return grants

    def observe(*call: object) -> BrowserObservation:
        browser_calls.append(True)
        return _mock_success(_observed())(*call)

    tool = browser_observe_normal_request_tool(
        TransactionStore(),
        AuthContextStore(),
        POLICY,
        approval_ledger=ledger,
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
        operator_review_provider=review,
        runner=observe,
    )
    results = []
    threads = [
        Thread(
            target=lambda index=index: results.append(
                tool.handler(
                    {**_args(), "context_label": f"owner-{index}"},
                    ToolContext("worker", f"concurrent-{index}"),
                )
            )
        )
        for index in range(2)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results) == 2
    assert sum(not result.is_error for result in results) == 1
    assert len(browser_calls) == 1
    assert ledger.login_attempts("run-1", "test-a") == 1


def test_approval_binding_expiry_ref_and_call_budget_fail_closed():
    request = {
        ("POST", "https://bank.test/api/login"): 1,
        ("GET", "https://bank.test/login"): 1,
        ("GET", "https://bank.test/accounts"): 1,
        ("GET", "https://bank.test/static/app.js"): 1,
    }
    target = "https://bank.test/api/accounts/a-1"
    kwargs = dict(
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
        approval_ref="operator-1",
        account_id="test-a",
        requests=request,
        preview_method="GET",
        preview_url=target,
        login_url="https://bank.test/api/login",
    )
    expired = _approval_ledger(expires=datetime.now(UTC) - timedelta(seconds=1))
    assert not expired.reserve(**kwargs)
    assert expired.login_attempts("run-1", "test-a") == 0
    ledger = _approval_ledger()
    assert not ledger.reserve(**{**kwargs, "intent_id": "other"})
    assert not ledger.reserve(**{**kwargs, "approval_ref": "other"})
    assert not ledger.reserve(**{**kwargs, "run_id": "other"})
    assert not ledger.reserve(**{**kwargs, "worker_run_id": "other"})
    assert not ledger.reserve(**{**kwargs, "account_id": "other"})
    assert ledger.login_attempts("run-1", "test-a") == 0
    lease = ledger.reserve(**kwargs)
    assert lease is not None
    assert not ledger.reserve(**kwargs)
    assert ledger.login_attempts("run-1", "test-a") == 0
    assert lease.consume("POST", "https://bank.test/api/login")
    assert ledger.login_attempts("run-1", "test-a") == 1
    assert lease.mark_preview()
    lease.close()


def test_concurrent_duplicate_reservation_only_one_wins():
    ledger = _approval_ledger()
    kwargs = dict(
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
        approval_ref="operator-1",
        account_id="test-a",
        requests={
            ("POST", "https://bank.test/api/login"): 1,
            ("GET", "https://bank.test/login"): 1,
            ("GET", "https://bank.test/accounts"): 1,
            ("GET", "https://bank.test/static/app.js"): 1,
        },
        preview_method="GET",
        preview_url="https://bank.test/api/accounts/a-1",
        login_url="https://bank.test/api/login",
    )
    results: list[object] = []
    threads = [Thread(target=lambda: results.append(ledger.reserve(**kwargs))) for _ in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    winners = [lease for lease in results if lease is not None]
    assert len(winners) == 1
    assert ledger.login_attempts("run-1", "test-a") == 0
    winners[0].close()


def test_default_deny_and_login_retry_limit():
    calls = []
    args = _args()
    no_ledger = browser_observe_normal_request_tool(
        TransactionStore(),
        AuthContextStore(),
        POLICY,
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
        runner=lambda *_: calls.append(True) or _observed(),
    )
    assert no_ledger.handler(args, ToolContext("worker", "tx")).is_error
    assert calls == []

    ledger = NormalFlowApprovalLedger(login_attempt_limit=1)
    requests = {
        ("POST", "https://bank.test/api/login"): 2,
        ("GET", "https://bank.test/login"): 2,
        ("GET", "https://bank.test/accounts"): 2,
    }
    target = "https://bank.test/api/accounts/a-1"
    for (method, url), count in (*requests.items(), (("GET", target), 2)):
        ledger.grant(
            NormalFlowApproval(
                "run-1",
                "worker",
                "bola-1",
                "operator-1",
                "test-a",
                method,
                url,
                count,
                datetime.now(UTC) + timedelta(minutes=5),
            )
        )
    request_counts = {key: 1 for key in requests}
    kwargs = dict(
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
        approval_ref="operator-1",
        account_id="test-a",
        requests=request_counts,
        preview_method="GET",
        preview_url=target,
        login_url="https://bank.test/api/login",
    )
    lease = ledger.reserve(**kwargs)
    assert lease is not None
    assert lease.consume("POST", "https://bank.test/api/login")
    lease.close()
    assert not ledger.reserve(**kwargs)
    assert ledger.login_attempts("run-1", "test-a") == 1


def test_preview_expiry_and_worker_binding():
    previews = NormalRequestPreviewRegistry()
    previews.put(
        NormalRequestPreview(
            "p",
            "worker",
            "context",
            "snapshot",
            "POST",
            "https://bank.test/api/a",
            "abc",
            datetime.now(UTC) - timedelta(seconds=1),
            (("Authorization", "Bearer token"),),
            b"body",
        )
    )
    assert previews.get("worker", "p") is None


def test_failed_preview_after_context_registration_invalidates_auth():
    class _FailingPreviews(NormalRequestPreviewRegistry):
        def put(self, preview: NormalRequestPreview) -> None:
            raise ValueError("forced private store failure")

    auth = AuthContextStore()
    ledger = _approval_ledger()
    tool = browser_observe_normal_request_tool(
        TransactionStore(),
        auth,
        POLICY,
        previews=_FailingPreviews(),
        runner=_mock_success(_observed()),
        approval_ledger=ledger,
        operator_review_provider=_reviewed(ledger),
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
    )
    assert tool.handler(_args(), ToolContext("worker", "tx")).is_error
    with pytest.raises(AuthContextError):
        auth.inject("worker-owner", "https://bank.test/api/accounts/a-1", {})


class _FakeResponse:
    def __init__(self, method: str, url: str, status: int, request: object) -> None:
        self.url, self.status, self.request = url, status, request
        self.headers = {"content-type": "application/json"}

    def body(self) -> bytes:
        return b'{"accountId":"a-1"}'


class _FakeRoute:
    def __init__(self, request: object) -> None:
        self.request = request
        self.aborted = False
        self.continued = False

    def abort(self) -> None:
        self.aborted = True

    def continue_(self) -> None:
        self.continued = True


class _FakePending:
    def __init__(self, page: _FakePage, predicate: object, kind: str) -> None:
        self.page = page
        self.predicate = predicate
        self.kind = kind
        self.value = None

    def __enter__(self) -> _FakePending:
        self.page.pending = self
        return self

    def __exit__(self, exc_type: object, *_: object) -> None:
        self.page.pending = None
        if exc_type is None:
            assert self.value is not None


class _FakeElement:
    def __init__(self, page: _FakePage, selector: str) -> None:
        self.page, self.selector = page, selector

    def evaluate(self, *_: object) -> bool:
        return True

    def is_visible(self) -> bool:
        return True

    def is_enabled(self) -> bool:
        return True

    def click(self, **_: object) -> None:
        _FakeLocator(self.page, self.selector).click()


class _FakeLocator:
    def __init__(self, page: _FakePage, selector: str) -> None:
        self.page, self.selector = page, selector

    def count(self) -> int:
        return 1

    def is_visible(self) -> bool:
        return True

    def is_enabled(self) -> bool:
        return self.selector != "#save" or bool(self.page.filled.get("#nickname"))

    def fill(self, value: str, **__: object) -> None:
        self.page.filled[self.selector] = value

    def element_handles(self) -> list[_FakeElement]:
        return [_FakeElement(self.page, self.selector)]

    def click(self, **_: object) -> None:
        if self.selector == "#submit":
            method, url = "POST", "https://bank.test/api/login"
        elif self.selector in {"#view", "#save"}:
            method, url = self.page.context.target_method, "https://bank.test/api/accounts/a-1"
            background = _FakeRoute(
                SimpleNamespace(
                    method="GET",
                    url="https://bank.test/api/unexpected",
                    headers={},
                    post_data_buffer=b"",
                )
            )
            self.page.context.route_handler(background)
            self.page.context.unexpected_aborted = background.aborted
        else:
            return
        req = SimpleNamespace(
            method=method,
            url=url,
            headers={"Authorization": "Bearer private-token"},
            post_data_buffer=(
                object()
                if self.selector == "#view" and self.page.context.target_malformed
                else json.dumps({"nickname": self.page.filled["#nickname"]}).encode()
                if self.selector == "#save"
                else b'{"nickname":"new"}'
                if self.selector == "#view"
                else b""
            ),
        )
        route = _FakeRoute(req)
        if self.selector in {"#view", "#save"}:
            self.page.context.target_route = route
        self.page.context.route_handler(route)
        if (
            self.page.pending is not None
            and self.page.pending.kind == "request"
            and self.page.pending.predicate(req)
        ):
            self.page.pending.value = req
        if not route.aborted:
            response = _FakeResponse(method, url, 200, req)
            if (
                self.page.pending is not None
                and self.page.pending.kind == "response"
                and self.page.pending.predicate(response)
            ):
                self.page.pending.value = response


class _FakePage:
    def __init__(self, context: _FakeContext) -> None:
        self.context = context
        self.url = ""
        self.pending = None
        self.filled: dict[str, str] = {}

    def goto(self, url: str, **_: object) -> None:
        background = _FakeRoute(
            SimpleNamespace(
                method="GET",
                url="https://bank.test/api/background",
                headers={},
                post_data_buffer=b"",
            )
        )
        self.context.route_handler(background)
        self.context.unexpected_early_aborted = background.aborted
        route = _FakeRoute(
            SimpleNamespace(
                method="GET",
                url=url,
                headers={},
                post_data_buffer=b"",
            )
        )
        self.context.route_handler(route)
        if route.aborted:
            raise RuntimeError("navigation request denied")
        self.url = url

    def locator(self, selector: str) -> _FakeLocator:
        return _FakeLocator(self, selector)

    def evaluate(self, script: str, *_: object) -> object:
        if "explicit_present" in script:
            return {"explicit_present": True, "explicit_valid": True, "candidates": []}
        if "sessionStorage.length" in script:
            return {}
        return "private-token"

    def wait_for_function(self, *_: object, **__: object) -> None:
        pass

    def expect_response(self, predicate: object, **_: object) -> _FakePending:
        return _FakePending(self, predicate, "response")

    def expect_request(self, predicate: object, **_: object) -> _FakePending:
        return _FakePending(self, predicate, "request")


class _FakeContext:
    def __init__(self, target_method: str = "GET", *, target_malformed: bool = False) -> None:
        self.route_handler = None
        self.target_method = target_method
        self.target_malformed = target_malformed
        self.target_route = None
        self.unexpected_aborted = False
        self.unexpected_early_aborted = False

    def route(self, _pattern: str, handler: object) -> None:
        self.route_handler = handler

    def route_web_socket(self, *_: object) -> None:
        pass

    def new_page(self) -> _FakePage:
        return _FakePage(self)


class _FakeBrowser:
    def __init__(self, target_method: str = "GET", *, target_malformed: bool = False) -> None:
        self.context = _FakeContext(target_method, target_malformed=target_malformed)
        self.closed = False

    def new_context(self, **_: object) -> _FakeContext:
        return self.context

    def close(self) -> None:
        self.closed = True


def test_playwright_normal_get_uses_same_context_and_one_target(monkeypatch):
    browser = _FakeBrowser()
    playwright = SimpleNamespace(
        chromium=SimpleNamespace(
            launch=lambda **_: browser,
            executable_path="/tmp/chromium",
        )
    )

    class _Sync:
        def __enter__(self) -> object:
            return playwright

        def __exit__(self, *_: object) -> None:
            pass

    monkeypatch.setitem(
        sys.modules,
        "playwright.sync_api",
        SimpleNamespace(
            sync_playwright=lambda: _Sync(),
        ),
    )
    manifest = {
        ("POST", "https://bank.test/api/login"): 1,
        ("GET", "https://bank.test/login"): 1,
        ("GET", "https://bank.test/accounts"): 1,
        ("GET", "https://bank.test/static/app.js"): 1,
    }
    lease = _playwright_lease(manifest)
    result = _playwright_observe(_args(), POLICY, 30, manifest, lease)
    lease.close()
    assert not result.sent and result.status is None
    assert result.target_requests_seen == 1
    assert result.headers == (("Authorization", "Bearer private-token"),)
    assert browser.context.unexpected_aborted
    assert browser.context.unexpected_early_aborted
    assert browser.closed


def test_playwright_post_preview_aborts_target_before_send(monkeypatch):
    browser = _FakeBrowser("POST")
    playwright = SimpleNamespace(
        chromium=SimpleNamespace(
            launch=lambda **_: browser,
            executable_path="/tmp/chromium",
        )
    )

    class _Sync:
        def __enter__(self) -> object:
            return playwright

        def __exit__(self, *_: object) -> None:
            pass

    monkeypatch.setitem(
        sys.modules, "playwright.sync_api", SimpleNamespace(sync_playwright=lambda: _Sync())
    )
    manifest = {
        ("POST", "https://bank.test/api/login"): 1,
        ("GET", "https://bank.test/login"): 1,
        ("GET", "https://bank.test/accounts"): 1,
        ("GET", "https://bank.test/static/app.js"): 1,
    }
    lease = _playwright_lease(manifest, "POST")
    result = _playwright_observe(_args("POST"), POLICY, 30, manifest, lease)
    lease.close()
    assert not result.sent
    assert result.status is None
    assert result.body == b'{"nickname":"new"}'
    assert result.target_requests_seen == 1
    assert browser.closed


def test_playwright_alias_save_requires_reviewed_fill_and_aborts_post(monkeypatch):
    browser = _FakeBrowser("POST")
    playwright = SimpleNamespace(
        chromium=SimpleNamespace(
            launch=lambda **_: browser,
            executable_path="/tmp/chromium",
        )
    )

    class _Sync:
        def __enter__(self) -> object:
            return playwright

        def __exit__(self, *_: object) -> None:
            pass

    monkeypatch.setitem(
        sys.modules, "playwright.sync_api", SimpleNamespace(sync_playwright=lambda: _Sync())
    )
    manifest = {
        ("POST", "https://bank.test/api/login"): 1,
        ("GET", "https://bank.test/login"): 1,
        ("GET", "https://bank.test/accounts"): 1,
        ("GET", "https://bank.test/static/app.js"): 1,
    }
    args = _args("POST")
    args["action_selectors"] = ["#edit", "#save"]
    lease = _playwright_lease(manifest, "POST")
    with pytest.raises(ValueError, match="final action selector"):
        _playwright_observe(args, POLICY, 30, manifest, lease)
    assert browser.context.target_route is None

    browser = _FakeBrowser("POST")
    playwright.chromium.launch = lambda **_: browser
    args["action_fills"] = [{"selector": "#nickname", "value": "reviewed-alias"}]
    lease = _playwright_lease(manifest, "POST")
    result = _playwright_observe(args, POLICY, 30, manifest, lease)
    lease.close()
    assert result.body == b'{"nickname": "reviewed-alias"}'
    assert result.target_requests_seen == 1
    assert browser.context.target_route.aborted
    assert not browser.context.target_route.continued


def test_playwright_malformed_target_bytes_still_abort_before_upstream(monkeypatch):
    browser = _FakeBrowser("POST", target_malformed=True)
    playwright = SimpleNamespace(
        chromium=SimpleNamespace(launch=lambda **_: browser, executable_path="/tmp/chromium")
    )

    class _Sync:
        def __enter__(self) -> object:
            return playwright

        def __exit__(self, *_: object) -> None:
            pass

    monkeypatch.setitem(
        sys.modules, "playwright.sync_api", SimpleNamespace(sync_playwright=lambda: _Sync())
    )
    manifest = {
        ("POST", "https://bank.test/api/login"): 1,
        ("GET", "https://bank.test/login"): 1,
        ("GET", "https://bank.test/accounts"): 1,
    }
    with pytest.raises(ValueError, match="request body bytes"):
        lease = _playwright_lease(manifest, "POST")
        try:
            _playwright_observe(_args("POST"), POLICY, 30, manifest, lease)
        finally:
            lease.close()
    assert browser.context.target_route is not None
    assert browser.context.target_route.aborted
    assert not browser.context.target_route.continued
    assert browser.closed


def test_selector_failure_spends_page_get_but_not_login_post(monkeypatch):
    browser = _FakeBrowser()
    playwright = SimpleNamespace(
        chromium=SimpleNamespace(launch=lambda **_: browser, executable_path="/tmp/chromium")
    )

    class _Sync:
        def __enter__(self) -> object:
            return playwright

        def __exit__(self, *_: object) -> None:
            pass

    monkeypatch.setitem(
        sys.modules, "playwright.sync_api", SimpleNamespace(sync_playwright=lambda: _Sync())
    )
    original_locator = _FakePage.locator

    def fail_user_selector(page: _FakePage, selector: str):
        if selector == "#user":
            raise ValueError("selector missing")
        return original_locator(page, selector)

    monkeypatch.setattr(_FakePage, "locator", fail_user_selector)
    manifest = {
        ("POST", "https://bank.test/api/login"): 1,
        ("GET", "https://bank.test/login"): 1,
        ("GET", "https://bank.test/accounts"): 1,
        ("GET", "https://bank.test/static/app.js"): 1,
    }
    ledger = _approval_ledger()
    lease = ledger.reserve(
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
        approval_ref="operator-1",
        account_id="test-a",
        requests=manifest,
        preview_method="GET",
        preview_url="https://bank.test/api/accounts/a-1",
        login_url="https://bank.test/api/login",
    )
    assert lease is not None
    with pytest.raises(ValueError, match="selector missing"):
        _playwright_observe(_args(), POLICY, 30, manifest, lease)
    assert browser.closed
    assert ledger.login_attempts("run-1", "test-a") == 0
    assert (
        ledger.used(
            NormalFlowApproval(
                "run-1",
                "worker",
                "bola-1",
                "operator-1",
                "test-a",
                "GET",
                "https://bank.test/login",
                1,
                datetime.now(UTC) + timedelta(minutes=5),
            )
        )
        == 1
    )


def test_playwright_denies_unapproved_page_get_before_login(monkeypatch):
    browser = _FakeBrowser()
    playwright = SimpleNamespace(
        chromium=SimpleNamespace(
            launch=lambda **_: browser,
            executable_path="/tmp/chromium",
        )
    )

    class _Sync:
        def __enter__(self) -> object:
            return playwright

        def __exit__(self, *_: object) -> None:
            pass

    monkeypatch.setitem(
        sys.modules, "playwright.sync_api", SimpleNamespace(sync_playwright=lambda: _Sync())
    )
    manifest = {("POST", "https://bank.test/api/login"): 1}
    try:
        lease = _playwright_lease(manifest)
        try:
            _playwright_observe(_args(), POLICY, 30, manifest, lease)
        finally:
            lease.close()
    except RuntimeError as exc:
        assert str(exc) == "navigation request denied"
    else:
        raise AssertionError("unapproved page GET must be denied")
    assert browser.closed


def _bola_cred_refs():
    from base_harness.config import CredentialReference

    return {
        "test_a": CredentialReference(
            "test_a", "test-a", "RefSecret!1234", "https://bank.test"
        ),
    }


def test_bola_normal_capture_credential_ref_schema_resolution_and_args_unmutated():
    refs = _bola_cred_refs()
    baseline = browser_observe_normal_request_tool(
        TransactionStore(), AuthContextStore(), POLICY
    )
    assert "credential_id" not in baseline.parameters["properties"]
    assert "password" in baseline.parameters["required"]

    auth = AuthContextStore()
    ledger = _approval_ledger()
    called = []
    def record_runner(r_args, policy, timeout_s, allowed, lease):
        called.append(dict(r_args))
        return _mock_success(_observed())(r_args, policy, timeout_s, allowed, lease)

    tool = browser_observe_normal_request_tool(
        TransactionStore(),
        auth,
        POLICY,
        runner=record_runner,
        approval_ledger=ledger,
        operator_review_provider=_reviewed(ledger),
        run_id="run-1",
        worker_run_id="worker",
        intent_id="bola-1",
        login_credentials=refs,
    )
    assert tool.parameters["properties"]["credential_id"]["enum"] == ["test_a"]
    assert "password" not in tool.parameters["required"]
    assert "user_id" not in tool.parameters["required"]

    # Reject mismatched user_id / origin / unknown credential_id before runner or account lock
    ref_args = _args()
    ref_args.pop("password")
    ref_args.pop("user_id")
    ref_args["credential_id"] = "test_a"

    assert tool.handler({**ref_args, "user_id": "other"}, ToolContext("worker", "tx0")).is_error
    assert tool.handler(
        {**ref_args, "credential_id": "unknown"}, ToolContext("worker", "tx1")
    ).is_error
    assert called == []

    snapshot = dict(ref_args)
    out = tool.handler(ref_args, ToolContext("worker", "tx2"))
    assert not out.is_error, out.content
    assert ref_args == snapshot
    assert "password" not in ref_args
    assert called[0]["user_id"] == "test-a"
    assert called[0]["password"] == "RefSecret!1234"
    assert "RefSecret!1234" not in out.content


def test_bola_normal_capture_credential_ref_enforces_password_type_and_b3(monkeypatch):
    refs = _bola_cred_refs()
    browser = _FakeBrowser()
    playwright = SimpleNamespace(
        chromium=SimpleNamespace(
            launch=lambda **_: browser,
            executable_path="/tmp/chromium",
        )
    )

    class _Sync:
        def __enter__(self) -> object:
            return playwright

        def __exit__(self, *_: object) -> None:
            pass

    monkeypatch.setitem(
        sys.modules, "playwright.sync_api", SimpleNamespace(sync_playwright=lambda: _Sync())
    )
    # 1) Non-password input rejected on reference path
    orig_eval = _FakeElement.evaluate
    monkeypatch.setattr(
        _FakeElement,
        "evaluate",
        lambda self, script, *a: False if "el.type" in str(script) else orig_eval(self, script, *a),
    )
    manifest = {
        ("POST", "https://bank.test/api/login"): 1,
        ("GET", "https://bank.test/login"): 1,
        ("GET", "https://bank.test/accounts"): 1,
        ("GET", "https://bank.test/static/app.js"): 1,
    }
    lease = _playwright_lease(manifest)
    try:
        from base_harness.tools.builtin.common.browser_login import BrowserLoginError

        with pytest.raises(BrowserLoginError, match="참조 경로는 input\\[type=password\\] 만 허용"):
            _playwright_observe(
                _args(),
                POLICY,
                30,
                manifest,
                lease,
                user_id="test-a",
                password=refs["test_a"].password,
                used_reference=True,
            )
    finally:
        lease.close()
