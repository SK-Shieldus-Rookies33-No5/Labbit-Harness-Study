"""인증 문맥과 객체 소유 목록은 등록된 컨텍스트에만 기록한다."""

from uuid import NAMESPACE_DNS, uuid5

import pytest
from test_browser_login import POLICY, _cred_refs, _install_fake_playwright, _ref_args

from base_harness.tools import auth as auth_module
from base_harness.tools.auth import (
    DEFAULT_ACCOUNT_LOGINS,
    MAX_ACCOUNT_LOGINS,
    AuthContextError,
    AuthContextStore,
    account_login_budget,
    canonical_http_origin,
    validate_php_session_value,
)
from base_harness.tools.builtin.common import browser_login
from base_harness.types import ToolContext


def test_operator_php_session_value_and_origin_normalization():
    assert validate_php_session_value("abcDEF012345") == "abcDEF012345"
    assert canonical_http_origin("https://EXAMPLE.test:443/a?q=1") == "https://example.test"
    for rejected in ("", "short", "abc; Path=/", "PHPSESSID=abcDEF012345", "a\n12345678"):
        with pytest.raises(AuthContextError, match="Invalid PHPSESSID value") as exc:
            validate_php_session_value(rejected)
        if rejected:
            assert rejected not in str(exc.value)


def test_register_and_declare_owned_objects():
    store = AuthContextStore()
    store.register(
        "owner",
        origin="https://example.test",
        headers={"Authorization": "Bearer example"},
        principal_id="owner",
    )
    assert store.object_access("owner", "42") == "unknown"
    store.declare_owned_objects("owner", {"42"})
    assert store.object_access("owner", "42") == "owner"
    assert store.object_access("owner", "99") == "unknown"
    with pytest.raises(AuthContextError):
        store.declare_owned_objects("missing", {"42"})


def test_inject_rejects_cross_origin_and_secret_override():
    store = AuthContextStore()
    store.register(
        "owner", origin="https://example.test", headers={"Authorization": "Bearer example"}
    )
    with pytest.raises(AuthContextError):
        store.inject("owner", "https://other.test", {})
    with pytest.raises(AuthContextError):
        store.inject("owner", "https://example.test", {"Authorization": "other"})


def test_invalidated_generic_bearer_context_cannot_inject_or_snapshot():
    store = AuthContextStore()
    store.register(
        "browser-observed",
        origin="https://example.test",
        headers={"Authorization": "Bearer private-token"},
    )
    assert (
        store.inject("browser-observed", "https://example.test/api/items", {})["Authorization"]
        == "Bearer private-token"
    )
    assert store.snapshot_id("browser-observed", "https://example.test/api/items")
    store.invalidate("browser-observed")
    with pytest.raises(AuthContextError, match="invalidated"):
        store.inject("browser-observed", "https://example.test/api/items", {})
    with pytest.raises(AuthContextError, match="invalidated"):
        store.snapshot_id("browser-observed", "https://example.test/api/items")


def test_concurrent_declarations_preserve_union():
    from concurrent.futures import ThreadPoolExecutor

    store = AuthContextStore()
    store.register("owner", origin="https://example.test")
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda i: store.declare_owned_objects("owner", {str(i)}), range(64)))
    assert all(store.object_access("owner", i) == "owner" for i in range(64))
    assert store.object_access("owner", "other") == "unknown"


def test_response_cookie_respects_source_path_and_expiration():
    import httpx

    store = AuthContextStore()
    base = "https://example.test"
    store.register("owner", origin=base)

    def update(value):
        store.update_cookies(
            "owner",
            base + "/login",
            httpx.Response(
                200, request=httpx.Request("GET", base + "/login"), headers={"Set-Cookie": value}
            ),
        )

    update("session=abc; Path=/account; Secure")
    assert store.inject("owner", base + "/account", {})["Cookie"] == "session=abc"
    assert "Cookie" not in store.inject("owner", base + "/outside", {})
    update("session=abc; Max-Age=0; Path=/account")
    assert "Cookie" not in store.inject("owner", base + "/account", {})
    with pytest.raises(AuthContextError):
        store.inject("owner", base, {"Host": "other.test"})


# --- account login refresh: no deadlock against auth_context_handoff ----------------------------
#
# Observed in the live run bank-full-checklist-basalt-qwen4-oracle-bdb641b8 (rounds 23-27): the
# account's token and verification lease had expired, so `acquire` refused the context, while
# browser_login was refused too because the context was not marked invalidated.

BANK = "https://bank.test"
ALREADY = "account context already exists; use auth_context_handoff"
LIMIT = "account login refresh limit reached"


@pytest.fixture
def clock(monkeypatch):
    now = [auth_module.time.monotonic()]
    monkeypatch.setattr(auth_module.time, "monotonic", lambda: now[0])

    def advance(seconds):
        now[0] += seconds

    return advance


def _login(store, account, context_id):
    store.begin_account_login("run", BANK, account)
    store.register(
        context_id, origin=BANK, headers={"Authorization": f"Bearer secret-{context_id}"},
    )
    store.finish_account_login("run", BANK, account, context_id)


def _publish(store, account, context_id):
    proof = f"worker:{context_id}"
    store.inject(context_id, BANK + "/api/users/me", {}, identity_proof_id=proof)
    store.finish_identity_attempt(context_id, proof, complete=True)
    store.verify_account(
        "run", BANK, account, context_id,
        principal_id=str(uuid5(NAMESPACE_DNS, account)), proof_id=proof,
    )


def test_active_verified_account_context_refuses_a_duplicate_login(clock):
    store = AuthContextStore(max_account_logins=MAX_ACCOUNT_LOGINS)
    _login(store, "test2", "first")
    # Logged in and not yet published: the logging-in worker still holds the reservation.
    with pytest.raises(AuthContextError, match=ALREADY):
        store.begin_account_login("run", BANK, "test2")
    _publish(store, "test2", "first")
    clock(299)
    assert store.acquire_account("run", BANK, "test2") == "first"
    with pytest.raises(AuthContextError, match=ALREADY):
        store.begin_account_login("run", BANK, "test2")
    # The refusal reserved nothing and left the usable context in place.
    assert store.acquire_account("run", BANK, "test2") == "first"


def test_expired_account_context_that_acquire_refuses_can_log_in_again(clock):
    store = AuthContextStore()
    _login(store, "test2", "first")
    _publish(store, "test2", "first")
    clock(301)
    with pytest.raises(AuthContextError, match="no current verified account context"):
        store.acquire_account("run", BANK, "test2")
    # The context was never invalidated: its lease only ran out.
    _login(store, "test2", "second")
    # The superseded context can no longer be published for the account.
    with pytest.raises(AuthContextError, match="account context binding mismatch"):
        store.verify_account(
            "run", BANK, "test2", "first",
            principal_id=str(uuid5(NAMESPACE_DNS, "test2")), proof_id="worker:late",
        )
    _publish(store, "test2", "second")
    assert store.acquire_account("run", BANK, "test2") == "second"
    with pytest.raises(AuthContextError, match=ALREADY):
        store.begin_account_login("run", BANK, "test2")


def test_never_published_login_blocks_only_for_the_publish_grace(clock):
    store = AuthContextStore()
    _login(store, "test2", "first")
    clock(299)
    with pytest.raises(AuthContextError, match=ALREADY):
        store.begin_account_login("run", BANK, "test2")
    clock(2)
    with pytest.raises(AuthContextError, match="no current verified account context"):
        store.acquire_account("run", BANK, "test2")
    _login(store, "test2", "second")
    _publish(store, "test2", "second")
    assert store.acquire_account("run", BANK, "test2") == "second"


def test_invalidated_account_context_can_log_in_again_at_once(clock):
    store = AuthContextStore()
    _login(store, "test2", "first")
    _publish(store, "test2", "first")
    store.invalidate("first")
    _login(store, "test2", "second")
    assert store.exists("second")


def test_default_store_keeps_one_initial_login_and_one_refresh(clock):
    store = AuthContextStore()
    assert DEFAULT_ACCOUNT_LOGINS == 2
    for name in ("first", "second"):
        _login(store, "test2", name)
        _publish(store, "test2", name)
        clock(301)
    with pytest.raises(AuthContextError, match=LIMIT):
        store.begin_account_login("run", BANK, "test2")
    # The cap is per account: another account of the same run still logs in.
    _login(store, "test3", "other")


def test_long_run_refreshes_past_two_logins_up_to_its_own_cap(clock):
    cycles = account_login_budget(86400)
    assert cycles == 145
    store = AuthContextStore(max_account_logins=cycles)
    for index in range(cycles):
        # A rejected attempt between refreshes registers nothing and uses no budget.
        store.begin_account_login("run", BANK, "test2")
        store.finish_account_login("run", BANK, "test2", None)
        _login(store, "test2", f"ctx-{index}")
        _publish(store, "test2", f"ctx-{index}")
        assert store.acquire_account("run", BANK, "test2") == f"ctx-{index}"
        clock(900)  # a 15 minute token lifetime
    with pytest.raises(AuthContextError, match=LIMIT):
        store.begin_account_login("run", BANK, "test2")


def test_login_in_progress_stays_exclusive_under_a_generous_cap(clock):
    store = AuthContextStore(max_account_logins=MAX_ACCOUNT_LOGINS)
    store.begin_account_login("run", BANK, "test2")
    with pytest.raises(AuthContextError, match="account login is already in progress"):
        store.begin_account_login("run", BANK, "test2")
    store.finish_account_login("run", BANK, "test2", None)
    store.begin_account_login("run", BANK, "test2")


@pytest.mark.parametrize("run_seconds,expected", [
    (0, 2), (600, 2), (1800, 4), (2638, 6), (86400, 145), (10**9, MAX_ACCOUNT_LOGINS),
    (None, MAX_ACCOUNT_LOGINS),
])
def test_account_login_budget_follows_run_length_within_bounds(run_seconds, expected):
    assert account_login_budget(run_seconds) == expected


@pytest.mark.parametrize("value", [0, -1, True, 2.0, "2", None])
def test_account_login_cap_must_be_a_positive_integer(value):
    with pytest.raises(ValueError, match="max_account_logins"):
        AuthContextStore(max_account_logins=value)
    for bad in (-1, float("nan"), float("inf"), True, "60"):
        with pytest.raises(ValueError, match="run_seconds"):
            account_login_budget(bad)


def test_generous_login_cap_does_not_loosen_the_rejected_login_retry_block(monkeypatch):
    store = AuthContextStore(max_account_logins=MAX_ACCOUNT_LOGINS)
    tool = browser_login.browser_login_tool(store, POLICY, login_credentials=_cred_refs())
    _install_fake_playwright(monkeypatch, post_response_status=401)
    first = tool.handler(_ref_args(context_id="f1"), ToolContext("run-cap", "c1"))
    assert first.is_error and "session_verification" in first.content
    for index in range(2, 6):
        again = tool.handler(
            _ref_args(context_id=f"f{index}"), ToolContext("run-cap", f"c{index}"),
        )
        assert again.is_error and "already rejected" in again.content
    assert not any(store.exists(f"run-cap-f{index}") for index in range(1, 6))
    # The paired allowed case: another run's first attempt with a valid login registers.
    _install_fake_playwright(monkeypatch)
    ok = tool.handler(_ref_args(context_id="ok"), ToolContext("run-cap-ok", "c1"))
    assert not ok.is_error, ok.content


# --- revalidation is idempotent while pending (B7) and context binding helper (B2) ----------------
# A revalidate whose identity GET was never published left revalidation_pending set, and every
# later revalidate failed until a new login; sqli_proof/pentest_oracle workers cannot log in.


def test_revalidation_candidate_returns_the_same_context_while_pending(clock):
    store = AuthContextStore()
    _login(store, "test2", "first")
    _publish(store, "test2", "first")
    clock(301)
    assert store.revalidation_candidate("run", BANK, "test2") == "first"
    # The first revalidating worker ended without publishing; the next one gets the context.
    assert store.revalidation_candidate("run", BANK, "test2") == "first"
    assert store.revalidation_candidate("run", BANK, "test2") == "first"
    # It can complete the identity check and publish, which clears the pending state.
    proof = "worker:revalidated"
    store.inject("first", BANK + "/api/users/me", {}, identity_proof_id=proof)
    store.finish_identity_attempt("first", proof, complete=True)
    store.verify_account(
        "run", BANK, "test2", "first",
        principal_id=str(uuid5(NAMESPACE_DNS, "test2")), proof_id=proof,
    )
    assert store.acquire_account("run", BANK, "test2") == "first"
    with pytest.raises(AuthContextError, match="does not need revalidation"):
        store.revalidation_candidate("run", BANK, "test2")


def test_pending_revalidation_keeps_the_identity_attempt_cap_and_invalidation(clock):
    store = AuthContextStore()
    _login(store, "test2", "first")
    _publish(store, "test2", "first")
    clock(301)
    for attempt in range(3):
        assert store.revalidation_candidate("run", BANK, "test2") == "first"
        proof = f"worker:attempt-{attempt}"
        store.inject("first", BANK + "/api/users/me", {}, identity_proof_id=proof)
        store.finish_identity_attempt("first", proof, complete=False)
    assert store.revalidation_candidate("run", BANK, "test2") == "first"
    with pytest.raises(AuthContextError, match="identity check retry limit reached"):
        store.inject("first", BANK + "/api/users/me", {}, identity_proof_id="worker:attempt-3")
    store.invalidate("first")
    with pytest.raises(AuthContextError, match="does not need revalidation"):
        store.revalidation_candidate("run", BANK, "test2")


def test_unbound_login_context_of_another_run_is_never_usable():
    """A login registers its context before finish_account_login binds the run: in that
    window run_id is empty, and it must not pass as a run-free operator context."""
    store = AuthContextStore()
    store.begin_account_login("run-a", BANK, "test2")
    store.register("pending-login", origin=BANK, headers={"Authorization": "Bearer pending-a"})
    for run_id in ("run-b", "run-a", ""):
        assert not store.usable_for("pending-login", run_id=run_id, origin=BANK), run_id
    # A plain register() without the operator flag is no run-free context either.
    store.register("plain", origin=BANK, headers={"Authorization": "Bearer plain-token"})
    assert not store.usable_for("plain", run_id="run-b", origin=BANK)
    # Paired allow: once bound, the context serves its own run only.
    store.finish_account_login("run-a", BANK, "test2", "pending-login")
    assert store.usable_for("pending-login", run_id="run-a", origin=BANK)
    assert not store.usable_for("pending-login", run_id="run-b", origin=BANK)


def test_usable_for_binds_run_origin_and_liveness():
    store = AuthContextStore()
    _login(store, "test2", "first")
    assert store.usable_for("first", run_id="run", origin=BANK + "/api/accounts?code=1")
    assert not store.usable_for("first", run_id="other-run", origin=BANK)
    assert not store.usable_for("first", run_id="run", origin="https://other.test")
    assert not store.usable_for("missing", run_id="run", origin=BANK)
    assert not store.usable_for("first", run_id="run", origin="not a url")
    # An operator-configured context has no run: it serves every worker of the run.
    store.register("configured", origin=BANK, headers={"Authorization": "Bearer configured"},
                   operator_static=True)
    assert store.usable_for("configured", run_id="any-run", origin=BANK)
    assert not store.usable_for("configured", run_id="", origin=BANK)
    store.invalidate("first")
    assert not store.usable_for("first", run_id="run", origin=BANK)
