"""인증 문맥과 객체 소유 목록은 등록된 컨텍스트에만 기록한다."""

from uuid import NAMESPACE_DNS, uuid5

import httpx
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
    is_session_like_set_cookie,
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
    # BUG-15: a spent retry budget fails closed at revalidation too, not only at inject.
    assert store.revalidation_candidate_or_state("run", BANK, "test2") == (
        None, "revalidation_exhausted",
    )
    with pytest.raises(AuthContextError, match="does not need revalidation"):
        store.revalidation_candidate("run", BANK, "test2")
    with pytest.raises(AuthContextError, match="identity check retry limit reached"):
        store.inject("first", BANK + "/api/users/me", {}, identity_proof_id="worker:attempt-3")
    store.invalidate("first")
    with pytest.raises(AuthContextError, match="does not need revalidation"):
        store.revalidation_candidate("run", BANK, "test2")


@pytest.mark.parametrize("failed_attempts,exhausted", [(2, False), (3, True)])
def test_refresh_login_in_progress_does_not_mask_a_spent_identity_budget(
    clock, failed_attempts, exhausted,
):
    """BUG-15 Astra 6.2 re-review: while a refresh login is in progress the account state is
    `login_in_progress`, which hid `revalidation_exhausted`, so a pending revalidation handed
    the old context ID out again. A spent budget now fails closed whatever the state reports;
    with an attempt left (paired allow case) the pending context is still returned."""
    store = AuthContextStore()
    _login(store, "test2", "first")
    _publish(store, "test2", "first")
    clock(301)
    for attempt in range(failed_attempts):
        assert store.revalidation_candidate("run", BANK, "test2") == "first"
        proof = f"worker:attempt-{attempt}"
        store.inject("first", BANK + "/api/users/me", {}, identity_proof_id=proof)
        store.finish_identity_attempt("first", proof, complete=False)
    store.begin_account_login("run", BANK, "test2")
    assert store.account_context_state("run", BANK, "test2") == "login_in_progress"
    if exhausted:
        assert store.revalidation_candidate_or_state("run", BANK, "test2") == (
            None, "login_in_progress",
        )
        with pytest.raises(AuthContextError, match="does not need revalidation"):
            store.revalidation_candidate("run", BANK, "test2")
        with pytest.raises(AuthContextError, match="identity check retry limit reached"):
            store.inject("first", BANK + "/api/users/me", {}, identity_proof_id="worker:late")
    else:
        assert store.revalidation_candidate_or_state("run", BANK, "test2") == (
            "first", "revalidation_pending",
        )
        store.inject("first", BANK + "/api/users/me", {}, identity_proof_id="worker:last")
    # The refresh login still completes and replaces the old context.
    store.register("second", origin=BANK, headers={"Authorization": "Bearer secret-second"})
    store.finish_account_login("run", BANK, "test2", "second")
    assert store.account_context_state("run", BANK, "test2") == "unpublished"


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


def test_release_unpublished_worker_logins_clears_abandoned_reservation():
    store = AuthContextStore()
    store.begin_account_login("run", BANK, "test1")
    store.register("w1-ctx", origin=BANK, headers={"Authorization": "Bearer tok-1"})
    store.finish_account_login("run", BANK, "test1", "w1-ctx", worker_run_id="worker-1")

    # While worker-1 is still running, another login is held off by the publish grace.
    with pytest.raises(AuthContextError, match="account context already exists"):
        store.begin_account_login("run", BANK, "test1")

    # Releasing a different worker does not disturb worker-1's reservation.
    assert store.release_unpublished_worker_logins("worker-other") == 0
    with pytest.raises(AuthContextError, match="account context already exists"):
        store.begin_account_login("run", BANK, "test1")

    # Once worker-1 finishes without publishing, the abandoned context is invalidated
    # and the next worker can log in immediately without waiting 300s.
    assert store.release_unpublished_worker_logins("worker-1") == 1
    assert not store.usable_for("w1-ctx", run_id="run", origin=BANK)
    store.begin_account_login("run", BANK, "test1")
    store.register("w2-ctx", origin=BANK, headers={"Authorization": "Bearer tok-2"})
    store.finish_account_login("run", BANK, "test1", "w2-ctx", worker_run_id="worker-2")
    assert store.usable_for("w2-ctx", run_id="run", origin=BANK)


def test_release_unpublished_worker_logins_preserves_published_context():
    store = AuthContextStore()
    store.begin_account_login("run", BANK, "test1")
    store.register("w1-ctx", origin=BANK, headers={"Authorization": "Bearer tok-1"})
    store.finish_account_login("run", BANK, "test1", "w1-ctx", worker_run_id="worker-1")
    _publish(store, "test1", "w1-ctx")

    # Published contexts remain acquirable after the logging-in worker finishes.
    assert store.release_unpublished_worker_logins("worker-1") == 0
    assert store.acquire_account("run", BANK, "test1") == "w1-ctx"


@pytest.mark.parametrize("reference", [False, True])
def test_auth_handoff_publish_mismatch_hides_account_id_and_preserves_proof(reference):
    import json
    from datetime import UTC, datetime

    from base_harness.tools.builtin.common.auth_handoff import (
        ACCOUNT_MISMATCH_MESSAGE,
        CONTEXT_ID_AS_ACCOUNT_MESSAGE,
        auth_context_handoff_tool,
    )
    from base_harness.tools.transactions import TransactionStore
    from base_harness.types import ToolContext

    store = AuthContextStore()
    traffic = TransactionStore()
    traffic.bind_worker("w1", "run", "intent-1")
    store.begin_account_login("run", BANK, "test1")
    store.register("w1-ctx", origin=BANK, headers={"Authorization": "Bearer tok-1"})
    store.finish_account_login(
        "run", BANK, "test1", "w1-ctx", worker_run_id="w1", credential_reference_login=reference,
    )
    ((_, display, _),) = store.account_lease_states("run", (BANK,))

    tx_id = "call_me_1"
    proof_id = f"w1:{tx_id}"
    store.inject("w1-ctx", BANK + "/api/users/me", {}, identity_proof_id=proof_id)
    store.finish_identity_attempt("w1-ctx", proof_id, complete=True)
    traffic.add(
        "w1",
        {
            "transaction_id": tx_id,
            "request": {
                "method": "GET",
                "url": BANK + "/api/users/me",
                "auth_context_id": "w1-ctx",
            },
            "response": {
                "status": 200,
                "body": {
                    "state": "captured",
                    "truncated": False,
                    "text": '{"id":"76867bce-074f-4ead-81bd-5473e6882a10"}',
                },
            },
            "execution": {"sent_at": datetime.now(UTC).isoformat()},
        },
    )

    tool = auth_context_handoff_tool(store, traffic)
    ctx = ToolContext(run_id="w1", call_id="c1")
    # Wrong invented label ("test1-r8") returns an actionable error without burning identity_ready.
    bad = tool.handler(
        {
            "action": "publish",
            "origin": BANK,
            "account_id": "test1-r8",
            "auth_context_id": "w1-ctx",
            "transaction_id": tx_id,
            "identity_field": "id",
        },
        ctx,
    )
    # BUG-15: binding refusals are fixed text; neither the display label nor the private
    # account ID of the bound account is echoed.
    assert bad.is_error and bad.content == ACCOUNT_MISMATCH_MESSAGE
    assert display not in bad.content and "test1-r8" not in bad.content
    for action in ("acquire", "revalidate"):
        hint = tool.handler({"action": action, "origin": BANK, "account_id": "w1-ctx"}, ctx)
        assert hint.is_error and hint.content == CONTEXT_ID_AS_ACCOUNT_MESSAGE
        assert display not in hint.content

    # Retrying with the real account_id and the same transaction_id succeeds immediately.
    good = tool.handler(
        {
            "action": "publish",
            "origin": BANK,
            "account_id": "test1",
            "auth_context_id": "w1-ctx",
            "transaction_id": tx_id,
            "identity_field": "id",
        },
        ctx,
    )
    assert not good.is_error
    assert json.loads(good.content)["account_id"] == display
    assert store.verified_accounts("run", BANK) == (display,)
    assert store.acquire_account("run", BANK, "test1") == "w1-ctx"


@pytest.mark.parametrize("value,session_like", [
    ("transferGrade=vip; Path=/; SameSite=Lax", False),
    ("theme=dark", False),
    ("locale=ko-KR; Path=/; Max-Age=3600; Secure", False),
    ("lang=ko; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/", False),
    # Session/credential names, opaque short names and HttpOnly flags stay session-like.
    ("JSESSIONID=abc; Path=/; HttpOnly", True),
    ("session=abc", True),
    ("auth_token=abc", True),
    ("connect.sid=abc", True),
    ("PHPSESSID=abc", True),
    ("XSRF-TOKEN=abc", True),
    ("refreshJwt=abc", True),
    ("s=1", True),
    ("abc=1", True),
    ("__Host-pref=1; Path=/; Secure", True),
    ("prefs=1; HttpOnly", True),
    # Unparseable, folded or carrying an unknown attribute: fail closed.
    ("", True),
    ("noequals", True),
    ("theme=dark, session=abc", True),
    ("theme=dark; Path=/, session=abc", True),
    ("theme=dark; Weird=1", True),
    # Astra 6.2: Expires is one IMF-fixdate; a cookie folded after it, or any malformed
    # name, value or attribute, fails closed.
    ("lang=ko; Expires=Wed, 21 Oct 2026 07:28:00 GMT, session=abc", True),
    ("lang=ko; Expires=Wed, 21 Oct 2026 07:28:00 GMT, theme=dark", True),
    ("lang=ko; Expires=tomorrow", True),
    ("lang=ko; Expires", True),
    ("lang=ko; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; SameSite=Strict", False),
    ('theme="dark"', False),
    ("theme=dark; Path=/; ", True),
    ("theme=da\x01rk", True),
    ("theme=dark\r\nSet-Cookie: session=abc", True),
    ("theme=da rk", True),
    ('theme="dark', True),
    ("theme=da\\rk", True),
    ("=dark", True),
    (" =dark", True),
    ("theme=dark;;Path=/", True),
    ("theme=dark; Secure=1", True),
    ("theme=dark; Max-Age=soon", True),
    ("theme=dark; SameSite=Lax, s=1", True),
    ("theme=dark; Domain=bank.test, s=1", True),
    ("theme=dark; Path", True),
])
def test_set_cookie_classifier_fails_closed(value, session_like):
    assert is_session_like_set_cookie(value) is session_like


@pytest.mark.parametrize("malformed", [
    "transferGrade=vip; Expires=Sun, 31 Feb 2026 25:99:99 GMT",
    "transferGrade=vip; Expires=Mon, 01 Jan 2026 00:00:00 GMT",  # wrong weekday (2026-01-01 is Thu)
    "transferGrade=vip; Domain=a..example.com",
    "transferGrade=vip; Domain=..example.com",
    "transferGrade=vip; Path=/; ",
    "transferGrade=\u00a0vip; Path=/",
])
def test_is_session_like_set_cookie_rejects_impossible_dates_empty_labels_trailing_semi_and_nbsp(
    malformed,
):
    assert is_session_like_set_cookie(malformed) is True


def _set_cookie_response(url: str, *values: str) -> httpx.Response:
    return httpx.Response(
        200, request=httpx.Request("GET", url), headers=[("Set-Cookie", v) for v in values]
    )


def test_header_context_keeps_preference_cookies_out_and_its_snapshot_stable():
    store = AuthContextStore()
    store.register("bearer", origin=BANK, headers={"Authorization": "Bearer t"})
    url = BANK + "/api/transfers/limits"
    before = store.snapshot_id("bearer", url)
    assert not store.cookie_auth_possible("bearer")
    store.update_cookies(
        "bearer", url, _set_cookie_response(url, "transferGrade=vip; Path=/; SameSite=Lax")
    )
    # The preference cookie is neither sent nor fingerprinted: the credential set is unchanged.
    assert store.metadata("bearer")["cookie_names"] == []
    assert store.inject("bearer", url, {}) == {"Authorization": "Bearer t"}
    assert store.snapshot_id("bearer", url) == before
    assert not store.cookie_auth_possible("bearer")
    # A session-like cookie is kept as before, and from then on the context may use cookies,
    # so every later cookie (preference ones included) is kept too.
    store.update_cookies(
        "bearer", url, _set_cookie_response(url, "JSESSIONID=x; Path=/; HttpOnly")
    )
    assert store.metadata("bearer")["cookie_names"] == ["JSESSIONID"]
    assert store.cookie_auth_possible("bearer")
    assert store.snapshot_id("bearer", url) != before
    store.update_cookies("bearer", url, _set_cookie_response(url, "theme=dark; Path=/"))
    assert store.metadata("bearer")["cookie_names"] == ["JSESSIONID", "theme"]


def test_any_cookie_left_in_the_jar_makes_a_header_context_cookie_capable():
    """Astra 6.2: a jar that still holds cookies after its session marker is gone is no
    header-only context; only an empty jar with a credential header is."""
    store = AuthContextStore()
    store.register("bearer", origin=BANK, headers={"Authorization": "Bearer t"})
    url = BANK + "/api/transfers/limits"
    # While header-only, the context keeps the session cookie and filters the preference one;
    # with a session cookie in its jar it keeps every later cookie.
    store.update_cookies("bearer", url, _set_cookie_response(
        url, "JSESSIONID=x; Path=/; HttpOnly", "theme=dark; Path=/"
    ))
    assert store.metadata("bearer")["cookie_names"] == ["JSESSIONID"]
    store.update_cookies("bearer", url, _set_cookie_response(url, "theme=dark; Path=/"))
    assert store.metadata("bearer")["cookie_names"] == ["JSESSIONID", "theme"]
    # The session cookie is deleted; a preference cookie remains and is still sent.
    store.update_cookies("bearer", url, _set_cookie_response(url, "JSESSIONID=; Max-Age=0; Path=/"))
    assert store.metadata("bearer")["cookie_names"] == ["theme"]
    assert "Cookie" in store.inject("bearer", url, {})
    assert store.cookie_auth_possible("bearer")
    # A cookie with a neutral name placed in the jar any other way counts the same.
    store.register("seeded", origin=BANK, headers={"Authorization": "Bearer s"})
    assert not store.cookie_auth_possible("seeded")
    store._get("seeded").cookies.set("theme", "dark", domain="bank.test", path="/")
    assert store.cookie_auth_possible("seeded")
    # Paired allow: once the jar is empty again the context is header-only.
    store.update_cookies("bearer", url, _set_cookie_response(url, "theme=; Max-Age=0; Path=/"))
    assert store.metadata("bearer")["cookie_names"] == []
    assert not store.cookie_auth_possible("bearer")


def test_cookie_authenticated_contexts_keep_every_response_cookie():
    store = AuthContextStore()
    url = BANK + "/api/transfers/limits"
    # Configured cookie credentials, even under a neutral name next to a bearer header.
    store.register(
        "configured", origin=BANK, headers={"Authorization": "Bearer t", "Cookie": "bank=c"}
    )
    # No credential header at all: whatever authenticates it is not a header.
    store.register("plain", origin=BANK, headers={"Accept": "application/json"})
    for context in ("configured", "plain"):
        assert store.cookie_auth_possible(context)
        store.update_cookies(context, url, _set_cookie_response(url, "transferGrade=vip; Path=/"))
        assert "transferGrade" in store.metadata(context)["cookie_names"]
    assert store.cookie_auth_possible("unknown-context")



def _auth_error_messages() -> tuple[set[str], list[str]]:
    """Constant and computed first arguments of every `AuthContextError(...)` raised by the
    auth store and the shared auth contract (source walk)."""
    import ast
    from pathlib import Path

    from base_harness import auth_contract

    constants: set[str] = set()
    computed: list[str] = []
    for module in (auth_module, auth_contract):
        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "AuthContextError" and node.args):
                first = node.args[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    constants.add(first.value)
                elif isinstance(first, ast.JoinedStr) and isinstance(first.values[0], ast.Constant):
                    computed.append(first.values[0].value)
                elif isinstance(first, ast.BinOp) and isinstance(first.left, ast.Constant):
                    computed.append(first.left.value)
                else:
                    computed.append("")
    return constants, computed


def test_every_store_auth_reason_is_reviewed_into_the_public_list():
    """BUG-15: a worker sees a store reason only from the reviewed list. A new fixed reason
    fails here until it is added; a computed one must start with a public lead-in."""
    constants, computed = _auth_error_messages()
    assert constants == set(auth_module.PUBLIC_AUTH_REASONS)
    assert computed and all(
        any(text == prefix + ": " for prefix in auth_module.PUBLIC_AUTH_REASON_PREFIXES)
        for text in computed
    ), computed


def test_public_auth_reason_passes_fixed_reasons_and_drops_values():
    reason = auth_module.public_auth_reason
    assert reason(AuthContextError("identity GET is required before account reuse")) == (
        "identity GET is required before account reuse"
    )
    # Computed messages keep only the fixed lead-in, whatever the value holds.
    assert reason(AuthContextError("unknown auth context: Bearer sk-live-SECRET")) == (
        "unknown auth context"
    )
    assert reason(AuthContextError(
        "request must not override auth context headers: authorization, cookie"
    )) == "request must not override auth context headers"
    # Anything else is withheld: unlisted text, extra args, other classes, non-strings.
    for refused in (
        AuthContextError("token=sk-live-SECRET rejected"),
        AuthContextError("auth context was invalidated", "Cookie: sid=SECRET"),
        AuthContextError("unknown auth context"),  # a lead-in without its separator
        AuthContextError(b"identity check retry limit reached"),
        ValueError("identity check retry limit reached"),
    ):
        assert reason(refused) == ""
    # The store's real refusals carry their listed reason, not the credential.
    store = AuthContextStore()
    store.register(
        "owner", origin="https://example.test",
        headers={"Authorization": "Bearer store-secret-value"},
    )
    with pytest.raises(AuthContextError) as override:
        store.inject("owner", "https://example.test", {"Authorization": "Bearer mine"})
    with pytest.raises(AuthContextError) as unknown:
        store.inject("Bearer store-secret-value", "https://example.test", {})
    assert reason(override.value) == "request must not override auth context headers"
    assert reason(unknown.value) == "unknown auth context"
    assert "store-secret-value" not in reason(override.value) + reason(unknown.value)


def test_handoff_revalidate_fails_closed_once_the_identity_retry_budget_is_spent(clock):
    """BUG-15 review: after three failed identity GETs, revalidate hands out no context ID
    (the refusal names the retry limit); before that, each revalidate still succeeds."""
    import json

    from base_harness.tools.builtin.common.auth_handoff import (
        NO_CONTEXT_MESSAGE,
        auth_context_handoff_tool,
    )
    from base_harness.tools.transactions import TransactionStore

    store, traffic = AuthContextStore(), TransactionStore()
    traffic.bind_worker("w1", "run", "intent-1")
    _login(store, "test2", "first")
    _publish(store, "test2", "first")
    clock(301)
    tool = auth_context_handoff_tool(store, traffic)

    def revalidate(call_id):
        return tool.handler(
            {"action": "revalidate", "origin": BANK, "account_id": "test2"},
            ToolContext("w1", call_id),
        )

    for attempt in range(3):
        granted = revalidate(f"revalidate-{attempt}")
        assert not granted.is_error, granted.content
        assert json.loads(granted.content)["auth_context_id"] == "first"
        proof = f"w1:attempt-{attempt}"
        store.inject("first", BANK + "/api/users/me", {}, identity_proof_id=proof)
        store.finish_identity_attempt("first", proof, complete=False)
    refused = revalidate("revalidate-spent")
    assert refused.is_error
    assert refused.content == (
        f"{NO_CONTEXT_MESSAGE}: the identity check retry limit was reached; browser_login "
        "may log the account in again"
    )
    assert "first" not in refused.content and "secret-first" not in refused.content



# --------------------------------------------------------------------------- Iter42 ensure


def test_publication_candidate_is_only_the_own_unpublished_login(clock):
    store = AuthContextStore()
    store.begin_account_login("run", BANK, "owner")
    store.register("owner-ctx", origin=BANK, headers={"Authorization": "Bearer s"})
    store.finish_account_login("run", BANK, "owner", "owner-ctx", worker_run_id="login-w")
    assert store.publication_candidate_or_state(
        "run", BANK, "owner", worker_run_id="login-w") == ("owner-ctx", "unpublished")
    for other in ("other-w", ""):
        assert store.publication_candidate_or_state(
            "run", BANK, "owner", worker_run_id=other) == (None, "unpublished")
    assert store.publication_candidate_or_state(
        "run", BANK, "missing", worker_run_id="login-w") == (None, "missing")
    # Reading changes nothing.
    assert store.account_context_state("run", BANK, "owner") == "unpublished"
    clock(301)
    assert store.publication_candidate_or_state(
        "run", BANK, "owner", worker_run_id="login-w") == (None, "unpublished_expired")


def test_publication_candidate_fails_closed_on_a_spent_identity_budget(clock):
    store = AuthContextStore()
    store.begin_account_login("run", BANK, "owner")
    store.register("owner-ctx", origin=BANK, headers={"Authorization": "Bearer s"})
    store.finish_account_login("run", BANK, "owner", "owner-ctx", worker_run_id="w")
    for attempt in range(3):
        proof = f"w:{attempt}"
        store.inject("owner-ctx", BANK + "/api/users/me", {}, identity_proof_id=proof)
        store.finish_identity_attempt("owner-ctx", proof, complete=False)
        expected = ("owner-ctx", "unpublished") if attempt < 2 else (None,
                                                                     "revalidation_exhausted")
        assert store.publication_candidate_or_state(
            "run", BANK, "owner", worker_run_id="w") == expected


def test_publication_candidate_is_none_once_published(clock):
    store = AuthContextStore()
    _login(store, "owner", "owner-ctx")
    _publish(store, "owner", "owner-ctx")
    assert store.publication_candidate_or_state(
        "run", BANK, "owner", worker_run_id="") == (None, "lease_fresh")


def test_sole_account_counts_every_login_binding_on_the_origin(clock):
    store = AuthContextStore()
    assert store.sole_account_id("run", BANK) is None
    _login(store, "owner", "owner-ctx")
    assert store.sole_account_id("run", BANK) == "owner"
    assert store.sole_account_id("run", "https://elsewhere.test") is None
    assert store.sole_account_id("other-run", BANK) is None
    store.invalidate("owner-ctx")
    assert store.sole_account_id("run", BANK) == "owner"  # state does not matter
    store.begin_account_login("run", BANK, "requester")  # in progress counts
    assert store.sole_account_id("run", BANK) is None


def test_identity_url_is_the_one_identity_endpoint_of_the_context_origin():
    store = AuthContextStore()
    store.register("ctx", origin=BANK, headers={"Authorization": "Bearer s"})
    url = store.identity_url("ctx")
    assert url == BANK + "/api/users/me"
    assert store.is_identity_url("ctx", url) and store.identity_field("ctx", url) == "id"
    with pytest.raises(AuthContextError):
        store.identity_url("unknown")
