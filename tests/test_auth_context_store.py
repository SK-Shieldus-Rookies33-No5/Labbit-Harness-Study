"""인증 문맥과 객체 소유 목록은 등록된 컨텍스트에만 기록한다."""

import time
from dataclasses import replace

import pytest

from base_harness.tools.auth import (
    AuthContextError,
    AuthContextStore,
    CapturedCookie,
    canonical_http_origin,
    validate_captured_cookies,
    validate_php_session_value,
)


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


def test_captured_browser_cookies_keep_path_secure_and_browser_attributes():
    base = "https://example.test"
    scoped = CapturedCookie(
        name="session",
        value="private-session",
        domain="example.test",
        path="/account",
        secure=True,
        expires=time.time() + 3600,
        http_only=True,
        same_site="Strict",
    )
    store = AuthContextStore()
    store.register("viewer", origin=base, browser_cookies=(scoped,))

    assert store.inject("viewer", base + "/account/profile", {})["Cookie"] == (
        "session=private-session"
    )
    assert "Cookie" not in store.inject("viewer", base + "/outside", {})
    # The page may be at /outside while JavaScript fetches /account/profile.
    # The browser must receive the cookie with its original Path=/account.
    assert store.browser_cookies("viewer", base + "/outside")[0].path == "/account"
    exported = store.browser_cookies("viewer", base + "/account/profile")
    assert len(exported) == 1
    assert exported[0].name == "session"
    assert exported[0].path == "/account"
    assert exported[0].secure is True
    assert exported[0].http_only is True
    assert exported[0].same_site == "Strict"
    assert exported[0].host_only is True
    assert "private-session" not in repr(exported[0])
    with pytest.raises(AuthContextError):
        store.browser_cookies("viewer", "https://other.test/account")


def test_legacy_cookie_header_does_not_claim_browser_cookie_provenance():
    store = AuthContextStore()
    store.register(
        "legacy", origin="https://example.test", headers={"Cookie": "PHPSESSID=abcDEF012345"}
    )
    assert store.inject("legacy", "https://example.test/account", {})["Cookie"] == (
        "PHPSESSID=abcDEF012345"
    )
    assert store.browser_cookies("legacy", "https://example.test/account") == ()
    with pytest.raises(AuthContextError):
        store.browser_cookies("legacy", "https://other.test/account")


def test_captured_browser_cookie_validation_rejects_scope_broadening_and_bad_values():
    origin = "https://example.test"
    cookie = CapturedCookie(
        name="session",
        value="private-session",
        domain="example.test",
        path="/account",
        secure=True,
        expires=time.time() + 3600,
    )
    assert validate_captured_cookies((cookie,), origin) == (cookie,)
    invalid = (
        replace(cookie, domain=".example.test"),
        replace(cookie, domain="other.test"),
        replace(cookie, path="account"),
        replace(cookie, path="/account;admin"),
        replace(cookie, value="secret\nCookie: injected=1"),
        replace(cookie, value="secret; admin=1"),
        replace(cookie, same_site="Unexpected"),
        replace(cookie, host_only=False),
        replace(cookie, expires=time.time() - 1),
    )
    for item in invalid:
        with pytest.raises(AuthContextError) as exc:
            validate_captured_cookies((item,), origin)
        assert "private-session" not in str(exc.value)
    with pytest.raises(AuthContextError):
        validate_captured_cookies((cookie,), "http://example.test")
    with pytest.raises(AuthContextError):
        validate_captured_cookies((cookie, cookie), origin)
    store = AuthContextStore()
    with pytest.raises(AuthContextError):
        store.register(
            "viewer", origin=origin, headers={"Cookie": "other=secret"},
            browser_cookies=(cookie,),
        )
