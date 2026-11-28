"""인증 문맥과 객체 소유 목록은 등록된 컨텍스트에만 기록한다."""

import pytest

from base_harness.tools.auth import (
    AuthContextError,
    AuthContextStore,
    canonical_http_origin,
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
