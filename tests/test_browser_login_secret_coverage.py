"""Browser-login Set-Cookie observation keeps run secret coverage honest.

Contract (owner: ``browser_login.observe_cookie_header``): a Set-Cookie value
that may hide a credential and cannot be fingerprinted marks run secret
coverage incomplete (``producer_unattested``), which withholds run-wide API
inventory.  Headers that provably carry no secret (blank, or cookie deletion
with an empty value) must not poison the run.
"""

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common import browser_login as module
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def _policy():
    return PolicyConfig(allowed_hosts=("bank.test",))


def _login_with_set_cookie(monkeypatch, *headers):
    """Drive the real handler; the fake browser emits ``headers`` to ``on_set_cookie``."""

    def fake_browser_login(args, policy, timeout, *, on_set_cookie=None, **kwargs):
        assert on_set_cookie is not None
        for header in headers:
            on_set_cookie(header)
        return "jwt-secret-token"

    monkeypatch.setattr(module, "_browser_login", fake_browser_login)
    transactions = TransactionStore()
    transactions.bind_worker("login-worker", "main", "login")
    output = module.browser_login_tool(AuthContextStore(), _policy(), transactions).handler(
        {
            "url": "https://bank.test/auth/login/password",
            "user_id": "test1",
            "password": "super-secret-password",
            "context_id": "test",
            "method": "POST",
        },
        ToolContext("login-worker", "call"),
    )
    assert not output.is_error, output.content
    return transactions


def _contains(transactions, secret):
    return transactions.candidate_contains_run_secret("login-worker", f"/api/{secret}/x")


@pytest.mark.parametrize(
    "header",
    [
        "JSESSIONID=; Max-Age=0; Path=/",
        "session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/; HttpOnly",
        'sid=""; Max-Age=0',
        "",
        "   ",
        "\n",
    ],
    ids=["deletion-max-age", "deletion-expires", "quoted-empty", "blank", "spaces", "newline"],
)
def test_secretless_set_cookie_keeps_coverage_complete(monkeypatch, header):
    transactions = _login_with_set_cookie(monkeypatch, header)
    assert transactions.run_secret_index_state("login-worker") == (True, 0)
    assert transactions.run_secret_coverage_gaps("main") == {}
    # Coverage is still usable: the password stays fingerprinted.
    assert _contains(transactions, "super-secret-password") is True
    assert _contains(transactions, '""') is False


@pytest.mark.parametrize(
    "header",
    [
        "session=secret123; HttpOnly",
        "session=secret123; Path=/; Secure; SameSite=None; Partitioned",
        "old=; Max-Age=0\nsession=secret123; HttpOnly",
    ],
    ids=["plain", "samesite-partitioned", "deletion-plus-value"],
)
def test_set_cookie_value_is_registered_and_coverage_complete(monkeypatch, header):
    transactions = _login_with_set_cookie(monkeypatch, header)
    assert transactions.run_secret_index_state("login-worker") == (True, 0)
    assert transactions.run_secret_coverage_gaps("main") == {}
    assert _contains(transactions, "secret123") is True


def test_multiple_set_cookie_headers_with_deletion_stay_complete(monkeypatch):
    transactions = _login_with_set_cookie(
        monkeypatch, "JSESSIONID=; Max-Age=0; Path=/", "session=secret123; HttpOnly", ""
    )
    assert transactions.run_secret_index_state("login-worker") == (True, 0)
    assert _contains(transactions, "secret123") is True


@pytest.mark.parametrize(
    ("header", "value"),
    [
        ("Partitioned=opaque-value; Secure; pArTiTiOnEd", "opaque-value"),
        ("sid=; Partitioned=opaque-value", "opaque-value"),
        (r'sid="left\"; Partitioned; right"; Partitioned', 'left"; Partitioned; right'),
        (r'sid="left\"; Partitioned; right"; Partitioned', r'"left\"; Partitioned; right"'),
        ("sid=opaque-value; Path=/a\r\nsid=; Max-Age=0; Path=/b", "opaque-value"),
    ],
    ids=[
        "cookie-named-partitioned", "valued-partitioned", "quoted-decoded", "quoted-coded",
        "same-name-deletion",
    ],
)
def test_original_cookie_value_is_fingerprinted(monkeypatch, header, value):
    transactions = _login_with_set_cookie(monkeypatch, header)
    assert transactions.run_secret_index_state("login-worker") == (True, 0)
    assert _contains(transactions, value) is True


@pytest.mark.parametrize(
    "header",
    [
        None,
        b"session=secret123",
        "not-a-valid-cookie-no-equals",
        "session=secret\x01123",
        "session=secret 123",
        "JSESSIONID=; Max-Age=0\nbroken cookie=x",
        "bad@name=value",
        'sid=; Max-Age=0; "broken',
        "sid=; Max-Age=0\nPath=/hidden",
        "sid=; Path=/,session=hidden",
        'sid="abc\x00def"; Partitioned',
    ],
    ids=[
        "unreadable", "non-str", "no-equals", "control-char", "space-in-value", "mixed-broken",
        "cookie-error", "partial-parse", "attribute-only-line", "comma-folded-cookie",
        "quoted-control",
    ],
)
def test_unattestable_set_cookie_fails_closed(monkeypatch, header):
    transactions = _login_with_set_cookie(monkeypatch, header)
    assert transactions.run_secret_index_state("login-worker") == (False, 0)
    assert transactions.run_secret_coverage_gaps("main") == {"producer_unattested": 1}
    # Fail-closed: path screening no longer answers "not a secret".
    assert _contains(transactions, "anything") is None


def test_secretless_header_does_not_mask_a_later_unattestable_one(monkeypatch):
    transactions = _login_with_set_cookie(
        monkeypatch, "JSESSIONID=; Max-Age=0", "", "not-a-valid-cookie-no-equals"
    )
    assert transactions.run_secret_index_state("login-worker") == (False, 0)
