"""BUG-28: a re-login after expired account contexts reuses the verified browser_login recipe.

Contract owners: `AuthContextStore.record_login_recipe` / `login_recipe` and
`sanitize_login_recipe` (tools/auth.py) keep the non-secret structural arguments of the latest
successful `browser_login` per (run, origin); `auth_context_handoff` (auth_handoff.py
`_no_context`) and a failed `browser_login` name them.

Live run 8edbb858: after the three JWTs expired, `ensure` answered only "the account context was
invalidated; browser_login may log the account in again", and later workers guessed the form
(wrong selectors, no activation control) for 15 rounds although a login on that origin had
succeeded in R1-R3. If this breaks, a reader sees a run that stops testing authenticated
routes once the first leases expire, or a refusal text that leaks a credential.

Expected values come from the arguments the test itself passes, never from the code under test.
"""

from __future__ import annotations

import json
import time

import pytest

from base_harness.config import CredentialReference, PolicyConfig
from base_harness.tools.auth import AuthContextStore, sanitize_login_recipe
from base_harness.tools.builtin.common import browser_login as module
from base_harness.tools.builtin.common.auth_handoff import (
    LOGIN_RECIPE_HINT,
    LOGIN_RECIPE_STORAGE_NOTE,
    NO_CONTEXT_MESSAGE,
    HostGetSender,
    auth_context_handoff_tool,
    login_recipe_text,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

ORIGIN = "https://shop.test"
POLICY = PolicyConfig(allowed_hosts=("shop.test",))
PASSWORD = "pw-Very-Secret-9"
TOKEN = "jwt-PRIVATE-token-value"
INVALIDATED = (
    f"{NO_CONTEXT_MESSAGE}: the account context was invalidated; browser_login may log the "
    "account in again"
)
# The structural arguments a worker sent with the login that worked (test inputs).
FORM = {
    "url": ORIGIN + "/api/session",
    "page_url": ORIGIN + "/",
    "form_activation_selectors": ["#open-login", "text=Password"],
    "user_selector": "#login-user",
    "password_selector": "#login-pass",
    "submit_selector": "form#login button[type=submit]",
    "storage_key": "app-session",
    "token_field": "jwt",
    "method": "POST",
}


def login_args(account: str, **overrides) -> dict:
    return {**FORM, "user_id": account, "password": PASSWORD, "context_id": account, **overrides}


class Kit:
    """A run with a login worker, a later worker, browser_login and auth_context_handoff."""

    def __init__(
        self, monkeypatch, *, credentials=None, recovered_key: str = "", set_cookie: str = "",
    ):
        self.auth, self.traffic = AuthContextStore(), TransactionStore()
        for worker in ("login-worker", "later-worker"):
            self.traffic.bind_worker(worker, "run")

        def fake_login(args, policy, timeout, *, diagnostic, on_set_cookie=None, **_kwargs):
            if set_cookie and on_set_cookie is not None:
                on_set_cookie(set_cookie)  # the login page's Set-Cookie, as the browser saw it
            if recovered_key:
                diagnostic["_selected_storage_key"] = recovered_key
            if args["user_selector"] != FORM["user_selector"]:
                raise module.BrowserLoginError("login_user_input", "user field not found")
            return TOKEN

        monkeypatch.setattr(module, "_browser_login", fake_login)
        self.login = module.browser_login_tool(
            self.auth, POLICY, self.traffic, login_credentials=credentials,
        )
        self.handoff = auth_context_handoff_tool(self.auth, self.traffic)
        never = HostGetSender(send=_never, authorize=_never)
        self.wired = auth_context_handoff_tool(self.auth, self.traffic, sender=never)

    def log_in(self, account: str, **overrides):
        return self.login.handler(
            login_args(account, **overrides), ToolContext("login-worker", "login-" + account)
        )

    def handoff_refusal(self, action: str, account: str, *, wired: bool = False) -> str:
        tool = self.wired if wired else self.handoff
        output = tool.handler(
            {"action": action, "origin": ORIGIN, "account_id": account},
            ToolContext("later-worker", f"{action}-{account}"),
        )
        assert output.is_error, output.content
        return output.content


def _never(*_args, **_kwargs):
    raise AssertionError("no identity GET may be sent for a context without a lease")


def split_hint(message: str, lead: str) -> dict:
    assert message.startswith(lead + LOGIN_RECIPE_HINT), message
    return json.loads(message.removeprefix(lead + LOGIN_RECIPE_HINT))


def assert_no_secret(text: str, *secrets: str) -> None:
    for secret in ("test1", "test2", PASSWORD, TOKEN, "login-worker-test1", *secrets):
        assert secret not in text, secret


# --------------------------------------------------------------------------- handoff hint


@pytest.mark.parametrize("action,wired", [
    ("acquire", False), ("revalidate", False), ("ensure", True),
])
def test_invalidated_context_names_the_verified_login_recipe(monkeypatch, action, wired):
    kit = Kit(monkeypatch)
    assert not kit.log_in("test1").is_error
    kit.auth.invalidate("login-worker-test1")  # the JWT expired: a 401 invalidated it
    message = kit.handoff_refusal(action, "test1", wired=wired)
    recipe = split_hint(message, INVALIDATED)
    # Exactly the structural arguments the working login sent; no credential or context ID.
    assert recipe == FORM
    assert_no_secret(message)
    assert not {"user_id", "password", "credential_id", "context_id"} & set(recipe)


def test_without_a_verified_login_the_refusal_is_byte_identical(monkeypatch):
    """Paired: a run with no successful browser_login keeps the fixed text exactly."""
    kit = Kit(monkeypatch)
    kit.auth.begin_account_login("run", ORIGIN, "test1")
    kit.auth.register("ctx", origin=ORIGIN, headers={"Authorization": "Bearer " + TOKEN})
    kit.auth.finish_account_login("run", ORIGIN, "test1", "ctx", worker_run_id="login-worker")
    kit.auth.invalidate("ctx")
    assert kit.handoff_refusal("acquire", "test1") == INVALIDATED
    # A failed login records nothing either.
    assert kit.log_in("test2", user_selector="input[name=username]").is_error
    assert kit.handoff_refusal("acquire", "test1") == INVALIDATED


def test_unpublished_expired_state_names_the_recipe(monkeypatch):
    kit = Kit(monkeypatch)
    assert not kit.log_in("test1").is_error
    kit.auth._get("login-worker-test1").account_login_at = time.monotonic() - 3600
    lead = (
        f"{NO_CONTEXT_MESSAGE}: the account's login was never published in time; "
        "browser_login may log it in again"
    )
    assert split_hint(kit.handoff_refusal("acquire", "test1"), lead) == FORM


def test_another_account_of_the_origin_gets_the_recipe_and_logs_in_first_try(monkeypatch):
    """The R28-R42 loop: a later worker guessed `input[name="username"]`; with the hint it
    copies the recipe and its first login succeeds."""
    kit = Kit(monkeypatch)
    assert not kit.log_in("test1").is_error
    kit.auth.invalidate("login-worker-test1")
    recipe = split_hint(kit.handoff_refusal("acquire", "test1"), INVALIDATED)
    retry = kit.login.handler(
        {**recipe, "user_id": "test2", "password": PASSWORD, "context_id": "retry"},
        ToolContext("later-worker", "relogin"),
    )
    assert not retry.is_error, retry.content


def test_recipe_is_scoped_to_its_run_and_origin(monkeypatch):
    kit = Kit(monkeypatch)
    assert not kit.log_in("test1").is_error
    assert kit.auth.login_recipe("run", ORIGIN) == FORM
    assert kit.auth.login_recipe("other-run", ORIGIN) is None
    assert kit.auth.login_recipe("run", "https://other.test") is None
    # The store hands out a copy: a caller cannot rewrite the recipe.
    kit.auth.login_recipe("run", ORIGIN)["user_selector"] = "#mutated"
    assert kit.auth.login_recipe("run", ORIGIN) == FORM


def test_recovered_storage_key_is_the_one_recorded(monkeypatch):
    kit = Kit(monkeypatch, recovered_key="observed-session-key")
    assert not kit.log_in("test1", storage_key="guessed-key").is_error
    assert kit.auth.login_recipe("run", ORIGIN)["storage_key"] == "observed-session-key"


def test_configured_credentials_never_enter_the_recipe(monkeypatch):
    reference = CredentialReference("cred-alpha", "alice-user", "ref-Password-77", ORIGIN)
    kit = Kit(monkeypatch, credentials={"cred-alpha": reference})
    output = kit.login.handler(
        {**FORM, "credential_id": "cred-alpha", "context_id": "a"},
        ToolContext("login-worker", "login-ref"),
    )
    assert not output.is_error, output.content
    recipe = kit.auth.login_recipe("run", ORIGIN)
    assert recipe == FORM
    kit.auth.invalidate("login-worker-a")
    message = kit.handoff_refusal("acquire", "alice-user")
    assert_no_secret(message, "cred-alpha", "alice-user", "ref-Password-77")


# --------------------------------------------------------------------------- browser_login hint


def test_failed_login_with_other_selectors_is_told_the_verified_recipe(monkeypatch):
    kit = Kit(monkeypatch)
    assert not kit.log_in("test1").is_error
    failed = kit.log_in("test2", user_selector='input[name="username"]')
    assert failed.is_error
    assert failed.content.startswith("Browser login failed at login_user_input")
    hint = failed.content.split(module.LOGIN_RECIPE_FAILURE_HINT, 1)
    assert len(hint) == 2 and json.loads(hint[1]) == FORM
    assert_no_secret(failed.content)


def test_failed_login_that_already_used_the_recipe_gets_no_hint(monkeypatch):
    """Paired: the failure of a call that sent the recipe lies elsewhere; naming it again
    would only invite the same call."""
    kit = Kit(monkeypatch)
    assert not kit.log_in("test1").is_error

    def later_failure(*_args, **_kwargs):
        raise module.BrowserLoginError("login_submit", "submit control is disabled")

    monkeypatch.setattr(module, "_browser_login", later_failure)
    failed = kit.log_in("test2")
    assert failed.is_error and module.LOGIN_RECIPE_FAILURE_HINT not in failed.content


def test_failed_login_without_a_verified_recipe_has_no_hint(monkeypatch):
    kit = Kit(monkeypatch)
    failed = kit.log_in("test2", user_selector='input[name="username"]')
    assert failed.is_error and module.LOGIN_RECIPE_FAILURE_HINT not in failed.content


# --------------------------------------------------------------------------- sanitizer


def test_sanitizer_drops_secret_bearing_or_foreign_fields_and_needs_the_form():
    forbidden = ("test1", PASSWORD, TOKEN, "ab")
    kept = sanitize_login_recipe(
        {
            **FORM,
            "storage_key": "session-" + TOKEN,          # holds the token
            "token_field": "TEST1_token",               # holds the account (any case)
            "password": PASSWORD, "user_id": "test1",   # never allowlisted
            "context_id": "x", "credential_id": "cred",
            "auth_header": "Bearer " + TOKEN,
        },
        origin=ORIGIN, forbidden=forbidden,
    )
    assert kept == {
        name: value for name, value in FORM.items() if name not in {"storage_key", "token_field"}
    }
    # A two-character secret matches only as a whole token, not inside other words.
    assert sanitize_login_recipe(FORM, origin=ORIGIN, forbidden=("ab",)) == FORM
    assert sanitize_login_recipe(
        {**FORM, "submit_selector": "#ab"}, origin=ORIGIN, forbidden=("ab",)
    ) == {}
    # Without a same-origin URL or a form selector the recipe could not log in.
    assert sanitize_login_recipe(
        {**FORM, "page_url": "https://elsewhere.test/login"}, origin=ORIGIN
    ) == {}
    assert sanitize_login_recipe(
        {**FORM, "user_selector": "#user-" + PASSWORD}, origin=ORIGIN, forbidden=forbidden,
    ) == {}


# --------------------------------------------------------------------------- review fixes


def test_query_and_fragment_values_never_reach_the_recipe_or_a_hint(monkeypatch):
    """Review P1 on 24fe1c7: a page or login URL query/fragment may hold a nonce, token or
    account value of the login that worked; another account's refusal must not show it."""
    kit = Kit(monkeypatch)
    secrets = ("nonce-Q1", "acct-ref-77", "frag-T0K3N", "state-XYZ")
    assert not kit.log_in(
        "test1",
        page_url=ORIGIN + "/?next=/a&nonce=nonce-Q1&acct=acct-ref-77#frag-T0K3N",
        url=ORIGIN + "/api/session?state=state-XYZ#frag-T0K3N",
    ).is_error
    recipe = kit.auth.login_recipe("run", ORIGIN)
    assert recipe["page_url"] == ORIGIN + "/"
    assert recipe["url"] == ORIGIN + "/api/session"
    kit.auth.invalidate("login-worker-test1")
    message = kit.handoff_refusal("acquire", "test1")
    failed = kit.log_in("test2", user_selector="#guess")
    assert module.LOGIN_RECIPE_FAILURE_HINT in failed.content
    for text in (message, failed.content):
        for secret in secrets:
            assert secret not in text


def test_a_recipe_without_storage_fields_says_what_to_derive():
    text = login_recipe_text({k: v for k, v in FORM.items() if k != "storage_key"})
    assert text.endswith(LOGIN_RECIPE_STORAGE_NOTE.format(fields="storage_key"))
    assert LOGIN_RECIPE_STORAGE_NOTE.split("{", 1)[0] not in login_recipe_text(FORM)


@pytest.mark.parametrize("char", ["\u202e", "\u2066", "\u200b", "\x7f", "\x1b", "\u2028",
                                  "\U000e0041", "\ue000"])
def test_display_control_characters_are_escaped_in_the_hint(char):
    recipe = {**FORM, "submit_selector": f"button{char}[type=submit]"}
    text = login_recipe_text(recipe)
    assert char not in text
    assert json.loads(text) == recipe  # still the recorded value once parsed


SESSION = "SESSv4lue7781"


def test_a_path_parameter_session_id_is_stripped_from_the_recipe(monkeypatch):
    """Review round 2 P1: `;jsessionid=` in the login page path survived into another
    account's refusal."""
    kit = Kit(monkeypatch, set_cookie=f"JSESSIONID={SESSION}; Path=/")
    assert not kit.log_in(
        "test1", page_url=ORIGIN + f"/login;jsessionid={SESSION}",
        url=ORIGIN + f"/api/session;jsessionid={SESSION}",
    ).is_error
    recipe = kit.auth.login_recipe("run", ORIGIN)
    assert recipe["page_url"] == ORIGIN + "/login"
    assert recipe["url"] == ORIGIN + "/api/session"
    kit.auth.invalidate("login-worker-test1")
    message = kit.handoff_refusal("acquire", "test1")
    assert SESSION not in message and "jsessionid" not in message
    assert split_hint(message, INVALIDATED)["page_url"] == ORIGIN + "/login"


def test_a_host_observed_session_cookie_in_a_path_segment_drops_the_recipe(monkeypatch):
    """The cookie value is a plain path segment: no stripping can tell, so the host's own
    secret index refuses the field, and without a page URL no recipe is kept at all."""
    kit = Kit(monkeypatch, set_cookie=f"sid={SESSION}; Path=/")
    assert not kit.log_in("test1", page_url=ORIGIN + f"/s/{SESSION}/login").is_error
    assert kit.auth.login_recipe("run", ORIGIN) is None
    kit.auth.invalidate("login-worker-test1")
    assert kit.handoff_refusal("acquire", "test1") == INVALIDATED  # byte-identical, no value


def test_a_host_observed_secret_in_an_optional_field_drops_only_that_field(monkeypatch):
    kit = Kit(monkeypatch, set_cookie=f"sid={SESSION}; Path=/")
    assert not kit.log_in("test1", storage_key=f"cache-{SESSION.lower()}").is_error
    recipe = kit.auth.login_recipe("run", ORIGIN)
    assert "storage_key" not in recipe and recipe["user_selector"] == FORM["user_selector"]
    kit.auth.invalidate("login-worker-test1")
    message = kit.handoff_refusal("acquire", "test1")
    assert SESSION not in message and SESSION.lower() not in message
    assert message.endswith(LOGIN_RECIPE_STORAGE_NOTE.format(fields="storage_key"))


def test_a_secret_index_coverage_gap_keeps_no_field_it_cannot_clear():
    """Fail closed: a sanitizer that cannot tell (None) treats the value as a secret."""
    assert sanitize_login_recipe(FORM, origin=ORIGIN, contains_secret=lambda _text: None) == {}
    assert sanitize_login_recipe(
        FORM, origin=ORIGIN, contains_secret=lambda _text: False
    ) == FORM


# --------------------------------------------------------------------------- review round 3


def _percent(value: str) -> str:
    return "".join(f"%{ord(char):02X}" for char in value)


@pytest.mark.parametrize("encode", [
    _percent,                                         # every character percent-encoded
    lambda value: _percent(value).replace("%", "%25"),  # and encoded again
    lambda value: _percent(value).lower(),            # lower-case hex digits
])
def test_a_percent_encoded_session_cookie_in_the_page_path_drops_the_recipe(
    monkeypatch, encode,
):
    """Round 3 P1: the encoded cookie value passed the literal and case-folded checks."""
    kit = Kit(monkeypatch, set_cookie=f"sid={SESSION}; Path=/")
    assert not kit.log_in("test1", page_url=ORIGIN + f"/s/{encode(SESSION)}/login").is_error
    assert kit.auth.login_recipe("run", ORIGIN) is None
    kit.auth.invalidate("login-worker-test1")
    message = kit.handoff_refusal("acquire", "test1")
    assert message == INVALIDATED


def test_a_percent_encoded_secret_in_an_optional_field_drops_that_field():
    kept = sanitize_login_recipe(
        {**FORM, "storage_key": "k-" + _percent(SESSION)}, origin=ORIGIN,
        contains_secret=lambda text: SESSION.casefold() in text.casefold(),
    )
    assert "storage_key" not in kept and kept["user_selector"] == FORM["user_selector"]


@pytest.mark.parametrize("later", ["observed_secret", "coverage_gap"])
def test_a_cached_recipe_is_checked_again_on_every_read(monkeypatch, later):
    """Round 3 P1: a recipe stored before a secret was observed (or before an index gap) was
    still handed out. Every read checks it again and fails closed."""
    kit = Kit(monkeypatch)
    assert not kit.log_in("test1", storage_key=f"cache-{SESSION}").is_error
    assert kit.auth.login_recipe("run", ORIGIN)["storage_key"] == f"cache-{SESSION}"
    kit.auth.invalidate("login-worker-test1")
    assert LOGIN_RECIPE_HINT in kit.handoff_refusal("acquire", "test1")
    if later == "observed_secret":
        kit.traffic.register_run_secrets("later-worker", SESSION)
    else:
        kit.traffic.mark_run_secret_coverage_incomplete("later-worker")
    assert kit.auth.login_recipe("run", ORIGIN) is None
    message = kit.handoff_refusal("acquire", "test1")
    assert message == INVALIDATED and SESSION not in message
    failed = kit.log_in("test2", user_selector="#guess")
    assert failed.is_error and module.LOGIN_RECIPE_FAILURE_HINT not in failed.content


def test_without_a_secret_index_no_recipe_is_stored(monkeypatch):
    """Round 3 P1: a run with no secret index (nothing fingerprinted) cleared every field."""
    # browser_login wired without a TransactionStore: no index, no recipe.
    auth = AuthContextStore()
    monkeypatch.setattr(module, "_browser_login", lambda *_a, **_kw: TOKEN)
    output = module.browser_login_tool(auth, POLICY).handler(
        login_args("test1"), ToolContext("run", "login")
    )
    assert not output.is_error, output.content
    assert auth.login_recipe("run", ORIGIN) is None
    # A store whose run has no index answers "cannot tell" (None), never a clean miss...
    empty = TransactionStore()
    assert module._run_secret_in(empty, "run", FORM["page_url"]) is None
    # ...and the auth store refuses a recipe without a secret check or with an absent index.
    assert not auth.record_login_recipe("run", ORIGIN, FORM)
    assert not auth.record_login_recipe(
        "run", ORIGIN, FORM,
        contains_secret=lambda text: module._run_secret_in(empty, "run", text),
    )
    assert auth.login_recipe("run", ORIGIN) is None
