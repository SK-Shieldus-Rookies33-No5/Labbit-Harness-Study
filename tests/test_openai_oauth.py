import base64
import hashlib
import json
import os
import re
import socket
import sqlite3
import stat
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

import httpx
import httpx2
import openai
import pytest

from base_harness.config import ModelConfig, load_model_config
from base_harness.errors import ConfigError, ModelError
from base_harness.model import OpenAICompatClient, openai_oauth
from base_harness.model.exchanges import ExchangeCapture
from base_harness.run_plan import main
from base_harness.types import Message, ToolCall

ROOT = Path(__file__).resolve().parents[1]
OAUTH_PRESET = ROOT / "providers" / "openai-gpt-6.2-sol-oauth.json"
ISSUED = "oaiapp_issued"
GRANTED = "chatgpt.tokens.use.direct email offline_access openid profile resource.invoke"


@pytest.fixture
def path(tmp_path, monkeypatch):
    target = tmp_path / "config" / "openai-oauth.json"
    monkeypatch.setenv("HARNESS_OPENAI_OAUTH_FILE", str(target))
    return target


@pytest.fixture
def credentials():
    return openai_oauth.Credentials(
        client_id="test-client",
        access_token="access-canary",
        refresh_token="refresh-canary",
        expires_at=1893456000,
    )


def test_status_and_logout(path, credentials, endpoint, capsys, monkeypatch):
    assert main(["auth", "openai-logout"]) == 0  # nothing saved: nothing to do or create
    capsys.readouterr()
    assert main(["auth", "openai-status"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "credential_file": str(path),
        "status": "logged_out",
    }
    assert not path.parent.exists()
    openai_oauth.save_credentials(credentials)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    saved = json.loads(path.read_bytes())
    assert UUID(saved["ext_agent_host_id"]).version == 4
    assert saved["access_token"] == "access-canary"
    assert saved["refresh_token"] == "refresh-canary"

    monkeypatch.setattr(openai_oauth.time, "time", lambda: credentials.expires_at - 1)
    assert main(["auth", "openai-status"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "credential_file": str(path),
        "status": "logged_in",
        "client_id": "[redacted]",
        "expires_at": "2030-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr(openai_oauth.time, "time", lambda: credentials.expires_at)
    assert openai_oauth.credential_status()["status"] == "access_token_expired"
    assert "canary" not in repr(credentials)

    # Signing out ends the session at OpenAI and clears the tokens; the registration stays.
    registration = {
        "ext_agent_host_id": credentials.ext_agent_host_id,
        "client_id": "test-client",
        "access_token": None,
        "refresh_token": None,
        "expires_at": None,
    }
    assert main(["auth", "openai-logout"]) == 0
    assert capsys.readouterr().out.strip() == "Signed out."
    assert endpoint.revocations == [
        {"token": "refresh-canary", "token_type_hint": "refresh_token", "client_id": "test-client"}
    ]
    assert json.loads(path.read_bytes()) == registration
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert openai_oauth.credential_status()["status"] == "logged_out"
    assert main(["auth", "openai-logout"]) == 0  # no session left to revoke
    assert len(endpoint.revocations) == 1

    # An unconfirmed revocation still clears the tokens, and says so.
    openai_oauth.save_credentials(credentials)
    endpoint.revoke_status = 503
    monkeypatch.setattr(openai_oauth, "_revoke_backoff_s", 0)
    capsys.readouterr()
    assert main(["auth", "openai-logout", "--forget-registration"]) == 0
    assert "did not confirm" in capsys.readouterr().out
    assert len(endpoint.revocations) == 1 + 3  # bounded retries
    assert json.loads(path.read_bytes()) == {**registration, "client_id": None}
    assert "canary" not in str(capsys.readouterr())


def test_atomic_replace_failure_preserves_previous_file(path, credentials, monkeypatch):
    host = openai_oauth.Credentials(ext_agent_host_id=credentials.ext_agent_host_id)
    openai_oauth.save_credentials(host)
    original = path.read_bytes()
    assert openai_oauth.credential_status()["status"] == "logged_out"

    def fail_replace(source, dest, **kwargs):
        temporary = path.parent / source
        assert stat.S_IMODE(temporary.stat().st_mode) == 0o600
        assert json.loads(temporary.read_bytes())["access_token"] == "access-canary"
        assert path.read_bytes() == original
        raise OSError("access-canary")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", fail_replace)
        with pytest.raises(openai_oauth.OAuthError) as failure:
            openai_oauth.save_credentials(credentials)
        assert "canary" not in str(failure.value)
    assert path.read_bytes() == original
    assert list(path.parent.iterdir()) == [path]
    openai_oauth.save_credentials(credentials)
    assert json.loads(path.read_bytes())["ext_agent_host_id"] == host.ext_agent_host_id


@pytest.mark.parametrize("unsafe", ["symlink", "0644", "0640"])
def test_unsafe_file_refused_for_read_write_and_logout(path, credentials, unsafe):
    path.parent.mkdir(mode=0o700)
    target = path
    if unsafe == "symlink":
        target = path.parent / "original"
        path.symlink_to(target)
    target.write_bytes(b"do not change")
    target.chmod(0o600 if unsafe == "symlink" else int(unsafe, 8))
    for action in (
        openai_oauth.credential_status,
        lambda: openai_oauth.save_credentials(credentials),
        openai_oauth.logout,
    ):
        with pytest.raises(openai_oauth.OAuthError):
            action()
        assert path.exists()
        assert target.read_bytes() == b"do not change"


def test_malformed_record_does_not_expose_input(path, credentials, capsys):
    openai_oauth.save_credentials(credentials)
    data = json.loads(path.read_bytes())
    data["code_verifier"] = "verifier-canary"
    path.write_text(json.dumps(data))
    assert main(["auth", "openai-status"]) != 0
    result = capsys.readouterr()
    assert result.out == ""
    assert result.err.strip() == "Invalid OAuth credential record."


def test_default_path(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("HARNESS_OPENAI_OAUTH_FILE", raising=False)
    assert openai_oauth.credential_path() == tmp_path / ".config/base-harness/openai-oauth.json"


# --- Sign in with ChatGPT: login, refresh and the model client -------------------------------
#
# Expected values come from OpenAI's published flow for open-source clients
# (developers.openai.com/siwc/token-sharing-open-source): endpoint, parameter names, the
# issued client ID arriving in the callback, and the request shape ChatGPT plan usage accepts.
# The token endpoint and the Responses API are httpx mock transports; nothing here proves the
# real provider accepts these requests.


class TokenEndpoint:
    """Scripted auth.openai.com token endpoint; records each form it was sent."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.forms = []
        self.revocations = []
        self.revoke_status = 200

    def __call__(self, request):
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        if str(request.url) == openai_oauth.REVOCATION_URL:
            self.revocations.append(form)
            return httpx.Response(self.revoke_status)
        assert (request.method, str(request.url)) == ("POST", openai_oauth.TOKEN_URL)
        self.forms.append(form)
        status, body = self.replies.pop(0)
        return httpx.Response(status, json=body)


def issued(access="access-1", refresh="refresh-1", **extra):
    return 200, {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "Bearer",
        "expires_in": 3600,
        "scope": GRANTED,
        **extra,
    }


@pytest.fixture
def endpoint(monkeypatch):
    scripted = TokenEndpoint()
    monkeypatch.setattr(openai_oauth, "_token_transport", httpx.MockTransport(scripted))
    return scripted


def saved(path):
    return json.loads(path.read_bytes())


def query(url):
    return {key: values[0] for key, values in parse_qs(urlsplit(url).query).items()}


def redirect(pending, **params):
    params = {"code": "auth-code", "state": pending.state, "client_id": ISSUED, **params}
    pairs = "&".join(f"{key}={value}" for key, value in params.items() if value is not None)
    return f"{pending.redirect_uri}?{pairs}"


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_first_login_registers_with_pkce_and_saves_the_issued_client(path, endpoint):
    pending = openai_oauth.begin_login("http://127.0.0.1:1455/auth/callback")
    # The host ID is on disk, private, before the browser is ever opened.
    host_id = saved(path)["ext_agent_host_id"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    url = urlsplit(pending.authorization_url)
    assert f"{url.scheme}://{url.netloc}{url.path}" == (
        "https://auth.openai.com/api/accounts/authorize"
    )
    sent = query(pending.authorization_url)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(pending.code_verifier.encode()).digest())
    assert sent == {
        "client_id": "dynamic_agent_client",
        "agent_name_hint": "base-harness",
        "ext_agent_host_id": f"urn:uuid:{host_id}",
        "response_type": "code",
        "redirect_uri": "http://127.0.0.1:1455/auth/callback",
        "scope": "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct",
        "resource": "https://api.openai.com/v1",
        "state": pending.state,
        "nonce": pending.nonce,
        "code_challenge_method": "S256",
        "code_challenge": challenge.rstrip(b"=").decode(),
    }
    assert UUID(host_id).version == 4 and 43 <= len(pending.code_verifier) <= 128
    assert len(pending.state) >= 32 and pending.state != pending.nonce
    assert "+" not in url.query  # every value percent-encoded, spaces included

    claims = base64.urlsafe_b64encode(json.dumps({"nonce": pending.nonce}).encode()).decode()
    endpoint.replies.append(issued(id_token=f"e30.{claims.rstrip('=')}.sig"))
    before = time.time()
    record = openai_oauth.complete_login(pending, redirect(pending))
    assert endpoint.forms == [
        {
            "grant_type": "authorization_code",
            "client_id": ISSUED,  # the issued ID, not the registration entry point
            "code": "auth-code",
            "code_verifier": pending.code_verifier,
            "redirect_uri": "http://127.0.0.1:1455/auth/callback",
            "resource": "https://api.openai.com/v1",
        }
    ]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    on_disk = saved(path)
    assert on_disk == {
        "ext_agent_host_id": host_id,
        "client_id": ISSUED,
        "access_token": "access-1",
        "refresh_token": "refresh-1",
        "expires_at": record.expires_at,
    }
    assert before + 3600 <= record.expires_at <= time.time() + 3600
    assert openai_oauth.credential_status()["status"] == "logged_in"
    assert "access-1" not in repr(record) + repr(pending)

    # A later login reauthorizes the bound client: no registration hint, fresh secrets.
    again = openai_oauth.begin_login("http://127.0.0.1:50123/auth/callback")
    resent = query(again.authorization_url)
    assert resent["client_id"] == ISSUED and "agent_name_hint" not in resent
    assert resent["ext_agent_host_id"] == f"urn:uuid:{host_id}"
    assert resent["redirect_uri"] == "http://127.0.0.1:50123/auth/callback"
    assert again.state != pending.state and again.code_verifier != pending.code_verifier
    # The callback may omit the client ID on reauthorization; the saved one is exchanged.
    endpoint.replies.append(issued("access-2", "refresh-2"))
    openai_oauth.complete_login(again, redirect(again, client_id=None))
    assert endpoint.forms[-1]["client_id"] == ISSUED
    assert (saved(path)["client_id"], saved(path)["access_token"]) == (ISSUED, "access-2")


@pytest.mark.parametrize(
    "callback",
    [
        lambda p: redirect(p, state="another-state"),
        lambda p: redirect(p, state=None),
        lambda p: redirect(p, state=""),
        lambda p: redirect(p) + "&state=another-state",
        lambda p: redirect(p, state=p.state + "x"),
        lambda p: redirect(p, code=None, error="access_denied"),
        lambda p: redirect(p, state="another-state", code=None, error="access_denied"),
        lambda p: redirect(p, code=None),
        lambda p: redirect(p, code=""),
        lambda p: redirect(p, client_id=None),  # a registration must be issued an ID
        lambda p: redirect(p, client_id="dynamic_agent_client"),
        lambda p: redirect(p).replace("127.0.0.1", "localhost"),
        lambda p: redirect(p).replace("/auth/callback", "/callback"),
        lambda p: redirect(p).replace(":1455", ":1456"),
        lambda p: f"code=auth-code&state={p.state}&client_id={ISSUED}",
        lambda p: "",
    ],
    ids=[
        "state-mismatch", "state-missing", "state-empty", "state-repeated", "state-extended",
        "denied", "denied-with-foreign-state", "code-missing", "code-empty", "client-id-missing",
        "client-id-not-issued", "host", "path", "port", "bare-query", "empty",
    ],
)  # fmt: skip
def test_login_fails_closed_on_a_bad_callback(path, endpoint, callback):
    pending = openai_oauth.begin_login("http://127.0.0.1:1455/auth/callback")
    before = path.read_bytes()
    with pytest.raises(openai_oauth.OAuthError) as failure:
        openai_oauth.complete_login(pending, callback(pending))
    assert endpoint.forms == []  # no code was exchanged
    assert path.read_bytes() == before and saved(path).get("access_token") is None
    assert pending.state not in str(failure.value) and "auth-code" not in str(failure.value)


def test_reauthorization_refuses_another_client_and_ungranted_plan_use(
    path, credentials, endpoint
):
    openai_oauth.save_credentials(credentials)
    before = path.read_bytes()
    pending = openai_oauth.begin_login("http://127.0.0.1:1455/auth/callback")
    with pytest.raises(openai_oauth.OAuthError):
        openai_oauth.complete_login(pending, redirect(pending, client_id="oaiapp_other"))
    assert endpoint.forms == [] and path.read_bytes() == before

    # An ID token minted for another attempt is refused after the exchange, before saving.
    claims = base64.urlsafe_b64encode(json.dumps({"nonce": "another-attempt"}).encode()).decode()
    endpoint.replies.append(issued(id_token=f"e30.{claims.rstrip('=')}.sig"))
    with pytest.raises(openai_oauth.OAuthError):
        openai_oauth.complete_login(pending, redirect(pending, client_id="test-client"))
    assert len(endpoint.forms) == 1 and path.read_bytes() == before

    # Signed in, but without permission to use the plan: the registration is kept, no tokens.
    endpoint.replies.append(issued(scope="email offline_access openid profile"))
    with pytest.raises(openai_oauth.OAuthError, match="plan usage was not granted"):
        openai_oauth.complete_login(pending, redirect(pending, client_id="test-client"))
    assert saved(path) == {
        "ext_agent_host_id": credentials.ext_agent_host_id,
        "client_id": "test-client",
        "access_token": None,
        "refresh_token": None,
        "expires_at": None,
    }
    assert openai_oauth.credential_status()["status"] == "logged_out"


def test_interactive_login_takes_a_pasted_redirect_without_a_browser(path, endpoint):
    endpoint.replies.append(issued())
    shown = []

    def paste():
        sent = query(re.search(r"https://auth\.openai\.com\S+", shown[0]).group())
        return f"{sent['redirect_uri']}?code=pasted&state={sent['state']}&client_id={ISSUED}\n"

    def no_browser(url):
        raise AssertionError("--no-browser must not open one")

    port = free_port()
    record = openai_oauth.login(
        open_browser=False, port=port, read_line=paste, write=shown.append, browser=no_browser,
        timeout_s=10,
    )  # fmt: skip
    assert f"http://127.0.0.1:{port}/auth/callback" in shown[0]
    assert endpoint.forms[0]["code"] == "pasted"
    assert endpoint.forms[0]["redirect_uri"] == f"http://127.0.0.1:{port}/auth/callback"
    assert (record.client_id, saved(path)["access_token"]) == (ISSUED, "access-1")


def test_interactive_login_takes_the_loopback_redirect_and_ignores_a_forged_one(path, endpoint):
    endpoint.replies.append(issued())
    shown = []
    stdin_open = threading.Event()
    local = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def never_pasted():
        stdin_open.wait(10)
        raise EOFError

    def browser(url, states=(None,)):
        sent = query(url)
        other = urlsplit(sent["redirect_uri"])._replace(path="/elsewhere").geturl()
        with pytest.raises(urllib.error.HTTPError):  # only the callback path is served
            local.open(f"{other}?code=x&state={sent['state']}", timeout=5)
        for state in states:
            target = f"{sent['redirect_uri']}?code=looped&state={state or sent['state']}"
            with local.open(f"{target}&client_id={ISSUED}", timeout=5) as page:
                assert page.status == 200 and b"looped" not in page.read()

    try:
        record = openai_oauth.login(
            port=free_port(), read_line=never_pasted, write=lambda text: None, browser=browser,
            timeout_s=10,
        )  # fmt: skip
        assert endpoint.forms[0]["code"] == "looped" and record.access_token == "access-1"
        # Any local page or process can reach the listener. A request without this attempt's
        # state is ignored: it neither completes the sign-in nor ends it for the real one.
        endpoint.replies.append(issued("access-2", "refresh-2"))
        record = openai_oauth.login(
            port=free_port(), read_line=never_pasted, write=shown.append,
            browser=lambda url: browser(url, states=("forged", "forged-again", None)),
            timeout_s=10,
        )  # fmt: skip
        assert len(endpoint.forms) == 2 and record.access_token == "access-2"
        assert sum("Ignored a response" in text for text in shown) == 1
        before = path.read_bytes()
        with pytest.raises(openai_oauth.OAuthError, match="timed out"):
            openai_oauth.login(
                port=free_port(), read_line=never_pasted, write=lambda text: None,
                browser=lambda url: browser(url, states=("forged",)), timeout_s=0.5,
            )  # fmt: skip
        assert len(endpoint.forms) == 2 and path.read_bytes() == before
    finally:
        stdin_open.set()


def test_login_cli_passes_its_flags_and_reports_failure_safely(path, monkeypatch, capsys):
    with pytest.raises(openai_oauth.OAuthError):  # checked before anything is opened
        openai_oauth.login(port=70000)
    calls = []

    def login(**kwargs):
        calls.append(kwargs)
        if len(calls) == 2:
            raise openai_oauth.OAuthError("Sign-in timed out; nothing was saved.")

    monkeypatch.setattr(openai_oauth, "login", login)
    assert main(["auth", "openai-login", "--no-browser", "--port", "50123"]) == 0
    assert "Signed in" in capsys.readouterr().out
    assert main(["auth", "openai-login"]) != 0
    assert capsys.readouterr().err.strip() == "Sign-in timed out; nothing was saved."
    assert calls == [{"open_browser": False, "port": 50123}, {"open_browser": True, "port": None}]


def expiring(credentials, seconds):
    record = openai_oauth.Credentials(
        ext_agent_host_id=credentials.ext_agent_host_id,
        client_id=credentials.client_id,
        access_token=credentials.access_token,
        refresh_token=credentials.refresh_token,
        expires_at=time.time() + seconds,
    )
    openai_oauth.save_credentials(record)
    return record


def test_access_token_is_refreshed_inside_the_last_minute_only(path, credentials, endpoint):
    with pytest.raises(openai_oauth.OAuthError, match="uv run run-plan auth openai-login"):
        openai_oauth.get_access_token()
    assert not path.parent.exists()  # asking while signed out creates nothing

    expiring(credentials, 600)
    assert openai_oauth.get_access_token() == "access-canary"
    assert endpoint.forms == []

    expiring(credentials, 59)
    endpoint.replies.append(issued("access-2", "refresh-2"))
    before = time.time()
    assert openai_oauth.get_access_token() == "access-2"
    assert endpoint.forms == [
        {
            "grant_type": "refresh_token",
            "client_id": "test-client",
            "refresh_token": "refresh-canary",
            "resource": "https://api.openai.com/v1",
        }
    ]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    record = saved(path)
    assert (record["access_token"], record["refresh_token"]) == ("access-2", "refresh-2")
    assert record["client_id"] == "test-client"
    assert record["ext_agent_host_id"] == credentials.ext_agent_host_id
    assert before + 3600 <= record["expires_at"] <= time.time() + 3600
    assert openai_oauth.get_access_token() == "access-2" and len(endpoint.forms) == 1


def test_concurrent_callers_share_one_refresh(path, credentials, monkeypatch):
    expiring(credentials, -5)
    forms = []

    def rotate(request):
        form = parse_qs(request.content.decode())
        forms.append(form)
        time.sleep(0.05)  # hold the refresh open while the other callers arrive
        if form["refresh_token"] != ["refresh-canary"] or len(forms) > 1:
            return httpx.Response(400, json={"error": "refresh_token_reused"})
        return httpx.Response(200, json=issued("access-2", "refresh-2")[1])

    monkeypatch.setattr(openai_oauth, "_token_transport", httpx.MockTransport(rotate))
    start = threading.Barrier(8)
    results = []

    def call():
        start.wait(5)
        try:
            results.append(openai_oauth.get_access_token())
        except Exception as exc:
            results.append(exc)

    threads = [threading.Thread(target=call) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert results == ["access-2"] * 8
    assert len(forms) == 1 and saved(path)["refresh_token"] == "refresh-2"


def test_unrefreshable_sign_in_asks_for_login_and_keeps_the_registration(
    path, credentials, endpoint
):
    # A passing outage does not cost a still-valid token or the saved credentials.
    expiring(credentials, 30)
    before = path.read_bytes()
    endpoint.replies.append((503, {"error": "temporarily_unavailable"}))
    assert openai_oauth.get_access_token() == "access-canary"
    expiring(credentials, -1)
    before = path.read_bytes()
    endpoint.replies.append((503, {"detail": "refresh-canary"}))
    with pytest.raises(openai_oauth.OAuthError, match="uv run run-plan auth openai-login") as busy:
        openai_oauth.get_access_token()
    assert busy.value.retryable and "canary" not in str(busy.value)
    assert path.read_bytes() == before

    # A retired refresh token is dropped; the issued client and host ID remain for login.
    endpoint.replies.append((400, {"error": "invalid_grant", "error_description": "x"}))
    with pytest.raises(openai_oauth.OAuthError, match="uv run run-plan auth openai-login") as dead:
        openai_oauth.get_access_token()
    assert not dead.value.retryable
    assert saved(path) == {
        "ext_agent_host_id": credentials.ext_agent_host_id,
        "client_id": "test-client",
        "access_token": None,
        "refresh_token": None,
        "expires_at": None,
    }
    with pytest.raises(openai_oauth.OAuthError, match="uv run run-plan auth openai-login"):
        openai_oauth.get_access_token()
    assert len(endpoint.forms) == 3  # signed out: no further refresh attempt
    resent = query(openai_oauth.begin_login("http://127.0.0.1:1455/auth/callback").authorization_url)
    assert resent["client_id"] == "test-client" and "agent_name_hint" not in resent


# --- provider config ------------------------------------------------------------------------


def test_oauth_provider_preset_needs_no_api_key(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    preset = json.loads(OAUTH_PRESET.read_text())
    sibling = json.loads((ROOT / "providers" / "openai-gpt-6.2-sol.json").read_text())
    assert preset == {**sibling, "auth_mode": "openai_oauth"}

    config = load_model_config(OAUTH_PRESET, {})
    assert (config.auth_mode, config.api_key, config.base_url) == (
        "openai_oauth", "", "https://api.openai.com/v1",
    )  # fmt: skip
    # A key in the environment or passed for the run is neither kept nor sent.
    keyed = load_model_config(OAUTH_PRESET, {"OPENAI_API_KEY": "sk-env"}, api_key_override="sk-x")
    assert keyed.api_key == "" and keyed == config
    # Paired refusal: the same file without auth_mode still requires its key.
    with pytest.raises(ConfigError, match="OPENAI_API_KEY"):
        load_model_config(ROOT / "providers" / "openai-gpt-6.2-sol.json", {})
    assert load_model_config(ROOT / "providers" / "openai-gpt-6.2-sol.json", {
        "OPENAI_API_KEY": "sk-env"
    }).auth_mode == "api_key"  # fmt: skip

    def provider(**changes):
        document = {**preset, **changes}
        target = tmp_path / "provider.json"
        target.write_text(json.dumps({k: v for k, v in document.items() if v is not None}))
        return load_model_config(target, {})

    assert provider(api_key_env=None).api_key_env == ""
    assert provider(api_key_env="").auth_mode == "openai_oauth"
    for refused in (
        {"auth_mode": "chatgpt"},
        {"auth_mode": 1},
        {"auth_mode": "api_key"},  # no key in the environment
        {"auth_mode": "api_key", "api_key_env": None},
        {"base_url": "https://proxy.example.test/v1"},  # the token goes to OpenAI only
        {"base_url": "http://api.openai.com/v1"},
        {"api_format": "anthropic"},
        {"max_output_tokens": 1000},
        {"api_key_env": "NOT-A-NAME"},
        {"api_key_env": 7},
    ):
        with pytest.raises(ConfigError):
            provider(**refused)
    with pytest.raises(ConfigError):
        ModelConfig(auth_mode="openai_oauth")  # default base_url is a local server

    capsys.readouterr()
    experiment = tmp_path / "experiment.json"
    experiment.write_text(
        json.dumps(
            {
                "schema_version": "experiment-1",
                "name": "oauth-check",
                "provider_file": str(OAUTH_PRESET),
                "target": {
                    "base_url": "http://127.0.0.1:8080/",
                    "allowed_hosts": ["127.0.0.1:8080"],
                },
                "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
                "output": {"dir": str(tmp_path / "out")},
                "objective": "Baseline check.",
            }
        )
    )
    assert main(["check", str(experiment)]) == 0
    checked = json.loads(capsys.readouterr().out)
    assert checked["provider_file"].endswith("openai-gpt-6.2-sol-oauth.json")


# --- model client ---------------------------------------------------------------------------

RESPONSE = {
    "id": "resp_test",
    "object": "response",
    "created_at": 0,
    "model": "gpt-6.2-sol",
    "status": "completed",
    "parallel_tool_calls": True,
    "tool_choice": "auto",
    "tools": [],
    "output": [
        {
            "id": "msg_test",
            "type": "message",
            "role": "assistant",
            "status": "completed",
            "content": [{"type": "output_text", "text": "hello", "annotations": []}],
        }
    ],
    "usage": {
        "input_tokens": 900,
        "output_tokens": 3,
        "total_tokens": 903,
        "input_tokens_details": {"cached_tokens": 640, "cache_write_tokens": 0},
        "output_tokens_details": {"reasoning_tokens": 1},
    },
}
TOOL = {
    "type": "function",
    "function": {
        "name": "inspect",
        "description": "Inspect a URL",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}},
    },
}


def stream(*events):
    text = "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events)
    return {"content": text.encode(), "headers": {"content-type": "text/event-stream"}}


def completed(**changes):
    return stream(
        {"type": "response.created", "sequence_number": 0, "response": {**RESPONSE, "output": []}},
        {"type": "response.completed", "sequence_number": 1, "response": {**RESPONSE, **changes}},
    )


class ResponsesAPI:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        status, reply = self.replies.pop(0)
        return type(request).__module__.startswith("httpx2") and httpx2.Response(
            status, **reply
        ) or httpx.Response(status, **reply)


def oauth_client(api, **kwargs):
    sdk = openai.OpenAI(
        api_key="sdk-default-key",
        base_url="https://api.openai.com/v1",
        http_client=httpx.Client(transport=httpx.MockTransport(api)),
        max_retries=0,
    )
    return OpenAICompatClient(load_model_config(OAUTH_PRESET, {}), client=sdk, **kwargs)


def test_responses_requests_carry_the_current_token_and_record_usage(
    path, credentials, endpoint, monkeypatch
):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-environment-canary")
    expiring(credentials, 600)
    api = ResponsesAPI((200, completed()), (200, completed()))
    client = oauth_client(api)
    history = [
        Message("system", "rules"),
        Message("user", "go"),
        Message("assistant", "", (ToolCall("call_1", "inspect", {"url": "https://a.test"}),)),
        Message("tool", "ok", tool_call_id="call_1"),
    ]
    first = client.complete(history, [TOOL])
    # The token nears expiry mid-run: the next request refreshes and carries the new one.
    expiring(credentials, 30)
    endpoint.replies.append(issued("access-2", "refresh-2"))
    second = client.complete([Message("user", "again")], [])

    assert [request.headers["authorization"] for request in api.requests] == [
        "Bearer access-canary",
        "Bearer access-2",
    ]
    assert {str(request.url) for request in api.requests} == {
        "https://api.openai.com/v1/responses"
    }
    assert len(endpoint.forms) == 1 and saved(path)["access_token"] == "access-2"
    for result in (first, second):
        assert result.message.content == "hello"
        assert result.usage == {
            "prompt_tokens": 900,
            "completion_tokens": 3,
            "total_tokens": 903,
            "cached_tokens": 640,
        }
    assert client.exchange_api_key == "access-2"

    sent = json.loads(api.requests[0].content)
    assert (sent["stream"], sent["store"], sent["model"]) == (True, False, "gpt-6.2-sol")
    assert not {"temperature", "max_output_tokens", "previous_response_id"} & set(sent)
    assert sent["input"] == [
        {"type": "message", "role": "developer", "content": "rules"},
        {"type": "message", "role": "user", "content": "go"},
        {
            "type": "function_call",
            "call_id": "call_1",
            "name": "inspect",
            "arguments": '{"url": "https://a.test"}',
            "namespace": "base_harness",
        },
        {"type": "function_call_output", "call_id": "call_1", "output": "ok"},
    ]
    (namespace,) = sent["tools"]
    assert (namespace["type"], namespace["name"]) == ("namespace", "base_harness")
    assert namespace["tools"] == [{"type": "function", "strict": False, **TOOL["function"]}]
    assert client.estimate_payload_bytes(history, [TOOL]) == len(
        json.dumps(sent, ensure_ascii=False).encode()
    )


def test_api_key_requests_are_unchanged_by_the_oauth_request_shape():
    api = ResponsesAPI((200, {"json": RESPONSE}))
    sdk = openai.OpenAI(
        api_key="sk-plain",
        base_url="https://api.openai.com/v1",
        http_client=httpx.Client(transport=httpx.MockTransport(api)),
        max_retries=0,
    )
    config = ModelConfig(base_url="https://api.openai.com/v1", model="m", api_key="sk-plain")
    result = OpenAICompatClient(config, client=sdk).complete([Message("system", "rules")], [TOOL])
    assert result.usage["cached_tokens"] == 640
    assert api.requests[0].headers["authorization"] == "Bearer sk-plain"
    assert json.loads(api.requests[0].content) == {
        "model": "m",
        "input": [{"type": "message", "role": "system", "content": "rules"}],
        "store": False,
        "reasoning": {"effort": "none"},
        "temperature": 0.0,
        "tools": [{"type": "function", "strict": False, **TOOL["function"]}],
    }


def test_client_without_a_usable_sign_in_fails_before_and_during_a_run(
    path, credentials, endpoint
):
    api = ResponsesAPI()
    with pytest.raises(ConfigError, match="uv run run-plan auth openai-login"):
        oauth_client(api)

    expiring(credentials, 600)
    client = oauth_client(api)
    # Revoked while running: the refresh is refused, no request is sent, nothing is retried.
    expiring(credentials, -1)
    endpoint.replies.append((400, {"error": "invalid_grant"}))
    with pytest.raises(ModelError, match="uv run run-plan auth openai-login") as revoked:
        client.complete([Message("user", "go")], [])
    assert not revoked.value.retryable and api.requests == [] and len(endpoint.forms) == 1

    # A provider error that echoes the token is reported without it.
    expiring(credentials, 600)
    api.replies.append(
        (401, {"json": {"error": {"message": "bad token access-canary", "code": "invalid"}}})
    )
    with pytest.raises(ModelError, match="uv run run-plan auth openai-login") as rejected:
        client.complete([Message("user", "go")], [])
    assert "access-canary" not in str(rejected.value) and "[redacted]" in str(rejected.value)


@pytest.mark.parametrize(
    ("events", "retryable", "requests"),
    [
        (
            [{"type": "response.failed", "sequence_number": 1, "response": {
                **RESPONSE, "status": "failed", "output": [],
                "error": {"code": "subscription_sharing_usage_limit_exceeded", "message": "x"},
            }}],
            False, 1,
        ),
        (
            [{"type": "response.failed", "sequence_number": 1, "response": {
                **RESPONSE, "status": "failed", "output": [],
                "error": {"code": "subscription_sharing_usage_unavailable", "message": "x"},
            }}],
            True, 2,
        ),
        # A stream cut before its terminal event is not a completed response.
        ([{"type": "response.created", "sequence_number": 0, "response": RESPONSE}], True, 2),
    ],
    ids=["usage-limit", "usage-unavailable", "truncated"],
)  # fmt: skip
def test_streamed_failures_are_not_completions(path, credentials, events, retryable, requests):
    expiring(credentials, 600)
    api = ResponsesAPI(*[(200, stream(*events))] * 2)
    client = oauth_client(api, sleep=lambda delay: None)
    object.__setattr__(client._config, "max_retries", 1)
    with pytest.raises(ModelError) as failure:
        client.complete([Message("user", "go")], [])
    assert failure.value.retryable is retryable and len(api.requests) == requests


def test_plan_usage_limit_over_http_is_not_retried(path, credentials):
    expiring(credentials, 600)

    def refused(code):
        return 429, {"json": {"error": {"message": "refused", "code": code}}}

    api = ResponsesAPI(
        refused("subscription_sharing_usage_limit_exceeded"),
        refused("rate_limit_exceeded"),
        (200, completed()),
    )
    client = oauth_client(api, sleep=lambda delay: None)
    # The plan is used up: no backoff will help, and the user is pointed at their usage page.
    with pytest.raises(ModelError, match="chatgpt.com/settings/usage") as limit:
        client.complete([Message("user", "go")], [])
    assert not limit.value.retryable and len(api.requests) == 1
    # An ordinary rate limit is still waited out.
    assert client.complete([Message("user", "go")], []).message.content == "hello"
    assert len(api.requests) == 3


def test_document_analysis_refuses_an_oauth_provider(tmp_path, monkeypatch):
    from base_harness.ui_document_analysis import load_analysis_provider

    # That client sends config.api_key itself; with a sign-in provider it has none to send.
    monkeypatch.setenv("OPENAI_API_KEY", "sk-analysis-key")
    preset = json.loads(OAUTH_PRESET.read_text())
    keyed = tmp_path / "keyed.json"
    keyed.write_text(json.dumps({k: v for k, v in preset.items() if k != "auth_mode"}))
    oauth = tmp_path / "oauth.json"
    oauth.write_text(json.dumps(preset))
    assert load_analysis_provider(keyed, ()).api_key == "sk-analysis-key"
    with pytest.raises(ConfigError, match="Invalid analysis provider configuration"):
        load_analysis_provider(oauth, ())


def test_captured_oauth_exchange_is_recorded_whole_without_the_token(
    path, credentials, endpoint, tmp_path
):
    expiring(credentials, 30)
    endpoint.replies.append(issued("access-token-two", "refresh-2"))
    api = ResponsesAPI((200, completed()))
    client = OpenAICompatClient(load_model_config(OAUTH_PRESET, {}), capture_transport=True)
    try:
        client._client._client._transport = httpx2.MockTransport(api)
        run_dir = tmp_path / "run"
        capture = ExchangeCapture(run_dir)
        audited = ExchangeCapture.bind(client, capture)
        assert capture.keys == ("access-token-two",)  # constructed after the first refresh
        expiring(
            openai_oauth.Credentials(
                ext_agent_host_id=credentials.ext_agent_host_id, client_id="test-client",
                access_token="access-token-two", refresh_token="refresh-2", expires_at=0,
            ),
            30,
        )  # fmt: skip
        endpoint.replies.append(issued("access-token-three", "refresh-3"))
        assert audited.complete([Message("user", "access-token-three")], []).usage[
            "cached_tokens"
        ] == 640
    finally:
        client.close()
    # The owned SDK client's placeholder key never reaches the wire.
    assert api.requests[0].headers["authorization"] == "Bearer access-token-three"
    assert set(capture.keys) == {"access-token-two", "access-token-three"}
    (database,) = (run_dir / "private").glob("*.sqlite3")
    with sqlite3.connect(database) as db:
        state, status, request_body, response_body, normalized = db.execute(
            "SELECT response_state, http_status, request_body, response_body, "
            "normalized_response FROM attempts"
        ).fetchone()
    assert (state, status) == ("received", 200) and normalized is not None
    assert b"response.completed" in bytes(response_body)
    # A token refreshed after binding is still masked where the model input repeated it.
    assert b"access-token-three" not in bytes(request_body)


def test_captured_oauth_stream_without_content_type_header_is_recorded(tmp_path):
    """Gateways may omit Content-Type on chunked SSE responses; capture still reads the stream."""

    def handler(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, content=completed()["content"])

    client = OpenAICompatClient(
        load_model_config(OAUTH_PRESET, {}),
        capture_transport=True,
        access_token=lambda: "access-token-no-ct",
    )
    try:
        client._client._client._transport = httpx2.MockTransport(handler)
        run_dir = tmp_path / "run_no_ct"
        capture = ExchangeCapture(run_dir)
        audited = ExchangeCapture.bind(client, capture)
        result = audited.complete([Message("user", "ping")], [])
        assert result.message.content == "hello"
        assert result.usage["cached_tokens"] == 640
    finally:
        client.close()
    (database,) = (run_dir / "private").glob("*.sqlite3")
    with sqlite3.connect(database) as db:
        state, status, response_body, normalized = db.execute(
            "SELECT response_state, http_status, response_body, normalized_response FROM attempts"
        ).fetchone()
    assert (state, status) == ("received", 200) and normalized is not None
    assert b"response.completed" in bytes(response_body)
