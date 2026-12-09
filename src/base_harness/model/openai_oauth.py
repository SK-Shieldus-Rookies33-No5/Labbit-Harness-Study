"""OpenAI "Sign in with ChatGPT" for a locally run tool: login, refresh, private storage.

Follows OpenAI's published flow for open-source clients
(https://developers.openai.com/siwc/token-sharing-open-source): an OAuth 2.0 public client
with PKCE that registers through `dynamic_agent_client`, is issued its own client ID in the
callback, and then calls `https://api.openai.com/v1` with the access token as the bearer
credential. Nothing here raises or prints a token, a code, a verifier or a provider body.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import stat
import threading
import time
import webbrowser
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from uuid import UUID, uuid4

import httpx

from base_harness.errors import HarnessError

AUTHORIZE_URL = "https://auth.openai.com/api/accounts/authorize"
TOKEN_URL = "https://auth.openai.com/api/accounts/oauth/token"
# The `revocation_endpoint` of https://auth.openai.com/.well-known/openid-configuration.
REVOCATION_URL = "https://auth.openai.com/api/accounts/oauth/revoke"
RESOURCE = "https://api.openai.com/v1"
SCOPES = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
# The granted scope that lets a request spend the user's ChatGPT plan.
PLAN_SCOPE = "chatgpt.tokens.use.direct"
# First-registration entry point only; never the client ID to save or exchange with.
REGISTRATION_CLIENT_ID = "dynamic_agent_client"
AGENT_NAME_HINT = "base-harness"
CALLBACK_HOST = "127.0.0.1"
CALLBACK_PATH = "/auth/callback"
DEFAULT_CALLBACK_PORT = 1455
REFRESH_MARGIN_S = 60
LOGIN_COMMAND = "uv run run-plan auth openai-login"

# Refresh failures after which the saved refresh token can never work again.
_DEAD_REFRESH_CODES = frozenset(
    {
        "invalid_grant",
        "invalid_refresh_token",
        "token_expired",
        "refresh_token_expired",
        "refresh_token_invalidated",
        "refresh_token_reused",
    }
)
_SAFE_CODE = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
_token_transport: httpx.BaseTransport | None = None  # replaced by tests; None is the network
_REVOKE_ATTEMPTS = 3
_revoke_backoff_s = 0.5  # times the attempt number, between revocation attempts
_thread_lock = threading.RLock()


class OAuthError(HarnessError):
    """A safe-to-display credential error. `retryable` marks a failure that may pass."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


class _ForeignResponse(OAuthError):
    """A callback that is not this attempt's: wrong address or `state`. Nothing was used."""


class _TokenEndpointError(OAuthError):
    def __init__(self, status: int, code: str | None) -> None:
        self.code = code
        super().__init__(
            f"The OpenAI token endpoint refused the request ({code or f'HTTP {status}'}).",
            retryable=status == 429 or status >= 500,
        )


@dataclass(frozen=True, slots=True, repr=False)
class Credentials:
    ext_agent_host_id: str = field(default_factory=lambda: str(uuid4()))
    client_id: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    expires_at: float | None = None

    def __post_init__(self) -> None:
        try:
            if UUID(self.ext_agent_host_id).version != 4:
                raise ValueError
            # A registration (issued client ID) outlives its tokens, so a later login reuses
            # it; tokens are all-or-none and never exist without their client ID.
            if self.client_id is not None and (
                not isinstance(self.client_id, str)
                or not self.client_id
                or self.client_id == REGISTRATION_CLIENT_ID
            ):
                raise ValueError
            if any(
                value is not None
                for value in (self.access_token, self.refresh_token, self.expires_at)
            ):
                if not all(
                    isinstance(value, str) and value
                    for value in (self.client_id, self.access_token, self.refresh_token)
                ):
                    raise ValueError
                if type(self.expires_at) not in (int, float):
                    raise ValueError
                datetime.fromtimestamp(self.expires_at, UTC)
        except (AttributeError, TypeError, ValueError, OSError, OverflowError):
            raise OAuthError("Invalid OAuth credential record.") from None


def credential_path() -> Path:
    override = os.environ.get("HARNESS_OPENAI_OAUTH_FILE")
    return (
        Path(override).expanduser()
        if override
        else (Path.home() / ".config" / "base-harness" / "openai-oauth.json")
    )


@contextmanager
def _directory(path: Path, *, create: bool = False) -> Iterator[int]:
    try:
        if create:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise OAuthError("OAuth credential directory must be controlled by its owner.")
            yield fd
        finally:
            os.close(fd)
    except FileNotFoundError:
        raise
    except OSError:
        raise OAuthError("Cannot access the private OAuth credential file.") from None


def _check_file(info: os.stat_result) -> None:
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1
    ):
        raise OAuthError("OAuth credentials require an owner-only regular file with mode 0600.")


def save_credentials(record: Credentials) -> None:
    path = credential_path()
    with _directory(path, create=True) as directory:
        with suppress(FileNotFoundError):
            _check_file(os.stat(path.name, dir_fd=directory, follow_symlinks=False))
        temporary = f".oauth-{uuid4().hex}.tmp"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                os.fchmod(stream.fileno(), 0o600)
                json.dump(asdict(record), stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            with suppress(FileNotFoundError):
                os.unlink(temporary, dir_fd=directory)


def load_credentials() -> Credentials | None:
    """The saved record, or None when there is no credential file."""
    path = credential_path()
    try:
        with _directory(path) as directory:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            with os.fdopen(fd, "rb") as stream:
                _check_file(os.fstat(stream.fileno()))
                data = json.load(stream)
                if not isinstance(data, dict) or "ext_agent_host_id" not in data:
                    raise ValueError
                return Credentials(**data)
    except FileNotFoundError:
        return None
    except (ValueError, TypeError, RecursionError):
        raise OAuthError("Invalid OAuth credential record.") from None


def credential_status() -> dict:
    path = credential_path()
    status = {"credential_file": str(path), "status": "logged_out"}
    record = load_credentials()
    if record is None:
        return status
    if record.expires_at is not None:
        status.update(
            status="logged_in" if record.expires_at > time.time() else "access_token_expired",
            client_id="[redacted]",
            expires_at=datetime.fromtimestamp(record.expires_at, UTC).isoformat(),
        )
    return status


def logout(*, forget_registration: bool = False) -> bool:
    """Sign out on this host. False when OpenAI did not confirm ending the session.

    The renewable session is revoked (best effort) and the tokens are cleared either way.
    The host ID always stays, and so does the issued client ID unless `forget_registration`,
    so the next login reauthorizes the same registration instead of creating another.
    """
    if load_credentials() is None:
        return True
    with _exclusive():
        record = load_credentials()
        if record is None:
            return True
        revoked = record.refresh_token is None or _revoke(record)
        save_credentials(
            Credentials(
                ext_agent_host_id=record.ext_agent_host_id,
                client_id=None if forget_registration else record.client_id,
            )
        )
        return revoked


@contextmanager
def _exclusive() -> Iterator[None]:
    """One writer of the token set at a time, across threads and processes.

    A refresh rotates the refresh token, so two refreshes racing from one saved record would
    leave the loser holding a token the provider has already retired.
    """
    import fcntl  # POSIX only; importing this module must not require it

    path = credential_path()
    with _thread_lock, _directory(path, create=True) as directory:
        fd = os.open(
            f"{path.name}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=directory
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def _post_form(url: str, form: dict[str, str]) -> httpx.Response:
    try:
        with httpx.Client(transport=_token_transport, timeout=30.0) as client:
            return client.post(url, data=form, headers={"Accept": "application/json"})
    except httpx.HTTPError:
        raise OAuthError("Could not reach the OpenAI token endpoint.", retryable=True) from None


def _revoke(record: Credentials) -> bool:
    """Ask OpenAI to end the renewable session; True once it confirms with HTTP 200."""
    form = {
        "token": record.refresh_token,
        "token_type_hint": "refresh_token",
        "client_id": record.client_id,
    }
    for attempt in range(_REVOKE_ATTEMPTS):
        if attempt:
            time.sleep(_revoke_backoff_s * attempt)
        try:
            status = _post_form(REVOCATION_URL, form).status_code
        except OAuthError:
            continue
        if status == 200:
            return True
        if status != 429 and status < 500:
            return False
    return False


def _token_request(form: dict[str, str]) -> dict:
    response = _post_form(TOKEN_URL, form)
    try:
        body = response.json()
    except ValueError:
        body = None
    if response.status_code == 200 and isinstance(body, dict):
        return body
    error = body.get("error") if isinstance(body, dict) else None
    code = error.get("code") if isinstance(error, dict) else error
    raise _TokenEndpointError(
        response.status_code, code if isinstance(code, str) and _SAFE_CODE.match(code) else None
    )


def _issued_tokens(body: dict, *, refresh_token: str | None = None) -> tuple[str, str, float]:
    """(access token, refresh token, expires_at); `refresh_token` is kept if none is issued."""
    access = body.get("access_token")
    refresh = body.get("refresh_token", refresh_token)
    lifetime = body.get("expires_in")
    token_type = body.get("token_type", "Bearer")
    if (
        not isinstance(access, str)
        or not access
        or not isinstance(refresh, str)
        or not refresh
        or type(lifetime) not in (int, float)
        or not 0 < lifetime <= 366 * 86400
        or not isinstance(token_type, str)
        or token_type.lower() != "bearer"
    ):
        raise OAuthError("The OpenAI token endpoint returned a malformed token response.")
    return access, refresh, time.time() + lifetime


def _usable(record: Credentials | None) -> bool:
    return (
        record is not None
        and record.expires_at is not None
        and record.expires_at - REFRESH_MARGIN_S > time.time()
    )


def get_access_token() -> str:
    """The bearer token for `RESOURCE`, refreshed when it expires within a minute.

    Safe to call before every request from any thread or process: the saved record is
    re-read each time, so a token another process refreshed is picked up, and a refresh and
    its 0600 atomic save happen under one lock. Raises OAuthError naming the login command
    when there is no sign-in or it can no longer be refreshed.
    """
    signed_out = OAuthError(f"Not signed in with ChatGPT. Run '{LOGIN_COMMAND}'.")
    record = load_credentials()
    if record is None or record.refresh_token is None:
        raise signed_out
    if _usable(record):
        return record.access_token
    with _exclusive():
        record = load_credentials()
        if record is None or record.refresh_token is None:
            raise signed_out
        if _usable(record):
            return record.access_token
        try:
            body = _token_request(
                {
                    "grant_type": "refresh_token",
                    "client_id": record.client_id,
                    "refresh_token": record.refresh_token,
                    "resource": RESOURCE,
                }
            )
            access, refresh, expires_at = _issued_tokens(body, refresh_token=record.refresh_token)
        except OAuthError as exc:
            if isinstance(exc, _TokenEndpointError) and exc.code in _DEAD_REFRESH_CODES:
                # Drop the dead tokens; the registration stays for the next login.
                save_credentials(
                    Credentials(
                        ext_agent_host_id=record.ext_agent_host_id, client_id=record.client_id
                    )
                )
                raise OAuthError(
                    f"The ChatGPT sign-in expired or was revoked. Run '{LOGIN_COMMAND}'."
                ) from None
            if exc.retryable and record.expires_at > time.time():
                return record.access_token  # still valid; the next call tries again
            raise OAuthError(
                f"Could not refresh the ChatGPT sign-in: {exc} Retry, or run '{LOGIN_COMMAND}'.",
                retryable=exc.retryable,
            ) from None
        save_credentials(
            Credentials(
                ext_agent_host_id=record.ext_agent_host_id,
                client_id=record.client_id,
                access_token=access,
                refresh_token=refresh,
                expires_at=expires_at,
            )
        )
        return access


@dataclass(frozen=True, slots=True, repr=False)
class PendingLogin:
    """One authorization attempt; its secrets stay in memory and are never persisted."""

    authorization_url: str
    redirect_uri: str
    state: str
    nonce: str
    code_verifier: str
    ext_agent_host_id: str
    client_id: str | None  # the issued ID being reauthorized; None while registering


def callback_uri(port: int) -> str:
    if type(port) is not int or not 0 < port < 65536:
        raise OAuthError("The callback port must be between 1 and 65535.")
    return f"http://{CALLBACK_HOST}:{port}{CALLBACK_PATH}"


def begin_login(redirect_uri: str) -> PendingLogin:
    """Build the authorization request, persisting this host's ID before its first use."""
    try:
        expected = callback_uri(urlsplit(redirect_uri).port or 0)
    except (ValueError, OAuthError):
        expected = None
    if redirect_uri != expected:
        raise OAuthError(f"redirect_uri must be http://{CALLBACK_HOST}:<port>{CALLBACK_PATH}.")
    with _exclusive():
        record = load_credentials()
        if record is None:
            record = Credentials()
            save_credentials(record)
    state, nonce, verifier = (secrets.token_urlsafe(size) for size in (32, 32, 64))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
    params = {"client_id": record.client_id or REGISTRATION_CLIENT_ID}
    if record.client_id is None:
        params["agent_name_hint"] = AGENT_NAME_HINT
    params.update(
        ext_agent_host_id=f"urn:uuid:{UUID(record.ext_agent_host_id)}",
        response_type="code",
        redirect_uri=redirect_uri,
        scope=SCOPES,
        resource=RESOURCE,
        state=state,
        nonce=nonce,
        code_challenge_method="S256",
        code_challenge=challenge.rstrip(b"=").decode("ascii"),
    )
    return PendingLogin(
        authorization_url=f"{AUTHORIZE_URL}?{urlencode(params, quote_via=quote)}",
        redirect_uri=redirect_uri,
        state=state,
        nonce=nonce,
        code_verifier=verifier,
        ext_agent_host_id=record.ext_agent_host_id,
        client_id=record.client_id,
    )


def _authorization_result(pending: PendingLogin, callback: str) -> tuple[str, str]:
    """(code, client ID to exchange with) from the full callback URL, or OAuthError.

    `state` is checked before anything else in the response is believed, including an error.
    """
    refused = _ForeignResponse(
        "The sign-in response does not belong to this login; nothing was saved."
    )
    try:
        received = urlsplit(callback.strip())
        expected = urlsplit(pending.redirect_uri)
        if (received.scheme, received.netloc, received.path) != (
            expected.scheme,
            expected.netloc,
            expected.path,
        ):
            raise refused
        params = parse_qs(received.query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        raise refused from None
    if any(len(params.get(key, ())) > 1 for key in ("state", "error", "code", "client_id")):
        raise refused
    state = params.get("state", [""])[0]
    if not state or not hmac.compare_digest(state.encode(), pending.state.encode()):
        raise refused
    if "error" in params:
        error = params["error"][0]
        raise OAuthError(
            f"Sign-in was not authorized ({error if _SAFE_CODE.match(error) else 'error'})."
        )
    code = params.get("code", [""])[0]
    if not code:
        raise OAuthError("The sign-in response has no authorization code; nothing was saved.")
    issued = params.get("client_id", [None])[0]
    if pending.client_id is None:
        if not issued or issued == REGISTRATION_CLIENT_ID:
            raise OAuthError("Registration is incomplete: no client ID was issued.")
        return code, issued
    if issued is not None and issued != pending.client_id:
        raise OAuthError("The sign-in response names another client; nothing was saved.")
    return code, pending.client_id


def _check_nonce(id_token: object, nonce: str) -> None:
    """Bind the ID token to this attempt. It arrived from the token endpoint over TLS and
    its identity claims are not used, so its signature is not verified here."""
    if id_token is None:
        return
    try:
        payload = str(id_token).split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        matches = hmac.compare_digest(str(claims["nonce"]).encode(), nonce.encode())
    except (IndexError, KeyError, TypeError, ValueError, binascii.Error, RecursionError):
        matches = False
    if not matches:
        raise OAuthError("The ID token does not belong to this login; nothing was saved.")


def complete_login(pending: PendingLogin, callback: str) -> Credentials:
    """Validate the callback URL, exchange its code and save the sign-in (0600, atomic)."""
    code, client_id = _authorization_result(pending, callback)
    try:
        body = _token_request(
            {
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": code,
                "code_verifier": pending.code_verifier,
                "redirect_uri": pending.redirect_uri,
                "resource": RESOURCE,
            }
        )
    except _TokenEndpointError as exc:
        raise OAuthError(f"{exc} Run '{LOGIN_COMMAND}' again.") from None
    access, refresh, expires_at = _issued_tokens(body)
    _check_nonce(body.get("id_token"), pending.nonce)
    scope = body.get("scope")
    with _exclusive():
        current = load_credentials()
        if (
            current is None
            or current.ext_agent_host_id != pending.ext_agent_host_id
            or current.client_id != pending.client_id
        ):
            raise OAuthError("The saved credentials changed during login; nothing was saved.")
        if not isinstance(scope, str) or PLAN_SCOPE not in scope.split():
            # Keep the registration so enabling plan use later is a reauthorization.
            save_credentials(
                Credentials(ext_agent_host_id=current.ext_agent_host_id, client_id=client_id)
            )
            raise OAuthError(
                "ChatGPT plan usage was not granted, so no tokens were saved. "
                f"Run '{LOGIN_COMMAND}' again and allow it."
            )
        record = Credentials(
            ext_agent_host_id=current.ext_agent_host_id,
            client_id=client_id,
            access_token=access,
            refresh_token=refresh,
            expires_at=expires_at,
        )
        save_credentials(record)
        return record


class _CallbackHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        found = urlsplit(self.path).path == CALLBACK_PATH
        if found:
            port = self.server.server_address[1]
            self.server.callbacks.put(f"http://{CALLBACK_HOST}:{port}{self.path}")
        body = b"Sign-in response received. Return to the terminal." if found else b"Not found."
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        """The request line carries the authorization code; never log it."""


def _listen(port: int | None, callbacks: queue.Queue[str]) -> ThreadingHTTPServer:
    for candidate in (DEFAULT_CALLBACK_PORT, 0) if port is None else (port,):
        try:
            server = ThreadingHTTPServer((CALLBACK_HOST, candidate), _CallbackHandler)
        except OSError:
            continue
        server.daemon_threads = True
        server.callbacks = callbacks
        return server
    where = f"{CALLBACK_HOST}:{port}" if port is not None else f"{CALLBACK_HOST} (any port)"
    raise OAuthError(f"Cannot listen on {where}; choose another --port.")


def login(
    *,
    open_browser: bool = True,
    port: int | None = None,
    timeout_s: float = 600.0,
    read_line: Callable[[], str] = input,
    write: Callable[[str], None] = print,
    browser: Callable[[str], object] = webbrowser.open,
) -> Credentials:
    """Sign in interactively and save the result.

    The redirect is accepted from whichever arrives first: the loopback listener (a browser
    on this machine) or the full redirected address pasted on `read_line` (a browser on
    another machine, where 127.0.0.1 is not this host). `port=None` tries 1455, then any
    free port. Either way the response must carry this attempt's `state`: anything else
    that reaches the listener or the prompt (any local page or process can send a request to
    the loopback port) is ignored, and the wait continues until `timeout_s`.
    """
    if port is not None:
        callback_uri(port)
    callbacks: queue.Queue[str] = queue.Queue()
    done = threading.Event()
    server = _listen(port, callbacks)
    try:
        pending = begin_login(callback_uri(server.server_address[1]))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        write(
            "Open this address in a browser and continue with ChatGPT:\n\n"
            f"  {pending.authorization_url}\n\n"
            f"Waiting for the sign-in to return to {pending.redirect_uri}.\n"
            "If the browser is on another machine it cannot load that page: copy the full "
            "address it was sent to, paste it here and press Enter."
        )

        def pasted() -> None:
            with suppress(EOFError, OSError, ValueError):
                while not done.is_set():
                    if line := read_line().strip():
                        callbacks.put(line)

        threading.Thread(target=pasted, daemon=True).start()
        if open_browser:
            with suppress(Exception):
                browser(pending.authorization_url)
        deadline = time.monotonic() + timeout_s
        told = False
        while True:
            try:
                callback = callbacks.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                raise OAuthError("Sign-in timed out; nothing was saved.") from None
            try:
                return complete_login(pending, callback)
            except _ForeignResponse:
                if not told:
                    write("Ignored a response that does not belong to this sign-in; waiting.")
                    told = True
    finally:
        done.set()
        threading.Thread(target=server.shutdown, daemon=True).start()
        server.server_close()
