"""Coverage Unlock Slice 3 (ENH-09): `auth_token_tamper_verify` and
`AuthContextStore.inject_variant` (docs/engineering/coverage-unlock-rfc.md sections 3.1-3.7).

Contracts protected here, and who observes a break:

- The verdict table of section 3.4: an operator reads FAIL only when a tampered credential,
  sent alone, was answered as the owner (or as the swapped peer); a rejection identical to the
  unauthenticated control is PASS; anything else is REVIEW with a fixed reason code. Each FAIL
  fixture has a rejecting twin that yields PASS, so an "always FAIL" grader is caught.
- B3 traps (dual carrier, both carriers required, lenient base64 decoder, soft-fail body, a
  model-chosen identity pointer): none may FAIL.
- R1/R2 and sign-off note 1: every forged value is in the run secret index before the tampered
  request leaves; no raw, segment, forged or claim canary appears in tool output, the finding,
  the manifest or the persisted traffic of a closed SQLite store opened from another folder.
- R3: the stored context (headers, jar, lease, identity counters, principal) is byte-identical
  after a call whose responses set cookies.
- R7 / T1 / budget: refusals send nothing and have an allowed twin.
- Attestation: a FAIL is attested as `specialist_verifier` through the real AgentLoop under
  both admission modes; an untrusted spec or a REVIEW is not.

Expected values come from the RFC, not from the implementation. HTTP stays in MockTransport;
the auth and transaction stores, default_tools wiring, executor and guard are real.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import shutil
import sqlite3
from dataclasses import asdict, fields
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_DNS, uuid5

import httpx
import pytest

from base_harness.config import LoopLimits, PolicyConfig, ToolLimits
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import (
    VARIANT_CARRIER_NOT_PRESENT,
    VARIANT_CLAIM_NOT_PRESENT,
    VARIANT_MUTATION_NOT_EFFECTIVE,
    VARIANT_TOKEN_NOT_JWT,
    AuthContextError,
    AuthContextStore,
    CredentialVariant,
)
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.auth.token_tamper import (
    ACCOUNT_CLOSED,
    BASELINE_NOT_ELIGIBLE,
    CHECK_OF_MUTATION,
    CONTEXT_NOT_ELIGIBLE,
    MAX_TAMPERED_REQUESTS_PER_ACCOUNT,
    PEER_NOT_ELIGIBLE,
    TAMPER_BUDGET_EXHAUSTED,
    TAMPER_NOT_ISOLATED,
    AuthTokenTamperSettings,
    Grading,
    Observation,
    grade,
    observe,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import TrafficStore
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    ToolCall,
    ToolContext,
    ToolStatus,
    Verdict,
)
from base_harness.verdict_tiers import policy_from_requirements
from base_harness.worker_profiles import AUTH_TOKEN_TAMPER_TOOL, VerifierRequirements

RUN = "run-enh09"
ORIGIN = "https://bank.test"
ME = ORIGIN + "/api/users/me"
ITEMS = ORIGIN + "/api/items"
WORKER = "tamper-worker"
LOGIN_WORKER = "login-worker"
SERVER_KEY = b"server-hmac-key-for-tests"
CLAIM_CANARY = "CLAIM-CANARY-"
SERVER_COOKIE = "srvsess"  # a session-like name, so even a header context would store it


def principal(account: str) -> str:
    return str(uuid5(NAMESPACE_DNS, "enh09-" + account))


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def lenient(segment: str) -> bytes:
    """A permissive decoder (ignores padding bits), as many servers use."""
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def make_jwt(account: str, *, alg: str = "HS256", signature: bytes | None = None) -> str:
    head = b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = b64(json.dumps({
        "sub": account, "role": "user", "level": 1, "canary": CLAIM_CANARY + account,
    }).encode())
    sig = signature if signature is not None else hmac.digest(
        SERVER_KEY, f"{head}.{body}".encode(), "sha256")
    return f"{head}.{body}.{b64(sig)}"


def cookies_of(request: httpx.Request) -> dict[str, str]:
    jar = SimpleCookie()
    jar.load(request.headers.get("Cookie", ""))
    return {name: morsel.value for name, morsel in jar.items()}


def session_value(account: str) -> str:
    return f"s3ss-{account}-c0ffee42"


class Server:
    """Mock target. Authenticates a bearer JWT (strict HS256 / alg=none accepted / signature
    ignored) and a `sid` session cookie (strict / lenient: ignores the first character), by
    either carrier or by both (`needs_both`)."""

    def __init__(
        self, *, jwt_mode: str = "strict", cookie_mode: str = "strict",
        needs_both: bool = False, invalid_status: int = 401, dynamic: bool = False,
        public_items: bool = False, hidden_items: bool = False, soft_fail: bool = False,
        revoke_on_tamper: bool = False,
    ) -> None:
        self.jwt_mode, self.cookie_mode = jwt_mode, cookie_mode
        self.needs_both, self.invalid_status = needs_both, invalid_status
        self.dynamic, self.public_items, self.hidden_items = dynamic, public_items, hidden_items
        self.soft_fail, self.revoke_on_tamper = soft_fail, revoke_on_tamper
        self.requests: list[httpx.Request] = []
        self.revoked: set[str] = set()
        self.served = 0
        self.on_request: Any = None

    def bearer_account(self, token: str) -> str | None:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        try:
            header, payload = json.loads(lenient(parts[0])), json.loads(lenient(parts[1]))
            signature = lenient(parts[2])
        except ValueError:
            return None
        account = payload.get("sub")
        if self.jwt_mode == "ignore_sig":
            return account
        if self.jwt_mode == "alg_none" and header.get("alg") == "none":
            return account
        expected = hmac.digest(SERVER_KEY, f"{parts[0]}.{parts[1]}".encode(), "sha256")
        if header.get("alg") == "HS256" and hmac.compare_digest(signature, expected):
            return account
        return None

    def cookie_account(self, sid: str) -> str | None:
        for account in ("test1", "test2", "test3"):
            known = session_value(account)
            if sid == known or (self.cookie_mode == "lenient" and sid[1:] == known[1:]):
                return account
        return None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.on_request is not None:
            self.on_request(request)
        bearer = request.headers.get("Authorization", "").removeprefix("Bearer ")
        sid = cookies_of(request).get("sid", "")
        by_bearer = self.bearer_account(bearer) if bearer else None
        by_cookie = self.cookie_account(sid) if sid else None
        if self.needs_both:
            account = by_bearer if by_bearer and by_bearer == by_cookie else None
        else:
            account = by_bearer or by_cookie
        presented = bool(bearer or sid)
        tampered = presented and account is None
        if tampered and self.revoke_on_tamper:
            self.revoked.update({"test1", "test2"})
        if account in self.revoked:
            account = None
        headers = {"Set-Cookie": f"{SERVER_COOKIE}=SERVER-SET-{len(self.requests)}; Path=/"}
        path = request.url.path
        if path == "/api/items" and self.public_items:
            return httpx.Response(200, json={"items": ["public"]}, headers=headers)
        if account is None:
            if path == "/api/items" and self.hidden_items:
                return httpx.Response(404, json={"error": "not found"}, headers=headers)
            if path == "/api/items" and self.soft_fail:
                return httpx.Response(200, json={"guest": True, "version": "1"}, headers=headers)
            status = self.invalid_status if presented else 401
            return httpx.Response(status, json={"error": "unauthorized"}, headers=headers)
        self.served += 1
        if path == "/api/users/me":
            body: dict[str, Any] = {"id": principal(account)}
            if self.dynamic:
                body["served"] = self.served
            return httpx.Response(200, json=body, headers=headers)
        body = {"owner": account, "items": [1, 2]}
        if self.dynamic:
            body["served"] = self.served
        return httpx.Response(200, json=body, headers=headers)

    def sent(self, path: str = "") -> list[httpx.Request]:
        return [r for r in self.requests if not path or r.url.path == path]


class TamperKit:
    """One run: real stores, real default_tools wiring (the tamper tool registered from its
    settings), real executor and guard, the mock server above."""

    def __init__(
        self, tmp_path: Path, server: Server | None = None, *,
        accounts: tuple[str, ...] = ("test1", "test2"), cap: int = 12,
        traffic: TransactionStore | None = None,
    ) -> None:
        self.server = server or Server()
        self.auth = AuthContextStore()
        self.traffic = traffic or TransactionStore()
        self.guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("bank.test",)))
        guard = self.guard
        self.artifacts = tmp_path / "tamper-artifacts"

        def authorize_for(spec: Any) -> Any:
            return lambda method, url, worker: guard.check(
                spec, {"method": method, "url": url}, worker_run_id=worker,
            )

        self.registry = ToolRegistry()
        self.registry.register_all(default_tools(
            self.traffic, ToolLimits(), auth_store=self.auth,
            transport=httpx.MockTransport(self.server),
            param_discover_authorize_for=authorize_for,
            auth_token_tamper=AuthTokenTamperSettings(accounts, cap),
            auth_token_tamper_artifact_root=self.artifacts,
        ))
        self.executor = DefaultToolExecutor(self.registry, self.guard, ToolLimits())
        self.bound: set[str] = set()
        self.contexts: dict[str, str] = {}

    def bind(self, worker: str) -> None:
        if worker not in self.bound:
            self.traffic.bind_worker(worker, RUN)
            self.bound.add(worker)

    def call(self, worker: str, name: str, arguments: dict[str, Any], call_id: str):
        self.bind(worker)
        return self.executor.execute(
            ToolCall(call_id, name, arguments), ToolContext(worker, call_id),
        )

    def login(
        self, account: str, *, bearer: str | None = "", cookie: bool = False,
        extra: dict[str, str] | None = None, publish: bool = True,
    ) -> str:
        """A browser login of `account` bound to RUN, published by one identity GET."""
        self.bind(LOGIN_WORKER)
        context_id = f"ctx-{account}"
        headers = dict(extra or {})
        if bearer is not None:
            headers["Authorization"] = f"Bearer {bearer or make_jwt(account)}"
        if cookie:
            headers["Cookie"] = f"sid={session_value(account)}; theme=dark"
        self.auth.begin_account_login(RUN, ORIGIN, account)
        self.auth.register(context_id, origin=ORIGIN, headers=headers)
        self.auth.finish_account_login(RUN, ORIGIN, account, context_id,
                                       worker_run_id=LOGIN_WORKER)
        if publish:
            result = self.call(LOGIN_WORKER, "auth_context_handoff", {
                "action": "ensure", "origin": ORIGIN, "account_id": account,
            }, f"ensure-{account}")
            assert result.status is ToolStatus.OK, result.content
            assert self.auth.host_verified_principal(context_id) == principal(account)
        self.contexts[account] = context_id
        return context_id

    def baseline(self, account: str, url: str = ME, call_id: str = "base") -> str:
        result = self.call(WORKER, "http_request", {
            "url": url, "auth_context_id": self.contexts[account],
        }, call_id)
        assert result.status is ToolStatus.OK, result.content
        return call_id

    def tamper(self, mutation: str, baseline: str = "base", call_id: str = "t1", **extra: Any):
        return self.call(WORKER, AUTH_TOKEN_TAMPER_TOOL, {
            "baseline_call_id": baseline, "mutation": mutation, **extra,
        }, call_id)


def outcome(result) -> tuple[Verdict, str]:
    assert result.status is ToolStatus.OK, result.content
    (finding,) = result.findings
    assert finding.check in CHECK_OF_MUTATION.values()
    payload = json.loads(result.content)
    assert (payload["verdict"], payload["reason_code"]) == (
        finding.verdict.value, finding.reason_code)
    return finding.verdict, finding.reason_code


def refusal(result) -> str:
    assert result.status is ToolStatus.ERROR, result.content
    return json.loads(result.content)["refused"]


CLAIM_SUB = {"name": "sub", "value_from": "account:test2"}
CLAIM_ROLE = {"name": "role", "value_from": "literal:admin"}


# --------------------------------------------------------------------------- verdict table


@pytest.mark.parametrize(("server", "url", "mutation", "claim", "expected"), [
    # FAIL fixtures, each followed by its rejecting twin (strict server).
    ({"jwt_mode": "alg_none"}, ME, "jwt_alg_none", None,
     (Verdict.FAIL, "TAMPERED_CREDENTIAL_ACCEPTED")),
    ({}, ME, "jwt_alg_none", None, (Verdict.PASS, "TAMPERED_CREDENTIAL_REJECTED")),
    ({"jwt_mode": "ignore_sig"}, ME, "jwt_sig_strip", None,
     (Verdict.FAIL, "TAMPERED_CREDENTIAL_ACCEPTED")),
    ({}, ME, "jwt_sig_strip", None, (Verdict.PASS, "TAMPERED_CREDENTIAL_REJECTED")),
    ({"jwt_mode": "ignore_sig"}, ITEMS, "jwt_sig_corrupt", None,
     (Verdict.FAIL, "TAMPERED_CREDENTIAL_ACCEPTED")),
    ({}, ITEMS, "jwt_sig_corrupt", None, (Verdict.PASS, "TAMPERED_CREDENTIAL_REJECTED")),
    ({"jwt_mode": "ignore_sig"}, ME, "jwt_claim_swap", CLAIM_SUB,
     (Verdict.FAIL, "CLAIM_TAMPER_IDENTITY_CHANGED")),
    ({}, ME, "jwt_claim_swap", CLAIM_SUB, (Verdict.PASS, "TAMPERED_CREDENTIAL_REJECTED")),
    ({"jwt_mode": "ignore_sig"}, ITEMS, "jwt_claim_swap", CLAIM_ROLE,
     (Verdict.FAIL, "TAMPERED_CREDENTIAL_ACCEPTED")),
    ({}, ITEMS, "jwt_claim_swap", CLAIM_ROLE, (Verdict.PASS, "TAMPERED_CREDENTIAL_REJECTED")),
    # Identity witness: a dynamic identity body, the same host-verified principal.
    ({"jwt_mode": "alg_none", "dynamic": True}, ME, "jwt_alg_none", None,
     (Verdict.FAIL, "TAMPERED_CREDENTIAL_ACCEPTED")),
    # REVIEW rows.
    ({"public_items": True}, ITEMS, "jwt_alg_none", None, (Verdict.REVIEW, "NOT_AUTH_GATED")),
    ({"hidden_items": True}, ITEMS, "jwt_alg_none", None,
     (Verdict.REVIEW, "CONTROLS_NOT_DISCRIMINATING")),
    ({"jwt_mode": "ignore_sig", "dynamic": True}, ITEMS, "jwt_sig_strip", None,
     (Verdict.REVIEW, "TAMPER_OUTCOME_UNCLASSIFIED")),
    ({"invalid_status": 500}, ITEMS, "jwt_sig_corrupt", None,
     (Verdict.REVIEW, "TAMPER_OUTCOME_UNCLASSIFIED")),
])
def test_verdict_table(tmp_path, server, url, mutation, claim, expected):
    kit = TamperKit(tmp_path, Server(**server))
    kit.login("test1")
    kit.login("test2")
    kit.baseline("test1", url)
    extra = {"claim": claim} if claim else {}
    assert outcome(kit.tamper(mutation, **extra)) == expected


@pytest.mark.parametrize(("cookie_mode", "expected"), [
    ("lenient", (Verdict.FAIL, "TAMPERED_CREDENTIAL_ACCEPTED")),
    ("strict", (Verdict.PASS, "TAMPERED_CREDENTIAL_REJECTED")),
])
def test_cookie_value_corrupt_pair(tmp_path, cookie_mode, expected):
    kit = TamperKit(tmp_path, Server(cookie_mode=cookie_mode))
    kit.login("test1", bearer=None, cookie=True)
    kit.baseline("test1", ITEMS)
    result = kit.tamper("cookie_value_corrupt")
    assert outcome(result) == expected
    assert result.findings[0].check == "session_cookie_integrity"
    tampered = kit.server.sent()[-2]  # the last request is the post-call identity GET
    assert "Authorization" not in tampered.headers
    sid = cookies_of(tampered)["sid"]
    assert sid != session_value("test1") and sid[1:] == session_value("test1")[1:]
    assert "theme" not in cookies_of(tampered)  # a non-session cookie is no carrier (T1)


def test_identity_witness_needs_a_host_verified_principal(tmp_path):
    """An unpublished context has no host-verified principal: the identity witness a verdict
    would need is missing, so REVIEW, never FAIL (T3)."""
    kit = TamperKit(tmp_path, Server(jwt_mode="alg_none", dynamic=True))
    kit.login("test1", publish=False)
    kit.baseline("test1", ME)
    assert kit.auth.host_verified_principal("ctx-test1") == ""
    assert outcome(kit.tamper("jwt_alg_none")) == (Verdict.REVIEW, "IDENTITY_NOT_HOST_VERIFIED")


def test_peer_swap_off_the_identity_url_sends_no_peer_control(tmp_path):
    kit = TamperKit(tmp_path, Server(jwt_mode="ignore_sig"))
    kit.login("test1")
    kit.login("test2")
    kit.baseline("test1", ITEMS)
    result = kit.tamper("jwt_claim_swap", claim=CLAIM_SUB)
    # The body names the peer, so it differs from the owner's: not classified.
    assert outcome(result) == (Verdict.REVIEW, "TAMPER_OUTCOME_UNCLASSIFIED")
    assert json.loads(result.content)["statuses"]["peer"] is None


@pytest.mark.parametrize(("grading", "expected"), [
    (Grading(Observation(200, True, "a"), Observation(401), Observation(200, True, "a")),
     (Verdict.FAIL, "TAMPERED_CREDENTIAL_ACCEPTED")),
    (Grading(Observation(200, True, "a"), Observation(401), Observation(401, True, "b")),
     (Verdict.PASS, "TAMPERED_CREDENTIAL_REJECTED")),
    (Grading(Observation(200, True, "a"), Observation(302, location_same_origin=True),
             Observation(302, True, location_same_origin=True)),
     (Verdict.PASS, "TAMPERED_CREDENTIAL_REJECTED")),
    (Grading(Observation(200, True, "a"), Observation(401), Observation(401, False)),
     (Verdict.REVIEW, "TAMPER_OUTCOME_UNCLASSIFIED")),
    # A redirect elsewhere is no recognizable rejection.
    (Grading(Observation(200, True, "a"), Observation(302), Observation(302)),
     (Verdict.REVIEW, "CONTROLS_NOT_DISCRIMINATING")),
    # A truncated owner, or a truncated tampered body that would otherwise match.
    (Grading(Observation(200, False, "a"), Observation(401), Observation(200, True, "a")),
     (Verdict.REVIEW, "OWNER_CONTROL_FAILED")),
    (Grading(Observation(200, True, "a"), Observation(401), Observation(200, False, "a")),
     (Verdict.REVIEW, "TAMPER_OUTCOME_UNCLASSIFIED")),
    (Grading(Observation(200, True, "a"), Observation(401), Observation(429)),
     (Verdict.REVIEW, "TAMPER_OUTCOME_UNCLASSIFIED")),
    (Grading(Observation(200, True, "a"), Observation(401), Observation()),
     (Verdict.REVIEW, "TAMPER_OUTCOME_UNCLASSIFIED")),
    (Grading(Observation(200, True, "a"), Observation(), Observation(401)),
     (Verdict.REVIEW, "TAMPER_OUTCOME_UNCLASSIFIED")),
])
def test_grade_is_deterministic_on_observations(grading, expected):
    assert grade(grading) == expected


# --------------------------------------------------------------------------- B3 traps


def test_dual_carrier_context_sends_the_bearer_alone(tmp_path):
    """B3 (a): the server accepts the bearer or the session cookie; the context holds both. The
    tampered request carries no cookie, so the still-valid cookie cannot make it a FAIL."""
    kit = TamperKit(tmp_path, Server())
    kit.login("test1", cookie=True)
    kit.baseline("test1", ITEMS)
    assert outcome(kit.tamper("jwt_sig_corrupt")) == (
        Verdict.PASS, "TAMPERED_CREDENTIAL_REJECTED")
    owner, unauth, tampered, session = kit.server.sent()[-4:]
    for request in (owner, unauth, tampered, session):
        assert "Cookie" not in request.headers
    assert "Authorization" not in unauth.headers


def test_server_needing_both_carriers_fails_the_owner_control(tmp_path):
    """B3 (b): the owner control is carrier-only, so it fails instead of producing a FAIL."""
    kit = TamperKit(tmp_path, Server(needs_both=True))
    kit.login("test1", cookie=True)
    kit.baseline("test1", ITEMS)
    result = kit.tamper("jwt_sig_strip")
    assert outcome(result) == (Verdict.REVIEW, "OWNER_CONTROL_FAILED")
    assert json.loads(result.content)["statuses"]["tampered"] is None  # never sent


@pytest.mark.parametrize("length", range(1, 65))
def test_corrupted_signature_differs_under_a_lenient_decoder(tmp_path, length):
    """B3 (c): the mutation flips a decoded bit, never a padding bit of the last character."""
    kit = TamperKit(tmp_path, Server())
    signature = bytes((7 * i + length) % 256 for i in range(length))
    token = make_jwt("test1", signature=signature)
    context_id = kit.login("test1", bearer=token, publish=False)
    registered: list[str] = []
    headers = kit.auth.inject_variant(
        context_id, ITEMS, {}, CredentialVariant("bearer", "tampered", "jwt_sig_corrupt"),
        register_secrets=registered.extend,
    )
    forged = headers["Authorization"].removeprefix("Bearer ")
    assert forged.split(".")[:2] == token.split(".")[:2]
    assert lenient(forged.split(".")[2]) != signature
    assert lenient(forged.split(".")[2])[0] == signature[0] ^ 1


def test_soft_failing_server_is_never_a_fail(tmp_path):
    """B3 (d): a 200 guest body with a constant field on a non-identity URL."""
    kit = TamperKit(tmp_path, Server(soft_fail=True))
    kit.login("test1")
    kit.baseline("test1", ITEMS)
    # The unauthenticated control gets the same 200 guest page: not an auth-gated route.
    assert outcome(kit.tamper("jwt_alg_none")) == (Verdict.REVIEW, "NOT_AUTH_GATED")


def test_a_model_chosen_identity_pointer_is_a_schema_refusal(tmp_path):
    """B3 (e): the schema has no pointer; the executor refuses the call before the handler."""
    kit = TamperKit(tmp_path)
    kit.login("test1")
    kit.baseline("test1")
    before = len(kit.server.requests)
    result = kit.tamper("jwt_alg_none", identity_pointer="/id")
    assert result.status is not ToolStatus.OK and result.findings == ()
    assert len(kit.server.requests) == before
    assert outcome(kit.tamper("jwt_alg_none", call_id="t2"))[0] is Verdict.PASS


# --------------------------------------------------------------------------- store variants


def _bound_store(**headers: str) -> tuple[AuthContextStore, str]:
    auth = AuthContextStore()
    auth.begin_account_login(RUN, ORIGIN, "test1")
    auth.register("ctx", origin=ORIGIN, headers=headers)
    auth.finish_account_login(RUN, ORIGIN, "test1", "ctx", worker_run_id=LOGIN_WORKER)
    auth.allow_credential_variants(("test1",))
    return auth, "ctx"


def _variant(auth: AuthContextStore, variant: CredentialVariant, context_id: str = "ctx"):
    registered: list[str] = []
    headers = auth.inject_variant(
        context_id, ITEMS, {"Accept": "application/json"}, variant,
        register_secrets=registered.extend,
    )
    return headers, registered


def _decode(segment: str) -> dict[str, Any]:
    return json.loads(lenient(segment))


def test_every_variant_mode_builds_its_carrier_alone():
    token = make_jwt("test1")
    auth, context_id = _bound_store(**{
        "Authorization": f"Bearer {token}", "Cookie": f"sid={session_value('test1')}; theme=dark",
        "X-Tenant": "blue",
    })
    expected_kept = {"X-Tenant": "blue", "Accept": "application/json"}
    owner, owner_secrets = _variant(auth, CredentialVariant("bearer", "owner"))
    assert owner == {**expected_kept, "Authorization": f"Bearer {token}"}
    assert owner_secrets == []
    for carrier in ("bearer", "cookie"):
        absent, absent_secrets = _variant(auth, CredentialVariant(carrier, "absent"))
        assert absent == expected_kept and absent_secrets == []
    cookie_owner, _ = _variant(auth, CredentialVariant("cookie", "owner"))
    assert cookie_owner == {**expected_kept, "Cookie": f"sid={session_value('test1')}"}
    head, body, signature = token.split(".")
    cases = {
        "jwt_alg_none": lambda h, b, s: (
            _decode(h) == {"alg": "none", "typ": "JWT"} and b == body and s == ""),
        "jwt_sig_strip": lambda h, b, s: (h, b, s) == (head, body, ""),
        "jwt_sig_corrupt": lambda h, b, s: (h, b) == (head, body)
        and lenient(s) != lenient(signature),
    }
    for mutation, check in cases.items():
        headers, secrets = _variant(auth, CredentialVariant("bearer", "tampered", mutation))
        assert set(headers) == {*expected_kept, "Authorization"}
        forged = headers["Authorization"].removeprefix("Bearer ")
        assert check(*forged.split(".")), mutation
        assert forged in secrets and headers["Authorization"] in secrets
    swapped, secrets = _variant(auth, CredentialVariant(
        "bearer", "tampered", "jwt_claim_swap", claim="role", claim_value_from="literal:admin"))
    new_head, new_body, new_signature = swapped["Authorization"][7:].split(".")
    assert (new_head, new_signature) == (head, signature)
    assert _decode(new_body) == {**_decode(body), "role": "admin"}
    # A literal keeps the JSON type of the claim it replaces.
    typed, _ = _variant(auth, CredentialVariant(
        "bearer", "tampered", "jwt_claim_swap", claim="level", claim_value_from="literal:9"))
    assert _decode(typed["Authorization"][7:].split(".")[1])["level"] == 9
    corrupted, secrets = _variant(auth, CredentialVariant(
        "cookie", "tampered", "cookie_value_corrupt"))
    assert set(corrupted) == {*expected_kept, "Cookie"}
    sid = corrupted["Cookie"].removeprefix("sid=")
    assert sid == "t3ss-test1-c0ffee42" and sid in secrets and corrupted["Cookie"] in secrets


@pytest.mark.parametrize("root_value", ["Other", "Bpath"])
def test_path_scoped_cookie_values_are_isolated(root_value):
    auth, ctx = _bound_store()
    response = httpx.Response(200, request=httpx.Request("GET", ITEMS), headers=[
        ("Set-Cookie", f"sid={root_value}; Path=/"),
        ("Set-Cookie", "sid=Apath; Path=/api"),
    ])
    auth.update_cookies(ctx, ITEMS, response)
    variant = CredentialVariant("cookie", "tampered", "cookie_value_corrupt")
    if root_value == "Bpath":
        # The longer path's changed value collides with the root cookie's original value.
        assert auth.credential_variant_facts(ctx, ITEMS, variant).reason == TAMPER_NOT_ISOLATED
        with pytest.raises(AuthContextError):
            _variant(auth, variant)
    else:
        headers, _ = _variant(auth, variant)
        assert headers["Cookie"] == "sid=Bpath; sid=Pther"


def test_cookie_corruption_changes_the_first_character_of_each_segment():
    auth, _ = _bound_store(Cookie="session=AbC9.z-_x.f00d; pref=x")
    headers, _ = _variant(auth, CredentialVariant("cookie", "tampered", "cookie_value_corrupt"))
    assert headers["Cookie"] == "session=BbC9.a-_x.000d"


@pytest.mark.parametrize(("headers", "variant", "reason"), [
    ({"Authorization": "Bearer opaque-token-value"},
     CredentialVariant("bearer", "tampered", "jwt_alg_none"), VARIANT_TOKEN_NOT_JWT),
    ({"Authorization": "Basic dXNlcjpwYXNz"},
     CredentialVariant("bearer", "tampered", "jwt_sig_strip"), VARIANT_TOKEN_NOT_JWT),
    ({"Authorization": f"Bearer {make_jwt('test1', alg='none')}"},
     CredentialVariant("bearer", "tampered", "jwt_sig_strip"), VARIANT_TOKEN_NOT_JWT),
    # The last signature character has a padding bit set: not a canonical encoding.
    ({"Authorization": "Bearer " + make_jwt("test1", signature=b"\x01")[:-1] + "B"},
     CredentialVariant("bearer", "tampered", "jwt_sig_corrupt"), VARIANT_TOKEN_NOT_JWT),
    ({"Authorization": f"Bearer {make_jwt('test1')}"},
     CredentialVariant("bearer", "tampered", "jwt_claim_swap", claim="tenant",
                       claim_value_from="literal:x"), VARIANT_CLAIM_NOT_PRESENT),
    ({"Authorization": f"Bearer {make_jwt('test1')}"},
     CredentialVariant("bearer", "tampered", "jwt_claim_swap", claim="role",
                       claim_value_from="literal:user"), VARIANT_MUTATION_NOT_EFFECTIVE),
    ({"Authorization": f"Bearer {make_jwt('test1')}"},
     CredentialVariant("bearer", "tampered", "jwt_claim_swap", claim="sub",
                       claim_value_from="account:test9"), VARIANT_CLAIM_NOT_PRESENT),
    ({"Authorization": f"Bearer {make_jwt('test1')}"},
     CredentialVariant("cookie", "tampered", "cookie_value_corrupt"),
     VARIANT_CARRIER_NOT_PRESENT),
    ({"Cookie": "theme=dark"}, CredentialVariant("cookie", "owner"),
     VARIANT_CARRIER_NOT_PRESENT),
    ({"Cookie": "sid=%%%%"}, CredentialVariant("cookie", "tampered", "cookie_value_corrupt"),
     VARIANT_MUTATION_NOT_EFFECTIVE),
])
def test_preconditions_name_a_reason_and_send_nothing(headers, variant, reason):
    auth, context_id = _bound_store(**headers)
    assert auth.credential_variant_facts(context_id, ITEMS, variant).reason == reason
    registered: list[str] = []
    with pytest.raises(AuthContextError, match="credential variant is unavailable"):
        auth.inject_variant(context_id, ITEMS, {}, variant, register_secrets=registered.extend)
    assert registered == []


def test_inject_variant_refusals():
    token = make_jwt("test1")
    auth, context_id = _bound_store(Authorization=f"Bearer {token}")
    owner = CredentialVariant("bearer", "owner")
    sink: list[str] = []
    with pytest.raises(AuthContextError, match="credential variant is unavailable"):
        auth.inject_variant(context_id, ITEMS, {}, owner, method="POST",
                            register_secrets=sink.extend)
    with pytest.raises(AuthContextError, match="request must not override"):
        auth.inject_variant(context_id, ITEMS, {"Cookie": "a=b"}, owner,
                            register_secrets=sink.extend)
    with pytest.raises(AuthContextError, match="origin does not match"):
        auth.inject_variant(context_id, "https://other.test/x", {}, owner,
                            register_secrets=sink.extend)
    # An undeclared account, then no declared account at all: fail closed.
    auth.allow_credential_variants(("test2",))
    with pytest.raises(AuthContextError, match="credential variant is unavailable"):
        auth.inject_variant(context_id, ITEMS, {}, owner, register_secrets=sink.extend)
    assert auth.credential_variant_account(context_id) == ""
    # An operator-static context with the same declared name is never eligible (R7).
    auth.allow_credential_variants(("test1",))
    auth.register("static", origin=ORIGIN, operator_static=True,
                  headers={"Authorization": f"Bearer {token}"})
    with pytest.raises(AuthContextError, match="credential variant is unavailable"):
        auth.inject_variant("static", ITEMS, {}, owner, register_secrets=sink.extend)
    auth.invalidate(context_id)
    with pytest.raises(AuthContextError, match="credential variant is unavailable"):
        auth.inject_variant(context_id, ITEMS, {}, owner, register_secrets=sink.extend)
    assert sink == []


def test_a_non_credential_header_echoing_the_token_is_not_isolated(tmp_path):
    """T1: refused with 0 requests; the paired context without the echo is sent."""
    token = make_jwt("test1")
    kit = TamperKit(tmp_path)
    kit.login("test1", bearer=token, extra={"X-Debug-Echo": token})
    kit.baseline("test1", ITEMS)
    before = len(kit.server.requests)
    assert refusal(kit.tamper("jwt_sig_strip")) == TAMPER_NOT_ISOLATED
    assert len(kit.server.requests) == before
    assert kit.traffic.get(WORKER, "t1.owner") is None
    twin = TamperKit(tmp_path / "twin")
    twin.login("test1", bearer=token, extra={"X-Debug": "on"})
    twin.baseline("test1", ITEMS)
    assert outcome(twin.tamper("jwt_sig_strip"))[0] is Verdict.PASS
    assert twin.server.sent()[-2].headers["X-Debug"] == "on"


# --------------------------------------------------------------------------- R2 / R3


def test_forged_values_are_indexed_before_the_tampered_request(tmp_path, monkeypatch):
    """Sign-off note 1: the run secret index holds the exact forged Authorization value before
    the tampered request reaches the server."""
    kit = TamperKit(tmp_path)
    kit.login("test1")
    kit.baseline("test1", ITEMS)
    order: list[tuple[str, tuple[str, ...]]] = []
    real = kit.traffic.register_run_secrets
    monkeypatch.setattr(kit.traffic, "register_run_secrets", lambda worker, *values: (
        order.append(("indexed", values)), real(worker, *values))[1])
    kit.server.on_request = lambda request: order.append(
        ("sent", (request.headers.get("Authorization", ""),)))
    assert outcome(kit.tamper("jwt_alg_none"))[0] is Verdict.PASS
    sent = [values[0] for kind, values in order if kind == "sent"]
    assert len(sent) == 4  # owner, unauth, tampered, post-call identity GET
    forged_header = sent[2]
    assert forged_header.startswith("Bearer ") and forged_header != sent[0]
    position = order.index(("sent", (forged_header,)))
    indexed_before = {
        value for kind, values in order[:position] if kind == "indexed" for value in values
    }
    assert {forged_header, forged_header.removeprefix("Bearer ")} <= indexed_before
    # The public copy of the tampered record masks it.
    public = json.dumps(kit.traffic.record(WORKER, "t1.tampered"))
    assert forged_header.removeprefix("Bearer ") not in public


def _context_state(auth: AuthContextStore, context_id: str) -> dict[str, Any]:
    stored = auth._contexts[context_id]
    state = {f.name: getattr(stored, f.name) for f in fields(stored) if f.name != "cookies"}
    state["headers"] = dict(stored.headers)
    state["cookies"] = sorted(
        (c.name, c.value, c.domain, c.path) for c in stored.cookies.jar)
    state["snapshot"] = auth.snapshot_id(context_id, ITEMS)
    state["state"] = auth.account_context_state(RUN, ORIGIN, stored.account_id)
    return state


@pytest.mark.parametrize("mutation", ["jwt_alg_none", "cookie_value_corrupt"])
def test_stored_context_is_unchanged_by_a_call_whose_responses_set_cookies(tmp_path, mutation):
    kit = TamperKit(tmp_path, Server(jwt_mode="alg_none", cookie_mode="lenient"))
    kit.login("test1", cookie=True)
    kit.baseline("test1", ITEMS)
    before = _context_state(kit.auth, "ctx-test1")
    result = kit.tamper(mutation)
    assert outcome(result)[0] is Verdict.FAIL
    assert _context_state(kit.auth, "ctx-test1") == before
    # Paired: the context's own request does take the server's cookie (update_cookies runs).
    kit.baseline("test1", ITEMS, call_id="base-2")
    assert _context_state(kit.auth, "ctx-test1")["cookies"] != before["cookies"]


# --------------------------------------------------------------------------- R7 / budget


def test_operator_static_context_is_refused_with_nothing_sent(tmp_path):
    kit = TamperKit(tmp_path)
    kit.auth.register("operator", origin=ORIGIN, operator_static=True,
                      headers={"Authorization": f"Bearer {make_jwt('test1')}"})
    kit.contexts["test1"] = "operator"
    kit.baseline("test1", ITEMS)
    before = len(kit.server.requests)
    assert refusal(kit.tamper("jwt_alg_none")) == CONTEXT_NOT_ELIGIBLE
    assert len(kit.server.requests) == before and not kit.artifacts.exists()
    # Paired allowed call: a bound declared account.
    kit.login("test2")
    kit.baseline("test2", ITEMS, call_id="base-2")
    assert outcome(kit.tamper("jwt_alg_none", baseline="base-2", call_id="t2"))[0] is (
        Verdict.PASS)


def test_undeclared_account_and_foreign_baselines_are_refused(tmp_path):
    kit = TamperKit(tmp_path, accounts=("test1",))
    kit.login("test1")
    kit.login("test3")
    kit.baseline("test3", ITEMS, call_id="base-3")
    before = len(kit.server.requests)
    assert refusal(kit.tamper("jwt_alg_none", baseline="base-3")) == CONTEXT_NOT_ELIGIBLE
    # Another worker's capture, an identity GET of the login worker, an unknown call ID.
    assert refusal(kit.tamper("jwt_alg_none", baseline="ensure-test1", call_id="t2")) == (
        BASELINE_NOT_ELIGIBLE)
    assert refusal(kit.tamper("jwt_alg_none", baseline="missing", call_id="t3")) == (
        BASELINE_NOT_ELIGIBLE)
    # A GET without a context is no baseline either.
    plain = kit.call(WORKER, "http_request", {"url": ITEMS}, "plain")
    assert plain.status is ToolStatus.OK
    before = len(kit.server.requests)
    assert refusal(kit.tamper("jwt_alg_none", baseline="plain", call_id="t4")) == (
        BASELINE_NOT_ELIGIBLE)
    # A peer that is not declared.
    kit.baseline("test1", ME)
    assert refusal(kit.tamper("jwt_claim_swap", call_id="t5", claim={
        "name": "sub", "value_from": "account:test3"})) == PEER_NOT_ELIGIBLE
    assert len(kit.server.requests) == before + 1  # only the paired baseline was sent
    assert outcome(kit.tamper("jwt_alg_none", call_id="t6"))[0] is Verdict.PASS


def test_the_thirteenth_tampered_request_of_an_account_is_refused(tmp_path):
    kit = TamperKit(tmp_path)
    kit.login("test1")
    kit.login("test2")
    kit.baseline("test1", ITEMS)
    for index in range(MAX_TAMPERED_REQUESTS_PER_ACCOUNT):
        assert outcome(kit.tamper("jwt_sig_strip", call_id=f"t{index}"))[0] is Verdict.PASS
    before = len(kit.server.requests)
    assert refusal(kit.tamper("jwt_sig_strip", call_id="t-over")) == TAMPER_BUDGET_EXHAUSTED
    assert len(kit.server.requests) == before
    # The budget is per account: test2 still has its own.
    kit.baseline("test2", ITEMS, call_id="base-2")
    assert outcome(kit.tamper("jwt_sig_strip", baseline="base-2", call_id="t-2"))[0] is (
        Verdict.PASS)


@pytest.mark.parametrize("accepted", [False, True])
def test_a_disturbed_session_closes_the_account(tmp_path, accepted):
    kit = TamperKit(tmp_path, Server(jwt_mode="ignore_sig" if accepted else "strict",
                                    revoke_on_tamper=True))
    kit.login("test1")
    kit.baseline("test1", ITEMS)
    if accepted:
        def revoke_at_session_check(request):
            if request.url.path == "/api/users/me":
                kit.server.revoked.add("test1")
        kit.server.on_request = revoke_at_session_check
    result = kit.tamper("jwt_sig_corrupt")
    assert json.loads(result.content)["body_equal_owner"] is accepted
    assert outcome(result) == (Verdict.REVIEW, "SESSION_DISTURBED")
    assert json.loads(result.content)["session_check"] == "disturbed"
    before = len(kit.server.requests)
    assert refusal(kit.tamper("jwt_sig_corrupt", call_id="t2")) == ACCOUNT_CLOSED
    assert len(kit.server.requests) == before


# --------------------------------------------------------------------------- redaction


def test_missing_claim_never_publishes_session_cookie(tmp_path):
    kit = TamperKit(tmp_path)
    kit.login("test1", cookie=True)
    kit.baseline("test1")
    before = len(kit.server.requests)
    cookie = session_value("test1")
    result = kit.tamper("jwt_claim_swap", claim={"name": cookie, "value_from": "literal:test"})
    assert outcome(result) == (Verdict.REVIEW, VARIANT_CLAIM_NOT_PRESENT)
    assert len(kit.server.requests) == before
    assert cookie not in repr(result)
    assert cookie not in next(kit.artifacts.rglob("manifest.json")).read_text()


def test_distinct_binary_bodies_with_identical_replacement_text():
    def capture(raw, *, keep_bytes):
        body = {"state": "captured", "text": raw.decode("utf-8", errors="replace")}
        if keep_bytes:
            body["raw_bytes"] = raw
        return observe({"execution": {}, "response": {"status": 200, "body": body}}, ITEMS)

    first, second = b"\x80", b"\x81"
    for keep_bytes in (True, False):
        owner, comparison = (capture(raw, keep_bytes=keep_bytes) for raw in (first, second))
        if keep_bytes:
            assert [owner.body_sha256, comparison.body_sha256] == [
                hashlib.sha256(raw).hexdigest() for raw in (first, second)]
        else:
            assert not owner.body_sha256 and not comparison.body_sha256
        assert grade(Grading(owner, Observation(401), comparison))[0] is Verdict.REVIEW


def _canaries(account: str, forged: list[str]) -> list[str]:
    token = make_jwt(account)
    values = [token, *token.split(".")[1:], CLAIM_CANARY + account, session_value(account),
              *forged]
    return [value for value in values if len(value) >= 6]


@pytest.mark.parametrize("path", ["success", "transport_error", "timeout", "auth_error"])
def test_no_credential_reaches_output_manifest_or_closed_sqlite(tmp_path, monkeypatch, path):
    db_path = tmp_path / "live" / "run.sqlite3"
    db_path.parent.mkdir()
    durable = TrafficStore(db_path)
    kit = TamperKit(tmp_path, Server(jwt_mode="ignore_sig"),
                    traffic=TransactionStore(durable_sink=durable))
    kit.login("test1", cookie=True)
    kit.login("test2", cookie=True)
    kit.baseline("test1", ME)
    forged: list[str] = []
    real = kit.traffic.register_run_secrets
    monkeypatch.setattr(kit.traffic, "register_run_secrets", lambda worker, *values: (
        forged.extend(values), real(worker, *values))[1])
    if path == "auth_error":
        original = kit.auth.inject_variant

        def refuse_tampered(context_id, url, headers, variant, **kwargs):
            if variant.mode == "tampered":
                original(context_id, url, headers, variant, **kwargs)  # registers, then:
                raise AuthContextError(f"leaky {forged[-1]}")
            return original(context_id, url, headers, variant, **kwargs)

        monkeypatch.setattr(kit.auth, "inject_variant", refuse_tampered)
    elif path != "success":
        error = httpx.ConnectError(f"boom {make_jwt('test1')}") if path == "transport_error" \
            else httpx.ReadTimeout("slow")
        serve = Server.__call__

        def fail_tampered(request: httpx.Request) -> httpx.Response:
            authorization = request.headers.get("Authorization", "")
            if authorization and authorization.removeprefix("Bearer ") not in (
                make_jwt("test1"), make_jwt("test2")):
                raise error
            return serve(kit.server, request)

        monkeypatch.setattr(Server, "__call__", lambda self, request: fail_tampered(request))
    result = kit.tamper("jwt_claim_swap", claim={"name": "canary",
                                                 "value_from": "account:test2"})
    verdict, _ = outcome(result)
    assert (verdict is Verdict.FAIL) is (path == "success"), result.content
    if path != "success":
        assert json.loads(result.content)["statuses"]["owner"] == 200
    assert forged  # the forged token was registered (R2)
    durable.close()
    copy_dir = tmp_path / "separate"
    copy_dir.mkdir()
    shutil.copy2(db_path, copy_dir / "run.sqlite3")
    with sqlite3.connect((copy_dir / "run.sqlite3").resolve().as_uri() + "?mode=ro",
                         uri=True) as db:
        rows = db.execute("SELECT record_json FROM traffic_entries").fetchall()
    persisted = "\n".join(row[0] if isinstance(row[0], str) else row[0].decode()
                          for row in rows)
    assert "t1.tampered" in persisted or path == "auth_error"
    manifest = next(kit.artifacts.rglob("manifest.json")).read_bytes()
    (finding,) = result.findings
    published = [result.content, json.dumps(asdict(finding), default=str),
                 manifest.decode(), persisted]
    for canary in _canaries("test1", forged) + _canaries("test2", []):
        for text in published:
            assert canary not in text, (canary[:12], text[:80])
    assert hashlib.sha256(manifest).hexdigest() == result.verifier_artifact_sha256


def test_output_carries_only_public_fields(tmp_path):
    kit = TamperKit(tmp_path, Server(jwt_mode="alg_none"))
    kit.login("test1")
    kit.baseline("test1", ME + "?view=full", call_id="base")
    result = kit.tamper("jwt_alg_none")
    payload = json.loads(result.content)
    assert set(payload) == {
        "check", "verdict", "reason_code", "mutation", "carrier", "statuses",
        "body_equal_owner", "identity_equal_owner", "identity_equal_peer", "session_check",
        "evidence_call_ids", "jwt_alg",
    }
    assert payload["jwt_alg"] == {"before": "HS256", "after": "none"}
    assert payload["evidence_call_ids"] == ["t1.owner", "t1.unauth", "t1.tampered", "t1.session"]
    (finding,) = result.findings
    assert finding.target == ME  # path only, no query
    assert [ref.call_id for ref in finding.evidence] == ["t1.owner", "t1.tampered"]
    assert principal("test1") not in result.content + json.dumps(asdict(finding), default=str)
    for transaction_id in payload["evidence_call_ids"]:
        assert kit.traffic.get(WORKER, transaction_id)["producer_call_id"] == "t1"


# --------------------------------------------------------------------------- attestation


def _loop(kit: TamperKit, *, trusted: bool, llm_admission: str, mutation: str = "jwt_alg_none"):
    client = ScriptedClient([
        ModelResponse(Message("assistant", "", tool_calls=(ToolCall(
            "t1", AUTH_TOKEN_TAMPER_TOOL, {"baseline_call_id": "base", "mutation": mutation},
        ),)), FinishReason.TOOL_CALLS),
        ModelResponse(Message("assistant", "done"), FinishReason.STOP),
    ])

    class Sink:
        def __init__(self) -> None:
            self.events: list[Any] = []

        def emit(self, *args: Any, **kwargs: Any) -> None:
            self.events.append((args, kwargs))

    loop = AgentLoop(
        client, kit.registry, kit.executor, Sink(),
        LoopLimits(max_steps=6, max_tool_calls=40, repeat_call_limit=50),
        assurance_policy=policy_from_requirements(
            VerifierRequirements(), llm_admission=llm_admission),
        evidence_lookup=lambda call_id: kit.traffic.record(WORKER, call_id),
        trusted_host_verifiers=(
            {AUTH_TOKEN_TAMPER_TOOL: kit.registry.get(AUTH_TOKEN_TAMPER_TOOL)}
            if trusted else None),
        host_run_id=RUN,
    )
    return loop.run("task", run_id=WORKER)


@pytest.mark.parametrize("llm_admission", ["admit", "review_only"])
def test_fail_is_attested_as_specialist_verifier(tmp_path, llm_admission):
    kit = TamperKit(tmp_path, Server(jwt_mode="alg_none"))
    kit.login("test1")
    kit.baseline("test1", ME)
    result = _loop(kit, trusted=True, llm_admission=llm_admission)
    (proof,) = result.host_attestations
    assert (proof.producer_tool, proof.check, proof.verdict) == (
        AUTH_TOKEN_TAMPER_TOOL, "jwt_signature_validation", Verdict.FAIL)
    assert proof.evidence_call_ids == ("t1.owner", "t1.tampered")
    (assessment,) = result.assessments
    assert assessment.assurance_tier == "specialist_verifier"
    manifest = next(kit.artifacts.rglob("manifest.json")).read_bytes()
    assert proof.artifact_sha256 == hashlib.sha256(manifest).hexdigest()


def test_untrusted_spec_or_review_is_not_attested(tmp_path):
    kit = TamperKit(tmp_path, Server(jwt_mode="alg_none"))
    kit.login("test1")
    kit.baseline("test1", ME)
    untrusted = _loop(kit, trusted=False, llm_admission="admit")
    assert untrusted.host_attestations == ()
    assert untrusted.assessments[0].assurance_tier != "specialist_verifier"
    review = TamperKit(tmp_path / "review", Server(public_items=True))
    review.login("test1")
    review.baseline("test1", ITEMS)
    result = _loop(review, trusted=True, llm_admission="admit")
    assert result.host_attestations == ()
    assert result.findings[0].verdict is Verdict.REVIEW
