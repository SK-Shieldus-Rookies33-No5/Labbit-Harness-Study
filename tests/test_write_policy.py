"""ENH-08 Coverage Unlock Slice 2: safe test-account write policy (write-policy-1).

Contracts protected here (docs/engineering/coverage-unlock-rfc.md Rev 2, sections 2.1-2.5):

- Parser (2.1): every invalid `$.write_policy` declaration is refused with its JSON path, never
  defaulted; DELETE in `allow[].methods` is refused (D2); accounts must be declared login
  credentials on the target origin.
- Guard rule W0-W9 (2.2) for `http_send`: W1-W5 deny before the approval ledger (deny wins over
  a matching approval, I1); W6/W7 have no opinion so the existing flow decides; W8 refuses an
  exhausted, closed or missing budget; W9 is a terminal allow (I6) charged once with one ticket.
- Ledger (2.3, L1-L4): one lock, all-or-nothing reservation, single-use tickets, never refunded,
  permanently closed; every guard of one run that holds it shares one budget.
- Proxy (P1-P5): the proxy only redeems a ticket by the trusted key of a consumed binding
  ticket, charges nothing, and a second request of the same call misses.

Each refusal is paired with the allow it must not swallow, and each deny checks the side effect on
the protected resource (ledger counters, handler or transport calls). Expected values come from the
RFC. HTTP stays inside httpx.MockTransport; no socket is opened.
"""

from __future__ import annotations

import json
import threading
from dataclasses import replace
from typing import Any
from uuid import NAMESPACE_DNS, uuid5

import httpx
import pytest

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.policy.write_policy import (
    WRITE_POLICY_BODY_DENIED,
    WRITE_POLICY_BUDGET_EXHAUSTED,
    WRITE_POLICY_CODES,
    WRITE_POLICY_CROSS_ORIGIN,
    WRITE_POLICY_DENIED_DESTRUCTIVE,
    WRITE_POLICY_PATH_AMBIGUOUS,
    WritePolicy,
    WritePolicyError,
    WritePolicyLedger,
    canonical_write_url,
    check_write_policy_accounts,
    parse_write_policy,
)
from base_harness.run_plan import ExperimentError, load_experiment
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic.proxy import HttpForwardProxy
from base_harness.traffic.store import TrafficStore
from base_harness.types import (
    PolicyDecision,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
    ToolStatus,
)
from tests.test_experiment import mutated, write

ORIGIN = "https://bank.test"
RUN = "run-wp"
WORKER = "worker-wp"
INQUIRY = ORIGIN + "/api/inquiries/1"
CTX_TEST1, CTX_TEST3, CTX_OPERATOR = "ctx-test1", "ctx-test3", "ctx-operator"
TOKEN = "Bearer TOKEN-test1-7c41"
TEST_ACCOUNT_IDS = {"test1": "test1", "test2": "test2"}

RAW = {
    "mode": "test_account",
    "lab_confirmed": True,
    "accounts": ["test1", "test2"],
    "allow": [
        {"path": "/api/inquiries/**", "methods": ["POST", "PUT", "PATCH"]},
        {"path": "/api/users/me/profile", "methods": ["PUT", "PATCH"]},
    ],
    "allow_value_transfer": [],
    "deny": ["/api/admin/**"],
    "max_writes_total": 300,
    "max_writes_per_path": 20,
    "max_body_bytes": 16384,
}


def policy(**changes: Any) -> WritePolicy:
    if "max_writes_total" in changes:
        changes.setdefault("max_writes_per_path", min(20, changes["max_writes_total"]))
    return parse_write_policy({**RAW, **changes}, target_base_url=ORIGIN + "/")


def principal(account: str) -> str:
    return str(uuid5(NAMESPACE_DNS, "write-policy-" + account))


def login(store: AuthContextStore, context_id: str, account: str, *, run: str = RUN) -> None:
    """A verified, published login context for `account`, bound to `run` (the real flow)."""
    store.register(context_id, origin=ORIGIN, headers={"Authorization": f"Bearer TOKEN-{account}"})
    store.begin_account_login(run, ORIGIN, account)
    store.finish_account_login(run, ORIGIN, account, context_id)
    proof = "identity-" + context_id
    store.inject(context_id, ORIGIN + "/api/users/me", {}, method="GET", identity_proof_id=proof)
    store.finish_identity_attempt(context_id, proof, complete=True)
    store.verify_account(
        run, ORIGIN, account, context_id, principal_id=principal(account), proof_id=proof,
    )


def make_store() -> AuthContextStore:
    store = AuthContextStore()
    login(store, CTX_TEST1, "test1")
    login(store, CTX_TEST3, "test3")  # logged in, but not a declared policy account
    store.register(
        CTX_OPERATOR, origin=ORIGIN, headers={"Authorization": "Bearer OPERATOR"},
        operator_static=True,
    )
    return store


_SCHEMA = {
    "type": "object",
    "properties": {
        "url": {"type": "string"}, "method": {"type": "string"}, "body": {"type": "string"},
        "headers": {"type": "object"}, "auth_context_id": {"type": "string"},
        "session_id": {"type": "string"},
    },
}
SEND = ToolSpec(
    "http_send", "", _SCHEMA, lambda a, c: ToolOutput(""), mutating=True, url_params=("url",),
)
PROXY = ToolSpec(
    "http_proxy", "", {"type": "object"}, lambda a, c: ToolOutput(""),
    mutating=True, url_params=("url",),
)


class Run:
    """One engine run: its policy, auth store, ledger and a guard built as app.py builds one."""

    def __init__(
        self, wp: WritePolicy | None = None, *, approvals: tuple[Approval, ...] = (),
        store: AuthContextStore | None = None, ledger: Any = "new",
        account_ids: dict[str, str] | None = TEST_ACCOUNT_IDS,
        require_http_permissions: bool = False, **ledger_options: Any,
    ) -> None:
        self.wp = wp if wp is not None else policy()
        self.config = PolicyConfig(
            allowed_hosts=("bank.test",), approvals=approvals, write_policy=self.wp,
        )
        self.store = store if store is not None else make_store()
        self.ledger = (
            WritePolicyLedger(RUN, self.wp, account_ids=account_ids, **ledger_options)
            if ledger == "new" else ledger
        )
        self.calls = 0
        self._require = require_http_permissions
        self.guard = self.build()

    def build(self, config: PolicyConfig | None = None) -> DefaultPolicyGuard:
        return DefaultPolicyGuard(
            config or self.config, write_ledger=self.ledger, auth_store=self.store,
            require_http_permissions=self._require,
        )

    def send(
        self, url: str = INQUIRY, method: str = "POST", *, body: str = '{"title":"t"}',
        context: str | None = CTX_TEST1, guard: DefaultPolicyGuard | None = None,
        worker: str = WORKER, call_id: str = "", **extra: Any,
    ) -> PolicyDecision:
        self.calls += 1
        arguments: dict[str, Any] = {
            "method": method, "url": url, "body": body,
            "headers": {"Content-Type": "application/json"}, **extra,
        }
        if context is not None:
            arguments["auth_context_id"] = context
        return (guard or self.guard).check(
            SEND, arguments, worker_run_id=worker, call_id=call_id or f"call-{self.calls}",
        )


def allowed_by_policy(decision: PolicyDecision, entry: int = 0) -> bool:
    return decision.allowed and decision.approval_ref == f"WRITE-POLICY-{entry}"


def denied(decision: PolicyDecision, code: str) -> bool:
    return not decision.allowed and decision.rule == "write_policy" and decision.code == code


# --------------------------------------------------------------------------- parser (2.1)


def test_valid_declaration_parses_to_the_frozen_policy_and_its_record():
    parsed = policy()
    assert parsed.mode == "test_account" and parsed.lab_confirmed is True
    assert parsed.accounts == ("test1", "test2")
    assert parsed.target_origin == ORIGIN
    record = parsed.to_json()
    assert record["ruleset"] == "write-policy-1"
    assert record["allow"] == RAW["allow"] and record["deny"] == ["/api/admin/**"]
    assert "target_origin" not in record  # derived from target.base_url, not declared
    # Optional keys take the section 2.1 defaults; the ruleset may be named explicitly.
    minimal = parse_write_policy(
        {k: RAW[k] for k in ("mode", "lab_confirmed", "accounts", "allow")} | {
            "ruleset": "write-policy-1",
        },
        target_base_url=ORIGIN,
    )
    assert (minimal.max_writes_total, minimal.max_writes_per_path, minimal.max_body_bytes) == (
        300, 20, 16384,
    )
    assert parse_write_policy({"mode": "off"}, target_base_url=ORIGIN).active is False


def _entry(**changes: Any) -> dict[str, Any]:
    return {"path": "/api/inquiries/**", "methods": ["POST"], **changes}


@pytest.mark.parametrize(
    ("changes", "where"),
    [
        ({"surprise": 1}, "$.write_policy"),
        ({"ruleset": "write-policy-2"}, "$.write_policy.ruleset"),
        ({"mode": "on"}, "$.write_policy.mode"),
        ({"mode": ["test_account"]}, "$.write_policy.mode"),
        ({"lab_confirmed": False}, "$.write_policy.lab_confirmed"),
        ({"lab_confirmed": "true"}, "$.write_policy.lab_confirmed"),
        ({"lab_confirmed": 1}, "$.write_policy.lab_confirmed"),
        ({"accounts": []}, "$.write_policy.accounts"),
        ({"accounts": ["test1", "test1"]}, "$.write_policy.accounts[1]"),
        ({"accounts": [7]}, "$.write_policy.accounts[0]"),
        ({"accounts": "test1"}, "$.write_policy.accounts"),
        ({"allow": []}, "$.write_policy.allow"),
        ({"allow": [_entry(extra=1)]}, "$.write_policy.allow[0]"),
        ({"allow": [{"methods": ["POST"]}]}, "$.write_policy.allow[0].path"),
        ({"allow": [_entry(path="api/x")]}, "$.write_policy.allow[0].path"),
        ({"allow": [_entry(path="https://bank.test/api")]}, "$.write_policy.allow[0].path"),
        ({"allow": [_entry(path="https://*.bank.test/api/**")]}, "$.write_policy.allow[0].path"),
        ({"allow": [_entry(path="//*.bank.test/api")]}, "$.write_policy.allow[0].path"),
        ({"allow": [_entry(path="/api/x?id=1")]}, "$.write_policy.allow[0].path"),
        ({"allow": [_entry(path="/api/*/x")]}, "$.write_policy.allow[0].path"),
        ({"allow": [_entry(path="/api/x*")]}, "$.write_policy.allow[0].path"),
        ({"allow": [_entry(path="/api/../admin")]}, "$.write_policy.allow[0].path"),
        ({"allow": [_entry(path="/api/%2e%2e/admin")]}, "$.write_policy.allow[0].path"),
        ({"allow": [_entry(methods=["DELETE"])]}, "$.write_policy.allow[0].methods[0]"),
        ({"allow": [_entry(methods=["POST", "DELETE"])]}, "$.write_policy.allow[0].methods[1]"),
        ({"allow": [_entry(methods=["GET"])]}, "$.write_policy.allow[0].methods[0]"),
        ({"allow": [_entry(methods=["post"])]}, "$.write_policy.allow[0].methods[0]"),
        ({"allow": [_entry(methods=[{"method": "POST"}])]}, "$.write_policy.allow[0].methods[0]"),
        ({"allow": [_entry(methods=["POST", "POST"])]}, "$.write_policy.allow[0].methods[1]"),
        ({"allow": [_entry(methods=[])]}, "$.write_policy.allow[0].methods"),
        ({"allow": [_entry(max_calls=0)]}, "$.write_policy.allow[0].max_calls"),
        ({"allow_value_transfer": [_entry(path="/api/transfers")]},
         "$.write_policy.allow_value_transfer[0].max_calls"),
        ({"allow_value_transfer": [_entry(path="/api/transfers/**", max_calls=1)]},
         "$.write_policy.allow_value_transfer[0].path"),
        ({"deny": ["/api/admin?x"]}, "$.write_policy.deny[0]"),
        ({"deny": "/api/admin/**"}, "$.write_policy.deny"),
        ({"max_writes_total": 0}, "$.write_policy.max_writes_total"),
        ({"max_writes_total": True}, "$.write_policy.max_writes_total"),
        ({"max_writes_total": 10_001}, "$.write_policy.max_writes_total"),
        ({"max_writes_total": 5, "max_writes_per_path": 6}, "$.write_policy.max_writes_per_path"),
        ({"max_body_bytes": 1.5}, "$.write_policy.max_body_bytes"),
        ({"max_body_bytes": 2_000_000}, "$.write_policy.max_body_bytes"),
    ],
)
def test_invalid_declarations_are_refused_with_their_json_path(changes, where):
    with pytest.raises(WritePolicyError) as refused:
        parse_write_policy({**RAW, **changes}, target_base_url=ORIGIN)
    assert refused.value.path == where


@pytest.mark.parametrize("missing", ["mode", "lab_confirmed", "accounts", "allow"])
def test_missing_required_keys_are_refused(missing):
    raw = {k: v for k, v in RAW.items() if k != missing}
    with pytest.raises(WritePolicyError) as refused:
        parse_write_policy(raw, target_base_url=ORIGIN)
    assert refused.value.path == f"$.write_policy.{missing}"


def test_non_object_and_unusable_target_are_refused():
    for raw in (None, [], "test_account"):
        with pytest.raises(WritePolicyError):
            parse_write_policy(raw, target_base_url=ORIGIN)
    with pytest.raises(WritePolicyError):
        parse_write_policy(RAW, target_base_url="not a url")


def test_the_experiment_loader_reports_a_refusal_as_an_experiment_error(tmp_path):
    bad = {**RAW, "allow": [_entry(methods=["DELETE"])]}
    with pytest.raises(ExperimentError, match=r"\$\.write_policy\.allow\[0\]\.methods\[0\]"):
        load_experiment(write(tmp_path, mutated(write_policy=bad)))
    cfg = load_experiment(write(tmp_path, mutated(write_policy=RAW), "ok.json"))
    assert cfg.write_policy is not None and cfg.write_policy.accounts == ("test1", "test2")


# --------------------------------------------------------------------------- accounts


def test_account_check_accepts_declared_credentials_on_the_target_origin():
    check_write_policy_accounts(
        policy(), target_base_url=ORIGIN + "/app/",
        account_origins={"test1": ORIGIN, "test2": "https://BANK.test:443", "other": None},
    )


@pytest.mark.parametrize(
    ("origins", "where"),
    [
        ({"test2": ORIGIN}, "$.write_policy.accounts[0]"),  # test1 undeclared
        ({"test1": ORIGIN, "test2": None}, "$.write_policy.accounts[1]"),  # unbound credential
        ({"test1": "https://other.test", "test2": ORIGIN}, "$.write_policy.accounts[0]"),
        ({"test1": "http://bank.test", "test2": ORIGIN}, "$.write_policy.accounts[0]"),
        ({"test1": ORIGIN + ":8443", "test2": ORIGIN}, "$.write_policy.accounts[0]"),
    ],
)
def test_account_check_refuses_unknown_unbound_and_foreign_credentials(origins, where):
    with pytest.raises(WritePolicyError) as refused:
        check_write_policy_accounts(policy(), target_base_url=ORIGIN, account_origins=origins)
    assert refused.value.path == where


# ------------------------------------------------------------------- W0, W9 and off-by-default


def test_w9_is_a_terminal_allow_charged_once_with_one_ticket():
    run = Run(require_http_permissions=True)  # interactive mode: no grant exists for this write
    decision = run.send(call_id="c-1")
    assert allowed_by_policy(decision, 0)
    assert decision.approval_remaining == 19  # min(run 299, path 19)
    assert run.ledger.usage() == {
        "total": 1, "per_path": {"/api/inquiries/1": 1}, "per_entry": {0: 1},
        "pending_tickets": 1, "closed": False,
    }
    profile = run.send(ORIGIN + "/api/users/me/profile", "PATCH", body='{"nickname":"n"}')
    assert allowed_by_policy(profile, 1)
    # Paired refusal: the same write without a policy needs the interactive grant.
    plain = DefaultPolicyGuard(
        replace(run.config, write_policy=None), require_http_permissions=True,
    )
    assert not plain.check(SEND, {"method": "POST", "url": INQUIRY}, worker_run_id=WORKER).allowed


def test_absent_or_off_policy_decides_exactly_as_before():
    approval = Approval("APR-1", "http_send", "POST", ORIGIN + "/api/ok", 1)
    base = PolicyConfig(allowed_hosts=("bank.test",), approvals=(approval,))
    off = parse_write_policy({"mode": "off"}, target_base_url=ORIGIN)
    store = make_store()
    cases = [
        (SEND, {"method": "POST", "url": ORIGIN + "/api/ok", "auth_context_id": CTX_TEST1}),
        (SEND, {"method": "POST", "url": INQUIRY, "auth_context_id": CTX_TEST1}),
        (SEND, {"method": "POST", "url": ORIGIN + "/api/signup"}),
        (PROXY, {"method": "POST", "url": INQUIRY}),
    ]
    for wp in (None, off):
        plain = DefaultPolicyGuard(base)
        guarded = DefaultPolicyGuard(
            replace(base, write_policy=wp), auth_store=store,
            write_ledger=WritePolicyLedger(RUN, wp) if wp is not None else None,
        )
        for spec, arguments in cases:
            expected = plain.check(spec, dict(arguments), worker_run_id=WORKER, call_id="c")
            actual = guarded.check(spec, dict(arguments), worker_run_id=WORKER, call_id="c")
            assert actual == expected


# --------------------------------------------------------------------------- W1-W5 (deny)


@pytest.mark.parametrize(
    "url",
    [
        "https://other.test/api/inquiries/1",
        "http://bank.test/api/inquiries/1",
        "https://bank.test:8443/api/inquiries/1",
    ],
)
def test_w1_refuses_another_origin_before_any_approval(url):
    approval = Approval("APR-x", "http_send", "POST", url, 1)
    run = Run(approvals=(approval,))
    run.config = replace(run.config, allowed_hosts=("bank.test", "other.test", "bank.test:8443"))
    guard = run.build()
    assert denied(run.send(url, guard=guard), WRITE_POLICY_CROSS_ORIGIN)
    assert run.ledger.usage()["total"] == 0
    assert guard.has_available_approval("http_send", "POST", url)  # approval unspent
    assert allowed_by_policy(run.send(INQUIRY, guard=guard))  # paired allow


def test_a_policy_without_a_target_origin_refuses_every_screened_write():
    run = Run(WritePolicy("test_account", True, ("test1",), policy().allow))
    assert denied(run.send(), WRITE_POLICY_CROSS_ORIGIN)


@pytest.mark.parametrize(
    "path", ["/api/inquiries/%2e%2e/admin", "/api//inquiries/1", "/api/inquiries/..;/x"],
)
def test_w2_refuses_ambiguous_paths(path):
    run = Run()
    assert denied(run.send(ORIGIN + path), WRITE_POLICY_PATH_AMBIGUOUS)
    assert run.ledger.usage()["total"] == 0


ALLOW_ALL = [{"path": "/api/**", "methods": ["POST", "PUT", "PATCH"]}]


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/signup"),
        ("POST", "/api/sign-up"),
        ("POST", "/api/auth/register"),
        ("POST", "/api/users/me/password"),
        ("PUT", "/api/users/me/changePassword"),
        ("POST", "/api/pin-reset"),
        ("POST", "/api/auth/forgot"),
        ("POST", "/api/auth/otp/verify"),
        ("POST", "/api/users/me/withdraw"),
        ("POST", "/api/users/me/deactivate"),
        ("POST", "/api/auth/logout"),
        ("POST", "/api/tokens/revoke"),
        ("POST", "/api/inquiries/1/close"),
        ("POST", "/api/inquiries?resetPassword=1"),
        ("DELETE", "/api/users/me"),
        ("DELETE", "/api/users/42"),
        ("DELETE", "/api/accounts/12"),
        ("POST", "/api/admin/users"),
        ("POST", "/api/%61dmin/users"),
    ],
)
def test_w3_hard_denies_destructive_routes_even_with_a_matching_approval(method, path):
    url = ORIGIN + path
    approval = Approval("RUN-1", "http_send", method, url, 5)
    run = Run(policy(allow=ALLOW_ALL), approvals=(approval,))
    decision = run.send(url, method, body="")
    assert denied(decision, WRITE_POLICY_DENIED_DESTRUCTIVE)
    assert run.guard.has_available_approval("http_send", method, url)  # I1: budget unspent
    assert run.ledger.usage()["total"] == 0


def test_w3_paired_allows_are_not_swallowed():
    run = Run(policy(allow=ALLOW_ALL))
    for path in ("/api/inquiries", "/api/users/me/profile", "/api/spinner/1", "/api/joined"):
        assert allowed_by_policy(run.send(ORIGIN + path)), path


@pytest.mark.parametrize("pattern", [
    "/api/inquiries/café-é",
    "/api/inquiries/caf%C3%A9-%C3%A9",
    "/api/inquiries/caf%C3%A9-é",
])
def test_w3_deny_matches_both_spellings_of_the_same_httpx_path(pattern):
    run = Run(policy(deny=[pattern]))
    for path in ("/api/inquiries/café-é", "/api/inquiries/caf%C3%A9-%C3%A9"):
        assert denied(run.send(ORIGIN + path), WRITE_POLICY_DENIED_DESTRUCTIVE)
    assert run.ledger.usage()["total"] == 0
    assert allowed_by_policy(run.send(ORIGIN + "/api/inquiries/other"))


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        ('{"nickname":"x","password":"y"}', "application/json"),
        ('{"pin":"1"}', "application/json"),
        ('{"newPassword":"y"}', "application/json"),
        ('{"profile":{"otp":"1"}}', "application/json"),
        ('[{"user_secret":"s"}]', "application/vnd.api+json"),
        ('{"newpassword":"y"}', None),
        ("nickname=x&pwd=1", "application/x-www-form-urlencoded"),
        ('--b\r\nContent-Disposition: form-data; name="passcode"\r\n\r\n1\r\n--b--',
         "multipart/form-data; boundary=b"),
        ("--b\r\nContent-Disposition: form-data; name=passcode\r\n\r\n1\r\n--b--",
         "multipart/form-data; boundary=b"),
        ("--b\r\nContent-Disposition: form-data; name=title\r\n\r\n1",
         "multipart/form-data; boundary=b"),
        ("--b\r\nContent-Disposition: form-data; name=title\r\n\r\n1\r\n--b--",
         "multipart/form-data; boundary=wrong"),
        ("--b\r\nContent-Disposition: form-data; name=title\r\n\r\n1\r\n--b--",
         "multipart/form-data"),
        ("--b\nContent-Disposition: form-data; name=title\n\n1\n--b--",
         "multipart/form-data; boundary=b"),
        ("--b\r\nContent-Disposition: form-data; name=title\r\nMalformed\r\n\r\n1\r\n--b--",
         "multipart/form-data; boundary=b"),
        ("--b\r\nContent-Disposition: form-data; filename=title\r\n\r\n1\r\n--b--",
         "multipart/form-data; boundary=b"),
        ("--b\r\nContent-Disposition: form-data; name=title; name=other\r\n\r\n1\r\n--b--",
         "multipart/form-data; boundary=b"),
        ("", "multipart/form-data; boundary=b"),
        ("<profile><secret>1</secret></profile>", "application/xml"),
        ('<profile pin="1"/>', "text/xml"),
        ('{"q":"1 OR sleep(5)"}', "application/json"),
        ('{"q":"1;WAITFOR   DELAY \'0:0:5\'"}', "application/json"),
        ('{"q":"benchmark (1,md5(1))"}', "application/json"),
        ("plain text body", "text/plain"),
        ("not json", None),
        ("a=1&&", "application/x-www-form-urlencoded"),
        ('{"a":"' + "x" * 16_400 + '"}', "application/json"),
        ('{"a":"\ud800"}', "application/json"),
    ],
)
def test_w4_refuses_credential_fields_delay_payloads_and_unreadable_bodies(body, content_type):
    run = Run()
    headers = {"Content-Type": content_type} if content_type else {}
    decision = run.guard.check(
        SEND,
        {"method": "POST", "url": INQUIRY, "body": body, "headers": headers,
         "auth_context_id": CTX_TEST1},
        worker_run_id=WORKER, call_id="c",
    )
    assert denied(decision, WRITE_POLICY_BODY_DENIED)
    assert "1" not in decision.reason.replace("write-policy-1", "")  # no body value echoed
    assert run.ledger.usage()["total"] == 0


@pytest.mark.parametrize("query", ["?secret=1", "?passcode=1", "?x=pg_sleep(5)", "?x=sleep%28"])
def test_w4_reads_query_names_and_values(query):
    run = Run()
    assert denied(run.send(INQUIRY + query), WRITE_POLICY_BODY_DENIED)


def test_w4_paired_allows_keep_csrf_tokens_and_ordinary_fields():
    run = Run()
    for body, ctype in (
        ('{"nickname":"x","csrfToken":"t"}', "application/json"),
        ('{"spinner":"x","pinned":false,"opinion":"y"}', "application/json"),
        ("nickname=x&csrf_token=t", "application/x-www-form-urlencoded"),
        ('--b\r\nContent-Disposition: form-data; name=nickname\r\n\r\nx\r\n'
         '--b\r\nContent-Disposition: form-data; name="csrf_token"\r\n\r\nt\r\n--b--\r\n',
         'multipart/form-data; boundary="b"'),
        ("", "application/json"),
    ):
        decision = run.guard.check(
            SEND,
            {"method": "POST", "url": INQUIRY, "body": body,
             "headers": {"content-type": ctype}, "auth_context_id": CTX_TEST1},
            worker_run_id=WORKER, call_id=f"c-{body}",
        )
        assert allowed_by_policy(decision), body


def test_w5_refuses_value_transfer_unless_listed_and_charges_its_entry():
    for path in ("/api/transfers", "/api/remit", "/api/payments/1", "/api/orders"):
        run = Run(policy(allow=ALLOW_ALL))
        assert denied(run.send(ORIGIN + path), WRITE_POLICY_DENIED_DESTRUCTIVE), path
    listed = policy(
        allow=ALLOW_ALL,
        allow_value_transfer=[{"path": "/api/transfers", "methods": ["POST"], "max_calls": 1}],
    )
    run = Run(listed)
    assert allowed_by_policy(run.send(ORIGIN + "/api/transfers"), 1)  # entry index after allow
    assert denied(run.send(ORIGIN + "/api/transfers"), WRITE_POLICY_BUDGET_EXHAUSTED)
    assert denied(run.send(ORIGIN + "/api/transfers/2"), WRITE_POLICY_DENIED_DESTRUCTIVE)


# --------------------------------------------------------------------------- W6, W7 (no opinion)


def test_w6_unlisted_route_and_delete_keep_the_per_write_approval():
    approvals = (
        Approval("APR-del", "http_send", "DELETE", INQUIRY, 1),
        Approval("APR-misc", "http_send", "POST", ORIGIN + "/api/misc", 1),
    )
    run = Run(approvals=approvals)
    assert run.send(INQUIRY, "DELETE", body="").approval_ref == "APR-del"  # I4
    assert run.send(ORIGIN + "/api/misc").approval_ref == "APR-misc"
    unlisted = run.send(ORIGIN + "/api/other")
    assert not unlisted.allowed and unlisted.rule == "approval"
    assert run.ledger.usage()["total"] == 0


def test_wire_path_accounting_preserves_literal_allow_matching():
    run = Run(policy(allow=[_entry(path="/api/inquiries/café")]))
    encoded = run.send(ORIGIN + "/api/inquiries/caf%C3%A9")
    assert not encoded.allowed and encoded.rule == "approval"
    assert run.ledger.usage()["total"] == 0
    assert allowed_by_policy(run.send(ORIGIN + "/api/inquiries/café"))


@pytest.mark.parametrize(
    "variant",
    ["no_context", "operator_static", "undeclared_account", "unknown_context",
     "session_id", "no_auth_store", "other_run", "stale_lease"],
)
def test_w7_has_no_opinion_without_a_declared_run_owned_login(variant):
    store = make_store()
    context: str | None = CTX_TEST1
    extra: dict[str, Any] = {}
    if variant == "no_context":
        context = None
    elif variant == "operator_static":
        context = CTX_OPERATOR
    elif variant == "undeclared_account":
        context = CTX_TEST3
    elif variant == "unknown_context":
        context = "ctx-missing"
    elif variant == "session_id":
        context, extra = None, {"session_id": "s-1"}
    elif variant == "other_run":
        store = AuthContextStore()
        login(store, CTX_TEST1, "test1", run="another-run")
    elif variant == "stale_lease":
        store.invalidate(CTX_TEST1)
    run = Run(store=None if variant == "no_auth_store" else store)
    if variant == "no_auth_store":
        run.store = None
        run.guard = run.build()
    decision = run.send(context=context, **extra)
    # No opinion: the approval rule decides, and with no approval the write is refused.
    assert not decision.allowed and decision.rule == "approval"
    assert run.ledger.usage()["total"] == 0
    # Paired: the same guard allows the declared, run-owned account.
    if variant not in {"no_auth_store", "other_run", "stale_lease"}:
        assert allowed_by_policy(run.send())


def test_w7_maps_credential_ids_to_their_login_user_ids():
    store = AuthContextStore()
    login(store, "ctx-user", "example-user")  # credential "test1" logs in as user_id
    unmapped = Run(store=store, account_ids=None)
    assert not unmapped.send(context="ctx-user").allowed  # fail closed without the map
    mapped = Run(store=store, account_ids={"test1": "example-user"})
    assert allowed_by_policy(mapped.send(context="ctx-user"))


@pytest.mark.parametrize("account_ids", [None, {"test2": "test2"}])
def test_w7_matching_login_user_id_does_not_replace_a_missing_credential_mapping(account_ids):
    run = Run(account_ids=account_ids)
    decision = run.send()
    assert not decision.allowed and decision.rule == "approval"
    assert run.ledger.usage()["total"] == run.ledger.usage()["pending_tickets"] == 0
    assert allowed_by_policy(Run(store=run.store, account_ids={"test1": "test1"}).send())


# --------------------------------------------------------------------------- W8 (budget)


def test_w8_run_path_and_entry_budgets():
    run = Run(policy(max_writes_total=3, max_writes_per_path=2))
    assert allowed_by_policy(run.send(INQUIRY))
    assert allowed_by_policy(run.send(INQUIRY))
    assert denied(run.send(INQUIRY), WRITE_POLICY_BUDGET_EXHAUSTED)  # per path
    assert allowed_by_policy(run.send(ORIGIN + "/api/inquiries/2"))
    assert denied(run.send(ORIGIN + "/api/inquiries/3"), WRITE_POLICY_BUDGET_EXHAUSTED)  # total
    assert run.ledger.usage()["total"] == 3
    entry = Run(policy(allow=[_entry(max_calls=1)]))
    assert allowed_by_policy(entry.send(INQUIRY))
    assert denied(entry.send(ORIGIN + "/api/inquiries/2"), WRITE_POLICY_BUDGET_EXHAUSTED)


@pytest.mark.parametrize("paths", [
    ("/api/inquiries/café", "/api/inquiries/caf%C3%A9"),
    ("/api/inquiries/caf%C3%A9", "/api/inquiries/café"),
])
def test_w8_uses_one_path_budget_for_both_httpx_spellings(paths):
    run = Run(policy(max_writes_per_path=1))
    first, second = (ORIGIN + path for path in paths)
    assert allowed_by_policy(run.send(first))
    assert run.ledger.remaining(second, 0) == 0
    assert denied(run.send(second), WRITE_POLICY_BUDGET_EXHAUSTED)
    assert run.ledger.usage()["per_path"] == {"/api/inquiries/caf%C3%A9": 1}
    assert run.ledger.usage()["pending_tickets"] == 1
    assert allowed_by_policy(run.send(ORIGIN + "/api/inquiries/other"))


def test_w8_closed_ledger_refuses_and_missing_or_foreign_ledger_has_no_opinion():
    run = Run()
    run.ledger.close()
    assert denied(run.send(), WRITE_POLICY_BUDGET_EXHAUSTED)
    assert run.ledger.usage()["total"] == 0
    for ledger in (None, WritePolicyLedger(RUN, policy(max_writes_total=1))):
        other = Run(ledger=ledger)
        decision = other.send()
        assert not decision.allowed and decision.rule == "approval"
        # Hard denies still apply without a usable ledger (L1).
        assert denied(other.send(ORIGIN + "/api/signup"), WRITE_POLICY_DENIED_DESTRUCTIVE)


def test_concurrent_reservations_never_exceed_the_budget():
    run = Run(policy(max_writes_total=5, max_writes_per_path=5))
    barrier = threading.Barrier(40)
    results: list[PolicyDecision] = []
    lock = threading.Lock()

    def one(index: int) -> None:
        barrier.wait()
        decision = run.guard.check(
            SEND,
            {"method": "POST", "url": INQUIRY, "body": "", "auth_context_id": CTX_TEST1},
            worker_run_id=f"w-{index % 4}", call_id=f"c-{index}",
        )
        with lock:
            results.append(decision)

    threads = [threading.Thread(target=one, args=(i,)) for i in range(40)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(allowed_by_policy(d) for d in results) == 5
    assert sum(denied(d, WRITE_POLICY_BUDGET_EXHAUSTED) for d in results) == 35
    assert run.ledger.usage()["total"] == 5 and run.ledger.usage()["pending_tickets"] == 5


def test_one_budget_is_shared_by_every_guard_of_a_run_and_not_across_runs():
    # Worker executor, planner-scoped executor, revalidation and proxy guards of one run are
    # built from copies of the policy config with the run's one ledger (L1, L2, B2).
    run = Run(policy(max_writes_total=3))
    worker = run.build()
    planner = run.build(replace(run.config, approvals=()))
    revalidation = run.build(replace(run.config, allowed_hosts=("bank.test", "x.test")))
    assert allowed_by_policy(run.send(guard=worker, call_id="a"))
    assert allowed_by_policy(run.send(guard=planner, call_id="b"))
    assert allowed_by_policy(run.send(guard=revalidation, call_id="c", worker="reval"))
    assert denied(run.send(guard=worker, call_id="d"), WRITE_POLICY_BUDGET_EXHAUSTED)
    # The proxy guard of the run redeems without a charge.
    proxy = run.build()
    assert proxy.check(
        PROXY, {"method": "POST", "url": INQUIRY}, worker_run_id=WORKER, call_id="a",
    ).approval_ref == "WRITE-POLICY-0"
    assert run.ledger.usage()["total"] == 3
    # A second run in the same process starts at zero.
    second = Run(policy(max_writes_total=3), store=run.store)
    assert allowed_by_policy(second.send(call_id="a"))
    # A guard without the ledger never returns W9.
    no_ledger = DefaultPolicyGuard(run.config, auth_store=run.store)
    assert not run.send(guard=no_ledger, call_id="e").allowed


# --------------------------------------------------------------------------- ledger tickets


def test_ticket_is_single_use_and_bound_to_method_and_canonical_url():
    ledger = WritePolicyLedger(RUN, policy())
    assert ledger.reserve(WORKER, "c1", "post", "HTTPS://Bank.Test:443/api/inquiries/1?a=1#f", 0)
    assert ledger.redeem(WORKER, "c1", "POST", INQUIRY + "?a=1") == 0
    assert ledger.redeem(WORKER, "c1", "POST", INQUIRY + "?a=1") is None  # single use
    assert ledger.reserve(WORKER, "c2", "POST", INQUIRY, 0)
    assert ledger.redeem(WORKER, "c2", "PUT", INQUIRY) is None  # wrong method burns it
    assert ledger.redeem(WORKER, "c2", "POST", INQUIRY) is None
    assert ledger.reserve(WORKER, "c3", "POST", INQUIRY, 0)
    assert ledger.redeem("other-worker", "c3", "POST", INQUIRY) is None  # other key: no hit
    assert ledger.redeem(WORKER, "c3", "POST", ORIGIN + "/api/inquiries/2") is None  # burned
    assert ledger.usage()["total"] == 3  # redemption never charges, burning never refunds


def test_reservation_is_all_or_nothing():
    ledger = WritePolicyLedger(RUN, policy(), max_pending=2)
    assert ledger.reserve(WORKER, "c1", "POST", INQUIRY, 0)
    assert not ledger.reserve(WORKER, "c1", "POST", INQUIRY, 0)  # one reservation per call
    assert not ledger.reserve(WORKER, "c2", "DELETE", INQUIRY, 0)  # entry does not cover it
    assert not ledger.reserve(WORKER, "c2", "POST", ORIGIN + "/api/other", 0)
    assert not ledger.reserve(WORKER, "c2", "POST", INQUIRY, 9)  # unknown entry
    assert not ledger.reserve("", "c2", "POST", INQUIRY, 0)
    assert ledger.reserve(WORKER, "c2", "POST", INQUIRY, 0)
    assert not ledger.reserve(WORKER, "c3", "POST", INQUIRY, 0)  # pending capacity
    assert ledger.usage()["total"] == 2
    assert ledger.release(WORKER, "c1") and not ledger.release(WORKER, "c1")
    assert ledger.redeem(WORKER, "c1", "POST", INQUIRY) is None
    assert ledger.usage()["total"] == 2  # release is not a refund (I2)


def test_tickets_expire_and_close_is_permanent():
    now = [100.0]
    ledger = WritePolicyLedger(RUN, policy(), clock=lambda: now[0], ticket_ttl_s=60)
    assert ledger.reserve(WORKER, "c1", "POST", INQUIRY, 0)
    now[0] += 61
    assert ledger.redeem(WORKER, "c1", "POST", INQUIRY) is None
    assert ledger.reserve(WORKER, "c2", "POST", INQUIRY, 0)
    ledger.close()
    assert ledger.closed and ledger.usage()["pending_tickets"] == 0
    assert ledger.redeem(WORKER, "c2", "POST", INQUIRY) is None
    assert not ledger.reserve(WORKER, "c3", "POST", INQUIRY, 0)
    assert ledger.remaining(INQUIRY, 0) == 0
    with pytest.raises(TypeError):
        WritePolicyLedger(RUN, {"mode": "test_account"})  # type: ignore[arg-type]


def test_canonical_write_url_is_one_spelling():
    assert canonical_write_url("HTTPS://Bank.Test:443/a?b=1#c") == "https://bank.test/a?b=1"
    assert canonical_write_url("http://bank.test:8080") == "http://bank.test:8080/"
    with pytest.raises(ValueError):
        canonical_write_url("ftp://bank.test/")


# --------------------------------------------------------------------------- proxy (P1-P5)


@pytest.mark.parametrize("tool_url", [INQUIRY, ORIGIN + "/api/inquiries/café"])
def test_proxy_redeems_the_tool_guards_ticket_once_and_never_charges(tool_url):
    run = Run()
    assert allowed_by_policy(run.send(tool_url, call_id="tx-1"))
    wire_url = str(httpx.Request("POST", tool_url).url)
    proxy = HttpForwardProxy(TrafficStore(":memory:"), allowed_hosts=("bank.test",),
                             guard=run.build())
    state = proxy._state
    try:
        # No trusted key (no binding ticket): the mirrored-approval flow decides (P5).
        assert state.check_target_allowed("POST", wire_url, "bank.test", 443) is not None
        assert state.check_target_allowed(
            "POST", wire_url, "bank.test", 443, worker_run_id=WORKER, transaction_id="tx-1",
        ) is None
        # The same call's second request (retry, redirect hop) misses and is refused.
        assert state.check_target_allowed(
            "POST", wire_url, "bank.test", 443, worker_run_id=WORKER, transaction_id="tx-1",
        ) is not None
        assert run.ledger.usage()["total"] == 1
        # P1: an allow path never opens a proxy write by itself.
        assert state.check_target_allowed(
            "POST", ORIGIN + "/api/inquiries/2", "bank.test", 443,
            worker_run_id=WORKER, transaction_id="tx-never-reserved",
        ) is not None
        # Reads are untouched.
        assert state.check_target_allowed("GET", INQUIRY, "bank.test", 443) is None
    finally:
        proxy.close()


def test_proxy_with_a_mirrored_approval_still_passes_as_before():
    approval = Approval("APR-proxy", "http_proxy", "POST", INQUIRY, 1)
    run = Run(approvals=(approval,))
    decision = run.build().check(PROXY, {"method": "POST", "url": INQUIRY})
    assert decision.allowed and decision.approval_ref == "APR-proxy"
    assert run.ledger.usage()["total"] == 0


# --------------------------------------------------------------------------- executor


def _executor(run: Run, handler: Any) -> DefaultToolExecutor:
    registry = ToolRegistry()
    registry.register(replace(SEND, handler=handler))
    return DefaultToolExecutor(registry, run.guard, ToolLimits())


def test_executor_passes_the_call_id_and_releases_the_ticket_after_the_call():
    run = Run()
    seen: list[tuple[str, int | None]] = []

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        # The ticket is keyed by this call's id while the call runs (P2, P4).
        seen.append((context.approval_ref, run.ledger.usage()["pending_tickets"]))
        return ToolOutput("sent")

    executor = _executor(run, handler)
    arguments = {"method": "POST", "url": INQUIRY, "body": "", "auth_context_id": CTX_TEST1}
    result = executor.execute(ToolCall("call-7", "http_send", arguments),
                              ToolContext(WORKER, "call-7"))
    assert result.status == ToolStatus.OK and result.approval_ref == "WRITE-POLICY-0"
    assert seen == [("WRITE-POLICY-0", 1)]
    assert run.ledger.usage()["pending_tickets"] == 0  # released once the call ended
    assert run.ledger.usage()["total"] == 1

    blocked = executor.execute(
        ToolCall("call-8", "http_send", {**arguments, "body": '{"password":"p"}'}),
        ToolContext(WORKER, "call-8"),
    )
    assert blocked.status == ToolStatus.BLOCKED
    assert "write_policy:WRITE_POLICY_BODY_DENIED" in blocked.content
    assert len(seen) == 1 and run.ledger.usage()["total"] == 1


def test_real_http_send_reaches_the_transport_once_per_allowed_write():
    run = Run()
    sent: list[httpx.Request] = []

    def target(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(201, json={"id": "i-1"})

    traffic = TransactionStore()
    traffic.bind_worker(WORKER, RUN)
    registry = ToolRegistry()
    registry.register_all(default_tools(
        traffic, ToolLimits(), auth_store=run.store, transport=httpx.MockTransport(target),
    ))
    executor = DefaultToolExecutor(registry, run.guard, ToolLimits())

    def call(call_id: str, body: str) -> Any:
        arguments = {
            "method": "POST", "url": INQUIRY, "body": body,
            "headers": {"Content-Type": "application/json"}, "auth_context_id": CTX_TEST1,
        }
        return executor.execute(ToolCall(call_id, "http_send", arguments),
                                ToolContext(WORKER, call_id))

    denied_result = call("w-1", json.dumps({"nickname": "x", "pin": "1"}))
    assert denied_result.status == ToolStatus.BLOCKED and sent == []
    allowed = call("w-2", json.dumps({"nickname": "x", "csrfToken": "t"}))
    assert allowed.status == ToolStatus.OK, allowed.content
    assert allowed.approval_ref == "WRITE-POLICY-0"
    assert len(sent) == 1 and sent[0].headers["authorization"] == "Bearer TOKEN-test1"
    assert "TOKEN-test1" not in allowed.content
    assert run.ledger.usage()["total"] == 1


def test_the_six_reason_codes_are_the_contract_strings():
    assert WRITE_POLICY_CODES == (
        "WRITE_POLICY_CROSS_ORIGIN", "WRITE_POLICY_PATH_AMBIGUOUS",
        "WRITE_POLICY_DENIED_DESTRUCTIVE", "WRITE_POLICY_BODY_DENIED",
        "WRITE_POLICY_BUDGET_EXHAUSTED", "WRITE_POLICY_ACCOUNT_REQUIRED",
    )
