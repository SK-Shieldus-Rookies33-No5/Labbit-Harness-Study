"""Coverage Unlock Slice 0: the seam commit (docs/engineering/coverage-unlock-rfc.md section 5).

Contracts protected here, each owned by the seam and relied on by Slices 1-3:

- `HostGetSender.get`: with no `extra_headers` and no `credential_variant` the request is the
  one sent before the seam; `extra_headers` admits only one Origin with an http(s) origin; a
  refused seam argument sends nothing and spends nothing.
- `send_recorded` with a `CredentialVariant`: the credential comes only from
  `AuthContextStore.inject_variant`, forged values are registered in the run's secret index
  before the request leaves, and the stored context is never touched (R1-R3, sign-off note 1).
  Without the Slice 3 body every variant is refused with 0 transport calls.
- Write policy: the guard and ledger signatures exist and change no decision; every
  `$.write_policy` declaration is refused until write-policy-1 exists (fail closed).
- Run bindings (L1, W7): every guard of one engine run (worker executor, forward proxy) holds
  that run's own `AuthContextStore` and `WritePolicyLedger`; a revalidation of the run and a
  planner round given the run's ledger reuse that one instance, a closed one included, and never
  create a fresh budget; standalone calls and the harness base guard get None (fail closed).
- Experiment keys, tool registration, profile serving and checklist attribution of the two new
  host verifier bindings; all absent by default.

Expected values come from the RFC, not from the implementation. HTTP stays in MockTransport.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from time import monotonic
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

import base_harness.app as app_module
import base_harness.run_plan as run_plan_module
import base_harness.tools.builtin as builtin_module
from base_harness.app import (
    Harness,
    _build_guard,
    _proxy_policy,
    _run_write_ledger,
    _task_tooling,
)
from base_harness.config import (
    Approval,
    CredentialReference,
    HarnessConfig,
    PolicyConfig,
    ToolLimits,
)
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.policy.write_policy import (
    WRITE_POLICY_RULESET,
    WritePolicy,
    WritePolicyEntry,
    WritePolicyError,
    WritePolicyLedger,
    check_write_policy_accounts,
    parse_write_policy,
)
from base_harness.report.checklist_matrix import verifier_attributions
from base_harness.run_plan import (
    ExperimentError,
    load_experiment,
    require_oracle_profile,
    run_experiment,
)
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import (
    CREDENTIAL_VARIANT_UNAVAILABLE,
    PUBLIC_AUTH_REASONS,
    AuthContextError,
    AuthContextStore,
    CredentialVariant,
    public_auth_reason,
)
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.auth.token_tamper import (
    BASELINE_NOT_ELIGIBLE,
    AuthTokenTamperSettings,
)
from base_harness.tools.builtin.common.auth_handoff import (
    HOST_GET_HEADER_REFUSED,
    HOST_GET_VARIANT_REFUSED,
    HTTP_REQUEST_UNAVAILABLE_BLOCK,
    HostGetSender,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ObjectiveSpec, ToolContext, ToolOutput, ToolSpec, ToolStatus
from base_harness.verdict_tiers import VERIFIER_TOOLS
from base_harness.worker_profiles import (
    AUTH_TAMPER_PROFILE_ID,
    AUTH_TOKEN_TAMPER_TOOL,
    HOST_VERIFIER_TOOLS,
    PASSIVE_HTTP_VERIFY_TOOL,
    load_snapshot,
)
from tests.test_auth_ensure import ORIGIN, Kit
from tests.test_checklist_pdf_wiring import catalog
from tests.test_experiment import Scripted, mutated, write
from tests.test_oracle_checklist import attested, bound

WORKER = "seam-worker"
ITEMS = ORIGIN + "/api/items"
CONTEXT = "operator-ctx"
OPERATOR_TOKEN = "OPERATOR-TOKEN-4e1d"
FORGED = "FORGED-TOKEN-9b77"
PROBE_ORIGIN = "https://probe-31f0.invalid"


# --------------------------------------------------------------------------- HostGetSender


class _SeamKit:
    """The Iter42 kit (real stores, real default_tools wiring, real executor and guard), with
    the run's own `HostGetSender` captured from `default_tools` and a host probe tool that
    calls it as a Slice 1 or Slice 3 verifier will."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, **options: Any) -> None:
        senders: list[HostGetSender] = []
        original = builtin_module.verifier_baseline_tool

        def capture(auth: Any, store: Any, sender: HostGetSender) -> ToolSpec:
            senders.append(sender)
            return original(auth, store, sender)

        monkeypatch.setattr(builtin_module, "verifier_baseline_tool", capture)
        self.kit = Kit(**options)
        (self.sender,) = senders
        self.request: dict[str, Any] = {}
        self.outcomes: list[Any] = []

        def probe(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
            outcome = self.sender.get(
                self.request.get("url", ITEMS), context, transaction_id=context.call_id,
                **{key: value for key, value in self.request.items() if key != "url"},
            )
            self.outcomes.append(outcome)
            return ToolOutput(json.dumps({"refusal": outcome.refusal}))

        self.kit.registry.register(ToolSpec(
            name="seam_probe", description="host GET probe",
            parameters={"type": "object", "additionalProperties": False},
            handler=probe, self_authorizing=True,
        ))
        self.kit.auth.register(
            CONTEXT, origin=ORIGIN, headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
        )

    def probe(self, call_id: str, **request: Any):
        self.request = request
        result = self.kit.call(WORKER, "seam_probe", {}, call_id)
        assert result.status is ToolStatus.OK, result.content
        return self.outcomes[-1]

    def sent(self) -> list[httpx.Request]:
        return [r for r in self.kit.target.requests if r.url.path == "/api/items"]


def _answer_items(kit: Kit, **headers: str) -> None:
    kit.target.paths["/api/items"] = lambda request: httpx.Response(
        200, json={"items": []}, headers=headers,
    )


def _wire(request: httpx.Request) -> list[tuple[str, str]]:
    return [(name.lower(), value) for name, value in request.headers.multi_items()]


@pytest.mark.parametrize("auth_context_id", [None, CONTEXT])
def test_defaults_send_exactly_the_worker_http_request_get(monkeypatch, auth_context_id):
    seam = _SeamKit(monkeypatch)
    _answer_items(seam.kit)
    arguments: dict[str, Any] = {"url": ITEMS}
    if auth_context_id is not None:
        arguments["auth_context_id"] = auth_context_id
    direct = seam.kit.call(WORKER, "http_request", arguments, "direct")
    assert direct.status is ToolStatus.OK, direct.content
    plain = seam.probe("plain", auth_context_id=auth_context_id)
    empty = seam.probe("empty", auth_context_id=auth_context_id, extra_headers={})
    assert plain.refusal == empty.refusal == ""
    first, second, third = seam.sent()
    assert (first.method, str(first.url)) == (second.method, str(second.url)) == ("GET", ITEMS)
    assert _wire(first) == _wire(second) == _wire(third)
    record = seam.kit.traffic.get(WORKER, "plain")
    assert "producer_call_id" not in record  # the probe sends under its own call ID
    assert "credential_variant" not in record["request"]
    assert ("auth_context_id" in record["request"]) is (auth_context_id is not None)


@pytest.mark.parametrize("name", ["Origin", "origin", "ORIGIN"])
def test_one_origin_header_is_added_to_the_same_get(monkeypatch, name):
    seam = _SeamKit(monkeypatch)
    _answer_items(seam.kit)
    baseline = seam.probe("baseline")
    probed = seam.probe("probed", extra_headers={name: PROBE_ORIGIN})
    assert baseline.refusal == probed.refusal == ""
    plain, with_origin = seam.sent()
    assert with_origin.headers.get_list("origin") == [PROBE_ORIGIN]
    assert [item for item in _wire(with_origin) if item[0] != "origin"] == _wire(plain)
    assert str(with_origin.url) == ITEMS and with_origin.method == "GET"


@pytest.mark.parametrize("extra", [
    {"X-Probe": "1"},
    {"Cookie": "sid=attacker"},
    {"Authorization": "Bearer x"},
    {"Origin": "null"},
    {"Origin": "https://probe.invalid/path"},
    {"Origin": "https://probe.invalid\r\nX-Injected: 1"},
    {"Origin": "ftp://probe.invalid"},
    {"Origin": PROBE_ORIGIN, "origin": PROBE_ORIGIN},
])
def test_any_other_host_header_is_refused_before_any_gate(monkeypatch, extra):
    # Interactive grants are required, so a spent grant would be visible as an approval_ref.
    seam = _SeamKit(monkeypatch, require_permissions=True)
    seam.kit.guard.grant_http_permission(
        Approval("APR-read", "http_request", "GET", ITEMS, 5),
    )
    outcome = seam.probe("refused", extra_headers=extra)
    assert outcome.refusal == HOST_GET_HEADER_REFUSED
    assert (outcome.record, outcome.approval_ref, outcome.policy_blocked) == (None, "", False)
    assert seam.kit.target.requests == []
    assert seam.kit.traffic.get(WORKER, "refused") is None
    # Paired allowed call: the same grant pays for an Origin-only probe.
    allowed = seam.probe("allowed", extra_headers={"Origin": PROBE_ORIGIN})
    assert (allowed.refusal, allowed.approval_ref) == ("", "APR-read")
    assert len(seam.kit.target.requests) == 1


def test_a_variant_without_its_context_is_refused_before_any_gate(monkeypatch):
    seam = _SeamKit(monkeypatch)
    outcome = seam.probe(
        "no-context", credential_variant=CredentialVariant("bearer", "owner"),
    )
    assert outcome.refusal == HOST_GET_VARIANT_REFUSED and outcome.record is None
    assert seam.kit.target.requests == []
    assert seam.kit.traffic.get(WORKER, "no-context") is None


@pytest.mark.parametrize("operator_static", [False, True], ids=["unbound", "operator-static"])
@pytest.mark.parametrize("variant", [
    CredentialVariant("bearer", "owner"),
    CredentialVariant("bearer", "absent"),
    CredentialVariant("bearer", "tampered", "jwt_alg_none"),
    CredentialVariant("cookie", "tampered", "cookie_value_corrupt"),
])
def test_a_context_outside_the_tamper_accounts_sends_no_variant(
    monkeypatch, variant, operator_static,
):
    """R7 with the Slice 3 body: an operator-registered or unbound context (no run account,
    no declared tamper account) is refused every variant, with nothing sent. The Slice 3 suite
    (tests/test_auth_token_tamper.py) holds the accepted twins of bound declared accounts."""
    seam = _SeamKit(monkeypatch)
    if operator_static:
        seam.kit.auth.register(
            "static-ctx", origin=ORIGIN, operator_static=True,
            headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
        )
        context_id = "static-ctx"
    else:
        context_id = CONTEXT
    seam.kit.auth.allow_credential_variants(("test1",))
    _answer_items(seam.kit, **{"Set-Cookie": "sid=fresh; Path=/"})
    before = seam.kit.auth.metadata(context_id)
    outcome = seam.probe("variant", auth_context_id=context_id, credential_variant=variant)
    assert seam.kit.target.requests == []
    record = outcome.record
    assert record["response"] is None
    assert record["execution"]["error"] == f"AuthContextError: {CREDENTIAL_VARIANT_UNAVAILABLE}"
    assert record["request"]["credential_variant"] == variant.label
    assert "auth_context_id" not in record["request"]
    assert seam.kit.auth.metadata(context_id) == before
    # Paired: the context's own credential still works through the same sender.
    owned = seam.probe("owned", auth_context_id=context_id)
    assert owned.record["response"]["status"] == 200
    assert seam.sent()[0].headers["Authorization"] == f"Bearer {OPERATOR_TOKEN}"


def test_forged_values_are_registered_before_the_send_and_the_context_is_untouched(
    monkeypatch,
):
    """Sign-off note (1) / R2-R3, with a stand-in for the Slice 3 body."""
    seam = _SeamKit(monkeypatch)
    order: list[str] = []
    registered: list[tuple[str, ...]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        order.append("sent")
        return httpx.Response(
            200, json={"echo": request.headers.get("Authorization", "")},
            headers={"Set-Cookie": "sid=server-set; Path=/"},
        )

    seam.kit.target.paths["/api/items"] = respond
    seen: dict[str, Any] = {}

    def inject_variant(context_id, url, headers, variant, *, method, register_secrets):
        seen.update(context_id=context_id, url=url, variant=variant, method=method)
        register_secrets((FORGED,))
        registered.append((FORGED,))
        order.append("registered")
        return {**headers, "Authorization": f"Bearer {FORGED}"}

    monkeypatch.setattr(seam.kit.auth, "inject_variant", inject_variant)
    real_register = seam.kit.traffic.register_run_secrets
    monkeypatch.setattr(
        seam.kit.traffic, "register_run_secrets",
        lambda worker, *values: (order.append("indexed"), real_register(worker, *values))[1],
    )
    before = seam.kit.auth.metadata(CONTEXT)
    variant = CredentialVariant("bearer", "tampered", "jwt_sig_strip")
    outcome = seam.probe("tampered", auth_context_id=CONTEXT, credential_variant=variant)

    assert order == ["indexed", "registered", "sent"]
    assert seen == {"context_id": CONTEXT, "url": ITEMS, "variant": variant, "method": "GET"}
    (sent,) = seam.sent()
    assert sent.headers.get_list("authorization") == [f"Bearer {FORGED}"]
    assert outcome.record["response"]["status"] == 200
    assert outcome.record["request"]["credential_variant"] == "bearer:tampered:jwt_sig_strip"
    assert "auth_context_id" not in outcome.record["request"]
    # R3: the response's Set-Cookie never reaches the stored context.
    assert seam.kit.auth.metadata(CONTEXT) == before
    # The forged value is a run secret: the public copy of the record masks it.
    public = json.dumps(seam.kit.traffic.record(WORKER, "tampered"))
    assert FORGED not in public


@pytest.mark.parametrize("pending", [False, True], ids=["expired", "revalidation-pending"])
def test_variant_send_preserves_stored_trust(monkeypatch, pending):
    seam = _SeamKit(monkeypatch)
    _answer_items(seam.kit)
    auth = seam.kit.auth
    stored = auth._contexts[CONTEXT]
    stored.run_id = "engine-run"
    stored.account_id = "test1"
    auth._account_contexts[(stored.run_id, stored.origin, stored.account_id)] = CONTEXT
    stored.principal_id = "stored-principal"
    stored.trusted_snapshot_id = "stored-snapshot"
    stored.verified_until = monotonic() + 60
    stored.trusted_until = datetime.now(UTC) + timedelta(minutes=5 if pending else -5)
    stored.revalidation_pending = pending
    stored.reviewed_roster_digest = "stored-roster"
    inventory = object()
    stored.reviewed_inventories["items"] = inventory
    expected = replace(stored, reviewed_inventories={"items": inventory})
    monkeypatch.setattr(auth, "inject_variant", lambda context_id, url, headers, *a, **k: headers)
    snapshot_lookups = []
    snapshot_id = auth.snapshot_id

    def observe_snapshot(context_id, url):
        snapshot_lookups.append((context_id, url))
        return snapshot_id(context_id, url)

    monkeypatch.setattr(auth, "snapshot_id", observe_snapshot)
    outcome = seam.probe(
        "without-credential", auth_context_id=CONTEXT,
        credential_variant=CredentialVariant("bearer", "absent"),
    )

    assert outcome.record["response"]["status"] == 200
    (sent,) = seam.sent()
    assert "Authorization" not in sent.headers
    assert stored == expected
    assert snapshot_lookups == []
    assert "auth_context_id" not in outcome.record["request"]
    assert "auth_snapshot_id" not in outcome.record["execution"]


def test_a_sender_written_before_the_seam_still_works(monkeypatch):
    """A three-argument `send` (test doubles, older wiring) gets no new keyword."""
    seam = _SeamKit(monkeypatch)
    calls: list[tuple] = []
    real = seam.sender.send

    def legacy(arguments, context, producer=""):
        calls.append((arguments["url"], producer))
        return real(arguments, context, producer)

    seam.sender = replace(seam.sender, send=legacy)
    _answer_items(seam.kit)
    assert seam.probe("legacy", extra_headers={"Origin": PROBE_ORIGIN}).refusal == ""
    assert calls == [(ITEMS, "")]


# --------------------------------------------------------------------------- CredentialVariant


def test_credential_variant_is_a_closed_vocabulary_whose_label_hides_claims():
    claim = CredentialVariant(
        "bearer", "tampered", "jwt_claim_swap", claim="sub", claim_value_from="literal:admin",
    )
    assert claim.label == "bearer:tampered:jwt_claim_swap"
    assert "admin" not in repr(claim) and "sub" not in repr(claim).replace("jwt_claim_swap", "")
    assert CredentialVariant("cookie", "absent").label == "cookie:absent"
    for bad in (
        dict(carrier="basic", mode="owner"),
        dict(carrier="bearer", mode="replay"),
        dict(carrier="bearer", mode="tampered"),
        dict(carrier="bearer", mode="owner", mutation="jwt_alg_none"),
        dict(carrier="bearer", mode="tampered", mutation="cookie_value_corrupt"),
        dict(carrier="cookie", mode="tampered", mutation="jwt_sig_strip"),
        dict(carrier="bearer", mode="tampered", mutation="jwt_claim_swap"),
        dict(carrier="bearer", mode="tampered", mutation="jwt_alg_none", claim="sub",
             claim_value_from="literal:x"),
    ):
        with pytest.raises(ValueError):
            CredentialVariant(**bad)


def test_inject_variant_stub_refuses_with_a_public_reason_and_reads_nothing():
    store = AuthContextStore()
    store.register(CONTEXT, origin=ORIGIN, headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"})
    registered: list[Any] = []
    with pytest.raises(AuthContextError) as refused:
        store.inject_variant(
            CONTEXT, ITEMS, {}, CredentialVariant("bearer", "owner"),
            register_secrets=registered.append,
        )
    assert CREDENTIAL_VARIANT_UNAVAILABLE in PUBLIC_AUTH_REASONS
    assert public_auth_reason(refused.value) == CREDENTIAL_VARIANT_UNAVAILABLE
    assert OPERATOR_TOKEN not in str(refused.value) and registered == []


# --------------------------------------------------------------------------- write policy


POLICY = WritePolicy(
    mode="test_account", lab_confirmed=True, accounts=("test1",),
    allow=(WritePolicyEntry("/api/inquiries/**", ("POST",)),),
)


def test_policy_config_carries_the_write_policy_through_every_copy():
    assert PolicyConfig().write_policy is None
    base = PolicyConfig(
        allowed_hosts=("bank.test",),
        approvals=(Approval("APR-1", "http_send", "POST", ORIGIN + "/api/x", 1),),
        write_policy=POLICY,
    )
    assert _proxy_policy(base).write_policy is POLICY
    assert replace(base, approvals=()).write_policy is POLICY
    assert POLICY.to_json()["ruleset"] == WRITE_POLICY_RULESET == "write-policy-1"
    assert POLICY.to_json()["allow"] == [{"path": "/api/inquiries/**", "methods": ["POST"]}]


def test_guard_accepts_the_ledger_and_call_id_and_decides_as_before():
    spec_get = ToolSpec("http_request", "", {"type": "object"}, lambda a, c: ToolOutput(""))
    spec_send = replace(spec_get, name="http_send", mutating=True)
    policy = PolicyConfig(
        allowed_hosts=("bank.test",),
        approvals=(Approval("APR-1", "http_send", "POST", ORIGIN + "/api/ok", 1),),
    )
    ledger = WritePolicyLedger("engine-run", POLICY)
    cases = [
        (spec_get, {"method": "GET", "url": ITEMS}),
        (spec_get, {"method": "GET", "url": "https://elsewhere.test/"}),
        (spec_send, {"method": "POST", "url": ORIGIN + "/api/ok"}),
        (spec_send, {"method": "POST", "url": ORIGIN + "/api/inquiries/1"}),
    ]
    plain, seamed = DefaultPolicyGuard(policy), DefaultPolicyGuard(policy, write_ledger=ledger)
    assert plain.write_ledger is None and seamed.write_ledger is ledger
    for spec, arguments in cases:
        expected = plain.check(spec, dict(arguments), worker_run_id="w")
        assert seamed.check(spec, dict(arguments), worker_run_id="w", call_id="c-1") == expected
    # The seam guard spent the one approval exactly as the plain guard did.
    assert not seamed.check(spec_send, {"method": "POST", "url": ORIGIN + "/api/ok"}).allowed


def test_ledger_reserves_once_redeems_once_and_build_guard_injects_it():
    # Slice 2 replaced the seam shell: one reservation charges and issues one ticket, the
    # ticket redeems once, and close() refuses everything afterwards (RFC 2.3, L3).
    ledger = WritePolicyLedger("engine-run", POLICY)
    assert (ledger.engine_run_id, ledger.policy) == ("engine-run", POLICY)
    assert ledger.reserve("w", "c", "POST", ORIGIN + "/api/inquiries/1", 0) is True
    assert ledger.redeem("w", "c", "POST", ORIGIN + "/api/inquiries/1") == 0
    assert ledger.redeem("w", "c", "POST", ORIGIN + "/api/inquiries/1") is None
    assert not ledger.closed
    ledger.close()
    assert ledger.closed
    assert ledger.reserve("w", "after-close", "POST", ORIGIN + "/api/inquiries/1", 0) is False
    assert ledger.redeem("w", "after-close", "POST", ORIGIN + "/api/inquiries/1") is None
    with pytest.raises(ValueError):
        WritePolicyLedger(" ", POLICY)
    assert _run_write_ledger(PolicyConfig(), "run", {}) is None
    created = _run_write_ledger(PolicyConfig(write_policy=POLICY), "run", {})
    assert isinstance(created, WritePolicyLedger) and created.engine_run_id == "run"
    assert _build_guard(PolicyConfig(), write_ledger=created).write_ledger is created
    assert _build_guard(PolicyConfig()).write_ledger is None


# ----------------------------------------------------------------- run bindings (W7, L1)


class _Stop(Exception):
    """Ends a call right after the guard under test was built; nothing is sent."""


class _FakeProxy:
    """Stands in for `HttpForwardProxy`: records the guard it was given, listens on nothing."""

    built: list[_FakeProxy] = []

    def __init__(self, *_args: Any, guard: DefaultPolicyGuard, **_kwargs: Any) -> None:
        self.guard = guard
        _FakeProxy.built.append(self)

    def start(self) -> _FakeProxy:
        return self

    def close(self) -> None:
        pass


def _fake_proxy(monkeypatch: pytest.MonkeyPatch) -> list[_FakeProxy]:
    _FakeProxy.built = []
    monkeypatch.setattr(app_module, "HttpForwardProxy", _FakeProxy)
    return _FakeProxy.built


def _harness(**options: Any) -> Harness:
    return Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",), write_policy=POLICY),
        ),
        model=ScriptedClient([]), **options,
    )


def _engine(harness: Harness, run_dir: Any) -> Any:
    return harness._build_engine(
        ObjectiveSpec("Check writes"), run_dir, planner_model=None,
        revalidator=None, exporter=None,
    )


def test_guard_accepts_an_auth_store_and_decides_as_before():
    spec_get = ToolSpec("http_request", "", {"type": "object"}, lambda a, c: ToolOutput(""))
    spec_send = replace(spec_get, name="http_send", mutating=True)
    policy = PolicyConfig(
        allowed_hosts=("bank.test",),
        approvals=(Approval("APR-1", "http_send", "POST", ORIGIN + "/api/ok", 1),),
    )
    store = AuthContextStore()
    plain, bound = DefaultPolicyGuard(policy), DefaultPolicyGuard(policy, auth_store=store)
    # Absent by default: no resolver, so W7 can never resolve an account (fail closed).
    assert plain.auth_store is None and bound.auth_store is store
    assert _build_guard(policy).auth_store is None
    assert _build_guard(policy, auth_store=store).auth_store is store
    for spec, arguments in (
        (spec_get, {"method": "GET", "url": ITEMS}),
        (spec_get, {"method": "GET", "url": "https://elsewhere.test/"}),
        (spec_send, {"method": "POST", "url": ORIGIN + "/api/ok"}),
        (spec_send, {"method": "POST", "url": ORIGIN + "/api/inquiries/1"}),
    ):
        assert bound.check(spec, dict(arguments), worker_run_id="w") == plain.check(
            spec, dict(arguments), worker_run_id="w",
        )


def test_every_guard_of_one_engine_run_holds_its_auth_store_and_ledger(tmp_path, monkeypatch):
    proxies = _fake_proxy(monkeypatch)
    harness = _harness(use_http_proxy=True)
    run_a, run_b = tmp_path / "run-a", tmp_path / "run-b"
    run_a.mkdir()
    run_b.mkdir()
    engine_a, engine_b = _engine(harness, run_a), _engine(harness, run_b)
    guard_a, guard_b = engine_a._worker._executor.guard, engine_b._worker._executor.guard
    assert isinstance(guard_a.auth_store, AuthContextStore)
    assert isinstance(guard_a.write_ledger, WritePolicyLedger)
    assert guard_a.write_ledger.engine_run_id == "run-a"
    # One store and one budget per run: never shared with another run's guard.
    assert guard_b.auth_store is not guard_a.auth_store
    assert guard_b.write_ledger is not guard_a.write_ledger
    # The harness-level base guard has neither.
    base_guard = harness._executor.guard
    assert base_guard.auth_store is None and base_guard.write_ledger is None

    close = engine_a._on_open_resources()
    try:
        (proxy,) = proxies
        assert proxy.guard is not guard_a
        assert proxy.guard.auth_store is guard_a.auth_store
        assert proxy.guard.write_ledger is guard_a.write_ledger
        assert harness._run_write_ledger_for("run-a") is guard_a.write_ledger
    finally:
        close()
    # Closed with the run, and still the one instance a later revalidation receives.
    assert guard_a.write_ledger.closed
    assert harness._run_write_ledger_for("run-a") is guard_a.write_ledger
    assert harness._run_write_ledger_for("run-unknown") is None


def _revalidate(harness: Harness, run_dir: Any, monkeypatch: pytest.MonkeyPatch, **kwargs: Any):
    """Run `revalidate_run` up to the revalidator; return the guards it was handed."""
    guards: list[DefaultPolicyGuard] = []

    def revalidator(*_args: Any, policy_guard: DefaultPolicyGuard, **_kwargs: Any) -> Any:
        guards.append(policy_guard)
        raise _Stop

    def no_fresh_budget(*_args: Any) -> Any:
        raise AssertionError("revalidation must never create a write-policy ledger")

    monkeypatch.setattr(app_module, "SafeHttpVulnerabilityRevalidator", revalidator)
    monkeypatch.setattr(app_module, "_run_write_ledger", no_fresh_budget)
    proxies = _fake_proxy(monkeypatch)
    result = SimpleNamespace(run_id=run_dir.name, objective=ObjectiveSpec("Check writes"))
    with pytest.raises(_Stop):
        harness.revalidate_run(result, run_dir, use_http_proxy=True, **kwargs)
    (proxy,) = proxies
    return guards[0], proxy.guard


def test_revalidation_shares_the_runs_ledger_even_after_close(tmp_path, monkeypatch):
    harness = _harness()
    ledger = WritePolicyLedger(tmp_path.name, POLICY)
    reval_guard, proxy_guard = _revalidate(harness, tmp_path, monkeypatch, write_ledger=ledger)
    assert reval_guard.write_ledger is ledger and proxy_guard.write_ledger is ledger

    ledger.close()
    reval_guard, proxy_guard = _revalidate(harness, tmp_path, monkeypatch, write_ledger=ledger)
    assert reval_guard.write_ledger is ledger and proxy_guard.write_ledger is ledger
    assert ledger.reserve("w", "c", "POST", ORIGIN + "/api/inquiries/1", 0) is False

    # Standalone (no engine run): no ledger at all, so no policy write can be allowed.
    reval_guard, proxy_guard = _revalidate(harness, tmp_path, monkeypatch)
    assert reval_guard.write_ledger is None and proxy_guard.write_ledger is None


def test_revalidation_refuses_another_runs_ledger_before_building_anything(
    tmp_path, monkeypatch,
):
    harness = _harness()
    built: list[Any] = []
    monkeypatch.setattr(app_module, "_build_guard", lambda *a, **k: built.append(k))
    result = SimpleNamespace(run_id=tmp_path.name, objective=ObjectiveSpec("Check writes"))
    with pytest.raises(ValueError, match="another engine run"):
        harness.revalidate_run(
            result, tmp_path, write_ledger=WritePolicyLedger("other-run", POLICY),
        )
    assert built == []


def test_manager_revalidation_receives_the_engine_runs_own_ledger(tmp_path, monkeypatch):
    harness = _harness()
    run_dir = tmp_path / "run-m"
    run_dir.mkdir()
    engine = _engine(harness, run_dir)
    run_ledger = engine._worker._executor.guard.write_ledger
    received: list[Any] = []
    monkeypatch.setattr(
        harness, "revalidate_run",
        lambda result, run_dir, **kwargs: received.append(kwargs.get("write_ledger")),
    )
    manager = harness.create_manager(out_dir=tmp_path)
    result = SimpleNamespace(run_id="run-m", objective=ObjectiveSpec("Check writes"))
    manager._revalidate(result, run_dir)
    manager._revalidate(result, tmp_path / "never-run")
    assert received[0] is run_ledger and received[1] is None


def test_decide_builds_its_guard_with_the_given_ledger_or_none(monkeypatch):
    seen: list[Any] = []

    def spy(policy: PolicyConfig, **kwargs: Any) -> Any:
        seen.append(kwargs.get("write_ledger"))
        raise _Stop

    harness = _harness()
    monkeypatch.setattr(app_module, "_build_guard", spy)
    ledger = WritePolicyLedger("run-d", POLICY)
    ledger.close()
    for kwargs in ({}, {"write_ledger": ledger}):
        with pytest.raises(_Stop):
            harness.decide("Check writes", **kwargs)
    assert seen[0] is None and seen[1] is ledger and seen[1].closed


def test_decide_rejects_another_runs_ledger_before_building_a_guard(tmp_path, monkeypatch):
    harness = _harness()
    run_a, run_b = tmp_path / "run-a", tmp_path / "run-b"
    run_a.mkdir()
    run_b.mkdir()
    # Keep both engines alive: the harness holds run ledgers weakly, so a discarded engine's
    # ledger may be collected at any GC pass.
    engines = (_engine(harness, run_a), _engine(harness, run_b))
    ledger_a = harness._run_write_ledger_for("run-a")
    ledger_b = harness._run_write_ledger_for("run-b")
    assert ledger_a is not None and ledger_b is not None

    seen: list[WritePolicyLedger | None] = []

    def spy(policy: PolicyConfig, *, write_ledger: WritePolicyLedger | None = None) -> Any:
        seen.append(write_ledger)
        raise _Stop

    monkeypatch.setattr(app_module, "_build_guard", spy)
    with pytest.raises(ValueError, match="another engine run"):
        harness.decide("Check writes", run_dir=run_a, write_ledger=ledger_b)
    assert seen == []

    with pytest.raises(_Stop):
        harness.decide("Check writes", run_dir=run_a, write_ledger=ledger_a)
    assert len(seen) == 1 and seen[0] is ledger_a
    del engines  # alive until here


def test_write_policy_1_parses_a_valid_declaration_and_refuses_an_invalid_one(tmp_path):
    # Slice 2 replaced the seam's blanket refusal with the write-policy-1 parser; the full
    # parser matrix lives in tests/test_write_policy.py.
    raw = {"mode": "test_account", "lab_confirmed": True, "accounts": ["test1"],
           "allow": [{"path": "/api/inquiries/**", "methods": ["POST"]}]}
    parsed = parse_write_policy(raw, target_base_url="http://127.0.0.1:9/")
    assert parsed.to_json() == POLICY.to_json()
    with pytest.raises(WritePolicyError) as unknown:
        check_write_policy_accounts(
            POLICY, target_base_url="http://127.0.0.1:9/", account_origins={},
        )
    assert unknown.value.path == "$.write_policy.accounts[0]"
    for declared in (raw, {"mode": "off"}):
        cfg = load_experiment(write(tmp_path, mutated(write_policy=declared)))
        assert cfg.write_policy is not None and cfg.write_policy.mode == declared["mode"]
    with pytest.raises(ExperimentError, match=r"\$\.write_policy\.lab_confirmed"):
        load_experiment(write(tmp_path, mutated(write_policy={**raw, "lab_confirmed": False})))


def test_write_policy_account_validation_receives_only_login_reference_origins(
    tmp_path, monkeypatch,
):
    cfg = replace(load_experiment(write(tmp_path, mutated())), write_policy=POLICY)
    config = HarnessConfig(
        credentials={"test1": "example-password", "pin": "4761"},
        credential_origins={"test1": "https://other.test", "pin": ORIGIN},
        login_credentials={
            "test1": CredentialReference("test1", "example-user", "example-password", ORIGIN),
        },
    )
    monkeypatch.setattr(run_plan_module, "HarnessConfig", lambda: config)

    def reject(policy, *, target_base_url, account_origins):
        assert policy is POLICY
        assert target_base_url == cfg.target.base_url
        assert account_origins == {"test1": ORIGIN}
        raise WritePolicyError("$.write_policy.accounts", "seam test refusal")

    monkeypatch.setattr(run_plan_module, "check_write_policy_accounts", reject)
    with pytest.raises(ExperimentError, match="seam test refusal"):
        run_experiment(cfg, model=Scripted(), out_dir=tmp_path / "output")


# --------------------------------------------------------------------------- experiment keys


def test_absent_keys_keep_the_effective_config_unchanged(tmp_path):
    cfg = load_experiment(write(tmp_path, mutated()))
    assert (cfg.write_policy, cfg.passive_http_verify, cfg.auth_token_tamper) == (
        None, False, None)
    record = cfg.to_dict()
    assert not {"write_policy", "passive_http_verify", "private_tools"} & set(record)


def test_passive_http_verify_key_round_trips(tmp_path):
    cfg = load_experiment(write(tmp_path, mutated(passive_http_verify={"enabled": True})))
    assert cfg.passive_http_verify is True
    assert cfg.to_dict()["passive_http_verify"] == {"enabled": True}
    off = load_experiment(write(tmp_path, mutated(passive_http_verify={"enabled": False}), "o"))
    assert off.passive_http_verify is False and "passive_http_verify" not in off.to_dict()
    for bad in ({}, {"enabled": "yes"}, {"enabled": True, "extra": 1}, True):
        with pytest.raises(ExperimentError, match=r"\$\.passive_http_verify"):
            load_experiment(write(tmp_path, mutated(passive_http_verify=bad), "bad.json"))


def test_auth_token_tamper_key_parses_round_trips_and_needs_its_profile(tmp_path):
    declared = {"accounts": ["test1", "test2"], "max_tampered_requests_per_account": 5}
    cfg = load_experiment(write(
        tmp_path, mutated(private_tools={AUTH_TOKEN_TAMPER_TOOL: declared}),
    ))
    assert cfg.auth_token_tamper == AuthTokenTamperSettings(("test1", "test2"), 5)
    assert cfg.to_dict()["private_tools"] == {AUTH_TOKEN_TAMPER_TOOL: declared}
    default = load_experiment(write(tmp_path, mutated(
        private_tools={AUTH_TOKEN_TAMPER_TOOL: {"accounts": ["test1"]}}), "d.json"))
    assert default.auth_token_tamper.max_tampered_requests_per_account == 12
    for bad in (
        {"accounts": []}, {"accounts": ["a", "a"]}, {"accounts": [" "]},
        {"accounts": ["a"], "max_tampered_requests_per_account": 13},
        {"accounts": ["a"], "max_tampered_requests_per_account": 0},
        {"accounts": ["a"], "token": "x"},
    ):
        with pytest.raises(ExperimentError, match=AUTH_TOKEN_TAMPER_TOOL):
            load_experiment(write(tmp_path, mutated(
                private_tools={AUTH_TOKEN_TAMPER_TOOL: bad}), "bad.json"))
    with pytest.raises(ExperimentError, match=f"requires {AUTH_TAMPER_PROFILE_ID}"):
        load_experiment(write(tmp_path, mutated(
            worker_profiles=["general"],
            private_tools={AUTH_TOKEN_TAMPER_TOOL: {"accounts": ["a"]}}), "sel.json"))
    # The bound profile ships with Slice 3: until then the run refuses to start.
    if AUTH_TAMPER_PROFILE_ID not in load_snapshot().profiles:
        with pytest.raises(ExperimentError, match="is not installed"):
            require_oracle_profile(cfg)


# --------------------------------------------------------------------------- registration


def _names(**options: Any) -> list[str]:
    store, auth = TransactionStore(), AuthContextStore()
    return [spec.name for spec in default_tools(
        store, ToolLimits(), auth_store=auth,
        param_discover_authorize_for=lambda spec: (lambda method, url, worker: None),
        **options,
    )]


def test_tools_are_registered_only_when_declared(tmp_path):
    base = _names()
    assert PASSIVE_HTTP_VERIFY_TOOL not in base and AUTH_TOKEN_TAMPER_TOOL not in base
    passive = _names(passive_http_verify_artifact_root=tmp_path / "p")
    assert [name for name in passive if name not in base] == [PASSIVE_HTTP_VERIFY_TOOL]
    tamper = _names(
        auth_token_tamper=AuthTokenTamperSettings(("test1",)),
        auth_token_tamper_artifact_root=tmp_path / "t",
    )
    assert [name for name in tamper if name not in base] == [AUTH_TOKEN_TAMPER_TOOL]
    # Settings without an artifact root (or the reverse) register nothing.
    assert _names(auth_token_tamper=AuthTokenTamperSettings(("test1",))) == base


def test_passive_verifier_receives_original_declared_secrets_by_origin(tmp_path, monkeypatch):
    cfg = load_experiment(write(tmp_path, mutated(passive_http_verify={"enabled": True})))
    pin, other_pin, password = "4761", "8206", "synthetic:pass word"
    config = HarnessConfig(
        credentials={"pin": pin, "other-pin": other_pin, "unbound": "unbound-secret"},
        credential_origins={"pin": ORIGIN, "other-pin": "https://other.test", "unbound": None},
        login_credentials={"test1": CredentialReference("test1", "example", password, ORIGIN)},
    )
    monkeypatch.setattr(run_plan_module, "HarnessConfig", lambda: config)
    seen = []
    original = builtin_module.passive_http_verify_tool

    def capture(*args, declared_secrets, **kwargs):
        seen.append(declared_secrets)
        return original(*args, declared_secrets=declared_secrets, **kwargs)

    monkeypatch.setattr(builtin_module, "passive_http_verify_tool", capture)
    run_experiment(
        cfg, model=Scripted(), out_dir=tmp_path / "output", capture_model_exchanges=False,
    )
    (declared_secrets,) = seen

    assert declared_secrets(ITEMS) == (pin, password)
    assert declared_secrets("https://other.test/path") == (other_pin,)
    assert declared_secrets("https://unknown.test/") == ()
    assert declared_secrets("invalid") == ()
    assert pin not in declared_secrets.__self__._literal_secrets()


def test_tools_outside_a_call_scope_or_unknown_baseline_send_nothing(tmp_path):
    # Slice 1 replaced the passive stub: with no executor scope its one host GET is refused
    # by HostGetSender (gate parity), so nothing is sent, stored or written.
    # Slice 3 filled the tamper handler: an unknown baseline is refused before anything is read.
    sent: list[httpx.Request] = []
    store, auth = TransactionStore(), AuthContextStore()
    specs = {spec.name: spec for spec in default_tools(
        store, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(lambda r: (sent.append(r), httpx.Response(200))[1]),
        param_discover_authorize_for=lambda spec: (lambda method, url, worker: None),
        passive_http_verify_artifact_root=tmp_path / "p",
        auth_token_tamper=AuthTokenTamperSettings(("test1",)),
        auth_token_tamper_artifact_root=tmp_path / "t",
    )}
    passive = specs[PASSIVE_HTTP_VERIFY_TOOL].handler(
        {"check": "missing_hsts", "url": ITEMS}, ToolContext(WORKER, "p-1"))
    tamper = specs[AUTH_TOKEN_TAMPER_TOOL].handler(
        {"baseline_call_id": "b", "mutation": "jwt_alg_none"}, ToolContext(WORKER, "t-1"))
    assert (passive.is_error, passive.policy_blocked, passive.content) == (
        True, True, HTTP_REQUEST_UNAVAILABLE_BLOCK)
    assert passive.findings == ()
    assert tamper.is_error and json.loads(tamper.content)["refused"] == BASELINE_NOT_ELIGIBLE
    assert sent == [] and store.ids(WORKER) == []
    assert not any(tmp_path.iterdir())


def test_coverage_verifiers_are_served_only_to_their_bound_profile(tmp_path):
    store, auth = TransactionStore(), AuthContextStore()
    registry = ToolRegistry()
    registry.register_all(default_tools(
        store, ToolLimits(), auth_store=auth,
        param_discover_authorize_for=lambda spec: (lambda method, url, worker: None),
        passive_http_verify_artifact_root=tmp_path / "p",
        auth_token_tamper=AuthTokenTamperSettings(("test1",)),
        auth_token_tamper_artifact_root=tmp_path / "t",
    ))
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    snapshot = load_snapshot()
    general = snapshot.profiles["general"]
    both = (PASSIVE_HTTP_VERIFY_TOOL, AUTH_TOKEN_TAMPER_TOOL)
    # general.json lists both itself (passive in Slice 1, tamper in Iter52 Track B) and its
    # binding serves it both.
    assert set(both) <= set(general.allowed_tools)
    for derive in (True, False):
        catalog_, _ = _task_tooling(
            snapshot, general, () if derive else both, 5, registry, executor,
            derive_from_profile=derive,
        )
        assert set(both) <= set(catalog_.names())
    # Any other profile listing both gets neither, whatever the task asks for.
    other = replace(general, id="bola_idor", allowed_tools=("http_request", *both))
    for derive in (True, False):
        catalog_, _ = _task_tooling(
            snapshot, other, () if derive else both, 5, registry, executor,
            derive_from_profile=derive,
        )
        assert not set(both) & set(catalog_.names())
    tamper_profile = replace(general, id=AUTH_TAMPER_PROFILE_ID, allowed_tools=both)
    catalog_, _ = _task_tooling(
        snapshot, tamper_profile, (), 5, registry, executor, derive_from_profile=True,
    )
    assert set(catalog_.names()) == {AUTH_TOKEN_TAMPER_TOOL}


# --------------------------------------------------------------------------- report wiring


def test_bindings_are_verifier_producers_of_their_one_profile():
    passive, tamper = HOST_VERIFIER_TOOLS[PASSIVE_HTTP_VERIFY_TOOL], (
        HOST_VERIFIER_TOOLS[AUTH_TOKEN_TAMPER_TOOL])
    assert (passive.profile_id, tamper.profile_id) == ("general", AUTH_TAMPER_PROFILE_ID)
    assert (passive.shared_profiles, tamper.shared_profiles) == (frozenset(), {"general"})
    assert {PASSIVE_HTTP_VERIFY_TOOL, AUTH_TOKEN_TAMPER_TOOL} <= VERIFIER_TOOLS
    assert len(passive.checks) == 10 and "open_redirect" not in passive.checks
    assert tamper.checks == {
        "jwt_signature_validation", "jwt_claim_integrity", "session_cookie_integrity"}


TITLES = (
    "SQL Injection",
    "쿠키변조",
    "화면 내 중요정보평문노출 방지",
    "시스템 운영정보노출 방지",
    "세션 관리",
)


@pytest.mark.parametrize(("tool", "check", "item"), [
    (PASSIVE_HTTP_VERIFY_TOOL, "debug_stack_trace_disclosure", "I-4"),
    (PASSIVE_HTTP_VERIFY_TOOL, "cors_credentialed_origin_reflection", "I-4"),
    (PASSIVE_HTTP_VERIFY_TOOL, "credential_value_disclosure", "I-3"),
    (AUTH_TOKEN_TAMPER_TOOL, "session_cookie_integrity", "I-2"),
])
def test_coverage_verifier_fail_fails_its_one_checklist_item(tool, check, item):
    result = bound(attested("v1", check, tool=tool), titles=TITLES)
    assert verifier_attributions(result, catalog(TITLES)) == {"v1": (item,)}


@pytest.mark.parametrize(("tool", "check"), [
    (PASSIVE_HTTP_VERIFY_TOOL, "missing_hsts"),  # no item names it
    (PASSIVE_HTTP_VERIFY_TOOL, "cookie_missing_httponly"),  # a flag is not cookie tampering
    (AUTH_TOKEN_TAMPER_TOOL, "jwt_signature_validation"),
    (AUTH_TOKEN_TAMPER_TOOL, "debug_stack_trace_disclosure"),  # outside its binding
    ("http_request", "debug_stack_trace_disclosure"),  # not a verifier
    ("pentest_oracle", "credential_value_disclosure"),  # another binding's tool
])
def test_other_checks_and_producers_fail_no_item(tool, check):
    result = bound(attested("v1", check, tool=tool), titles=TITLES)
    assert verifier_attributions(result, catalog(TITLES)) == {}
