"""Iteration 1 acceptance on the real lineage host (design 6 S1; P0-1, P0-8, P0-9).

The lineage suites drive `lineage_fakes.FakeLineageHost`. Here every exclusion input comes from
the production objects a run assembles: a real `TransactionStore` (run-secret index, worker
bindings, coverage gaps), the app's `_RunLineageHost` over it and a real `AuthContextStore`,
the real `IntentContextStore` seal and issue path, and the `ExclusionState` the host builds.

Contract (design 2.3, proposed RFC I16): no coverage state of the run-secret index alone makes a
grammar-valid, previously unused intent ID inadmissible or tombstones a record; a gap still
suppresses free text, and a value the index or the auth store knows is still excluded.
Observable failure: the run 5ce5989c stall, where one unattested producer tombstoned the whole
ledger and every later intent ID was rejected as id_excluded until the run ended.

Scripted inputs only (fixed records from tests/lineage_fakes.py, a fake sqlmap executable from
tests/test_sqlmap_attestation.py): not a provider or live-target verification.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import lineage_fakes as fx
import pytest
from test_sqlmap_attestation import (
    RAW_ARGS,
    RAW_BEARER,
    RAW_COOKIE,
    _raw_scanner,
)

from base_harness.app import _RunLineageHost
from base_harness.config import CredentialReference, PolicyConfig
from base_harness.intent_context import (
    POLICY_1,
    POLICY_1_ID,
    IntentContextStore,
    LineageHandoff,
    LineageRoundInput,
    RejectionCode,
    append_projected,
    check_prior_intent_refs,
    classify_own_id,
    collect_account_states,
    disclose_prior_intent,
    freeze_handoff,
)
from base_harness.planner.lineage_payload import LineagePayloadBuilder
from base_harness.tools import auth as auth_module
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common import browser_login
from base_harness.tools.builtin.common.auth_handoff import (
    LEASE_EXPIRED_MESSAGE,
    NO_CONTEXT_MESSAGE,
    auth_context_handoff_tool,
)
from base_harness.tools.builtin.sqli import sqlmap as sqlmap_module
from base_harness.tools.builtin.sqli.sqlmap import sqlmap_scan_tool
from base_harness.tools.secret_index import CoverageGap
from base_harness.tools.transactions import TransactionStore
from base_harness.types import CONTEXT_MODE_INTENT_LINEAGE, ToolContext

RUN = fx.RUN_ID
ORIGIN = fx.ORIGIN
# A run secret registered before the gap opens (browser-login style), and an auth context ID.
SECRET = "zq7livesecret"
CONTEXT_ID = "ctxlivealice"
FRESH_ID = "fresh_r4_probe"


class _Run:
    """One planner run: the real stores and host, sealing and issuing like the engine does."""

    def __init__(self) -> None:
        self.transactions = TransactionStore()
        self.auth = AuthContextStore()
        self.auth.register(CONTEXT_ID, origin=ORIGIN)
        self.host = _RunLineageHost(self.auth, self.transactions, RUN)
        self.store = IntentContextStore(RUN, POLICY_1, True)

    def bind(self, worker_run_id: str) -> None:
        self.transactions.bind_worker(worker_run_id, RUN, "i")

    def seal(self, round_index: int) -> int:
        """Two executed general-profile records per round, each with one OK call and one
        transaction pointer, projected under one state read for the seal."""
        batch = [fx.synthetic_record(round_index, seq) for seq in range(2)]
        for record in batch:
            self.bind(record.worker_run_id)
        return append_projected(self.store, batch, self.host.exclusion_state(RUN))

    def issue(self, round_index: int) -> tuple[LineageRoundInput, LineageHandoff]:
        state = self.host.exclusion_state(RUN)
        accounts = collect_account_states(self.host, RUN, round_index, (ORIGIN,), state)
        round_input = self.store.issue_round_input(
            for_round=round_index, exclusion=state, accounts=accounts,
        )
        handoff = freeze_handoff(
            round_input, run_id=RUN, round_index=round_index, policy_id=POLICY_1_ID,
            assurance_policy_present=True, journal_membership=round_input.membership,
            exclusion=state,
        )
        return round_input, handoff


def test_reference_logins_expose_distinct_stable_aliases_in_planner_payload(monkeypatch):
    run = _Run()
    refs = {
        "account_a": CredentialReference("account_a", "operator.alice", "password-one", ORIGIN),
        "account_b": CredentialReference("account_b", "operator.bob", "password-two", ORIGIN),
    }
    monkeypatch.setattr(browser_login, "_browser_login", lambda *args, **kwargs: "token")
    login = browser_login.browser_login_tool(
        run.auth, PolicyConfig(), run.transactions, login_credentials=refs,
    )
    builder = LineagePayloadBuilder("guidance")
    prior_aliases = set()
    for round_index, name in enumerate(refs, 1):
        result = login.handler(
            {"credential_id": name, "url": ORIGIN + "/login", "page_url": ORIGIN + "/",
             "user_selector": "#user", "password_selector": "#password",
             "submit_selector": "#submit", "storage_key": "auth", "token_field": "token",
             "method": "POST", "context_id": f"session{round_index}"},
            ToolContext(RUN, f"login{round_index}"),
        )
        assert not result.is_error, result.content
        round_input, handoff = run.issue(round_index)
        payload = builder.decide_payload(
            {"prior_summaries": []}, round_input, handoff, expected_run_id=RUN,
            round_index=round_index, expected_policy_id=POLICY_1_ID, open_required_work={},
        )
        serialized = json.dumps(payload)
        assert all(ref.user_id not in serialized for ref in refs.values())
        rows = payload["pinned_facts"]["accounts"]
        aliases = {row["account"] for row in rows}
        assert len(rows) == len(aliases) == round_index
        assert all(row["origin"] == ORIGIN and row["state"] == "unpublished" for row in rows)
        assert prior_aliases < aliases
        prior_aliases = aliases


def test_worker_acquires_reference_login_by_planner_alias_without_username(monkeypatch):
    """BUG-02: the planner only ever shows `account-<hmac>`, so that alias must work as
    `account_id` for publish, acquire and revalidate, and no reply may name the operator."""
    now = [auth_module.time.monotonic()]
    monkeypatch.setattr(auth_module.time, "monotonic", lambda: now[0])
    run = _Run()
    username = "operator.alice"
    refs = {"account_a": CredentialReference("account_a", username, "password-one", ORIGIN)}
    monkeypatch.setattr(browser_login, "_browser_login", lambda *args, **kwargs: "token")
    login = browser_login.browser_login_tool(
        run.auth, PolicyConfig(), run.transactions, login_credentials=refs,
    )
    handoff = auth_context_handoff_tool(run.auth, run.transactions)
    run.bind("w-login")
    run.bind("w-reuse")
    login_worker, reuse_worker = ToolContext("w-login", "c1"), ToolContext("w-reuse", "c2")

    logged_in = login.handler(
        {"credential_id": "account_a", "url": ORIGIN + "/login", "page_url": ORIGIN + "/",
         "user_selector": "#user", "password_selector": "#password",
         "submit_selector": "#submit", "storage_key": "auth", "token_field": "token",
         "method": "POST", "context_id": "sessionalias"},
        login_worker,
    )
    assert not logged_in.is_error, logged_in.content
    context_id = json.loads(logged_in.content)["auth_context_id"]

    def planner_accounts(round_index: int) -> list[dict]:
        round_input, frozen = run.issue(round_index)
        payload = LineagePayloadBuilder("guidance").decide_payload(
            {"prior_summaries": []}, round_input, frozen, expected_run_id=RUN,
            round_index=round_index, expected_policy_id=POLICY_1_ID, open_required_work={},
        )
        assert username not in json.dumps(payload)
        return payload["pinned_facts"]["accounts"]

    def call(worker: ToolContext, action: str, account_id: str, **extra: str):
        result = handoff.handler(
            {"action": action, "origin": ORIGIN, "account_id": account_id, **extra}, worker,
        )
        assert username not in result.content
        return result

    def publish(transaction_id: str, account_id: str):
        proof_id = f"w-login:{transaction_id}"
        run.auth.inject(context_id, ORIGIN + "/api/users/me", {}, identity_proof_id=proof_id)
        run.auth.finish_identity_attempt(context_id, proof_id, complete=True)
        run.transactions.add("w-login", {
            "transaction_id": transaction_id,
            "request": {"method": "GET", "url": ORIGIN + "/api/users/me",
                        "auth_context_id": context_id},
            "response": {"status": 200, "body": {
                "state": "captured", "truncated": False,
                "text": '{"id":"76867bce-074f-4ead-81bd-5473e6882a10"}',
            }},
            "execution": {"sent_at": datetime.now(UTC).isoformat()},
        })
        return call(
            login_worker, "publish", account_id, auth_context_id=context_id,
            transaction_id=transaction_id, identity_field="id",
        )

    (row,) = planner_accounts(1)
    alias = row["account"]
    assert re.fullmatch(r"account-[0-9a-f]{32}", alias) and row["state"] == "unpublished"
    expected = {"auth_context_id": context_id, "account_id": alias}

    # The alias is the only account name a reference-login worker is ever shown.
    published = publish("call_me_1", alias)
    assert not published.is_error, published.content
    assert json.loads(published.content) == expected
    assert planner_accounts(2) == [{**row, "state": "lease_fresh"}]

    acquired = call(reuse_worker, "acquire", alias)
    assert not acquired.is_error, acquired.content
    assert json.loads(acquired.content) == expected
    # Existing host-side callers keep the private ID; the reply still shows only the alias.
    assert json.loads(call(reuse_worker, "acquire", username).content) == expected
    assert run.auth.acquire_account(RUN, ORIGIN, username) == context_id
    assert run.auth.resolve_account_id(RUN, ORIGIN, alias) == username

    # A well-formed alias this run never issued, or one from another origin, opens nothing.
    for origin, unknown in ((ORIGIN, "account-" + "0" * 32), ("https://other.test", alias)):
        refused = handoff.handler(
            {"action": "acquire", "origin": origin, "account_id": unknown}, reuse_worker,
        )
        assert refused.is_error and refused.content == (
            f"{NO_CONTEXT_MESSAGE}: no login or published context exists for this account_id "
            "on this origin; use the account label the planner listed or this tool returned, "
            "or log in with browser_login"
        )
        assert unknown not in refused.content
    # Receipt tools record `account_id`, so their lookup stays on the private ID.
    with pytest.raises(auth_module.AuthContextError):
        run.auth.acquire_account(RUN, ORIGIN, alias)

    now[0] += 301
    expired = call(reuse_worker, "acquire", alias)
    assert expired.is_error and expired.content == LEASE_EXPIRED_MESSAGE
    revalidating = call(login_worker, "revalidate", alias)
    assert not revalidating.is_error, revalidating.content
    assert json.loads(revalidating.content) == expected
    assert not publish("call_me_2", alias).is_error
    assert json.loads(call(reuse_worker, "acquire", alias).content) == expected


def _ids(round_input: LineageRoundInput) -> list[str]:
    return [record.card.intent_id for record in round_input.snapshot.records]


def _view(round_input, handoff, producer):
    return disclose_prior_intent(
        round_input, handoff, expected_run_id=RUN, consumer_round_index=round_input.round_index,
        expected_policy_id=POLICY_1_ID, producer_intent_id=producer, consumer_profile="general",
        consumer_has_private_inputs=False,
    ).view


def _ref_codes(round_input, handoff, intent_id, refs):
    return check_prior_intent_refs(
        context_mode=CONTEXT_MODE_INTENT_LINEAGE, round_input=round_input, handoff=handoff,
        expected_run_id=RUN, round_index=round_input.round_index,
        expected_policy_id=POLICY_1_ID, intent_id=intent_id, refs=refs,
        round_intent_ids=frozenset({intent_id}), consumer_profile="general",
        consumer_has_private_inputs=False,
    )


def _own(round_input, intent_id):
    return classify_own_id(intent_id, exclusion=round_input.exclusion, final_ids=frozenset())


SEALED = ["s1_0", "s1_1", "s2_0", "s2_1", "s3_0", "s3_1"]


def _three_sealed_rounds() -> tuple[_Run, LineageRoundInput]:
    run = _Run()
    run.bind("w-login")
    run.transactions.register_run_secrets("w-login", SECRET)
    for round_index in (1, 2, 3):
        assert run.seal(round_index) == 2
        round_input, _ = run.issue(round_index + 1)
        assert round_input.exclusion.epoch.complete is True
    assert _ids(round_input) == SEALED
    return run, round_input


def _assert_next_round_survives(
    round_input: LineageRoundInput, handoff: LineageHandoff, *, before: LineageRoundInput,
) -> None:
    """P0-1: the ledger keeps every card, a fresh ID is admitted, an earlier shareable intent
    still yields a view, and P0-2: a known value is still excluded."""
    assert _ids(round_input) == SEALED
    assert not any(record.redacted for record in round_input.snapshot.records)
    assert [record.worker_run_id for record in round_input.snapshot.records] == [
        record.worker_run_id for record in before.snapshot.records]
    assert [record.card.end for record in round_input.snapshot.records] == [
        record.card.end for record in before.snapshot.records]
    assert _own(round_input, FRESH_ID) is None
    assert _ref_codes(round_input, handoff, FRESH_ID, ("s1_0", "s3_1")) == ()
    for producer in ("s1_0", "s3_1"):
        view = _view(round_input, handoff, producer)
        assert view is not None and view.intent_id == producer
    # Exclusion is not off: a registered run secret, an ever-registered context ID and a
    # ctx-N handle inside an intent ID are each still id_excluded (paired with FRESH_ID above).
    for excluded in (f"r4_{SECRET}_probe", f"probe_{CONTEXT_ID}", "probe_ctx-3"):
        assert _own(round_input, excluded) is RejectionCode.ID_EXCLUDED, excluded


# =========================================================================== P0-1 / P0-2 / P0-3


def test_p0_1_gap_after_three_sealed_rounds_keeps_the_ledger_and_admits_fresh_ids():
    run, before = _three_sealed_rounds()
    assert all(record.card.label for record in before.snapshot.records)
    run.transactions.mark_run_secret_coverage_incomplete("w-3-1")
    assert run.transactions.run_secret_coverage_gaps(RUN) == {"producer_unattested": 1}
    round_input, handoff = run.issue(4)
    assert round_input.exclusion.epoch.complete is False
    assert round_input.exclusion.epoch.advanced_from(before.exclusion.epoch)
    _assert_next_round_survives(round_input, handoff, before=before)
    # P0-3: free text has no closed grammar, so under the gap it is suppressed and counted.
    for after, prior in zip(round_input.snapshot.records, before.snapshot.records, strict=True):
        assert (after.card.label, after.card.subject, after.detail_text) == ("", "", "")
        assert after.card.suppressed > prior.card.suppressed
    state = round_input.exclusion
    assert state.excluded("work s1_0") is True and state.excluded_identifier("s1_0") is False


def test_p0_1_allow_control_without_a_gap_keeps_free_text():
    run, before = _three_sealed_rounds()
    round_input, handoff = run.issue(4)
    assert round_input.exclusion.epoch.complete is True
    _assert_next_round_survives(round_input, handoff, before=before)
    assert [record.card.label for record in round_input.snapshot.records] == [
        f"work {intent_id}" for intent_id in SEALED]
    assert round_input.exclusion.excluded("work s1_0") is False


def test_p0_2_secret_learned_after_sealing_tombstones_only_the_record_that_carries_it():
    run, _ = _three_sealed_rounds()
    # A worker run ID is a closed-grammar identifier: once its value is a known secret, the
    # record that carries it is withdrawn even though coverage is complete for everything else.
    run.transactions.register_run_secrets("w-login", "w-2-1")
    run.transactions.mark_run_secret_coverage_incomplete("w-3-1")
    round_input, handoff = run.issue(4)
    assert [record.redacted for record in round_input.snapshot.records] == [
        False, False, False, True, False, False]
    assert _own(round_input, FRESH_ID) is None
    assert _view(round_input, handoff, "s1_0") is not None


# =========================================================================== P0-8 / P0-9


def _scan(run: _Run, tmp_path, mode: str):
    run.bind("w-sqlmap")
    tool = sqlmap_scan_tool(
        run.transactions, executable=_raw_scanner(tmp_path, mode),
        artifact_root=tmp_path / "artifacts", timeout_s=2 if mode == "timeout" else 600,
    )
    return tool.handler(RAW_ARGS, ToolContext("w-sqlmap", "scan", timeout_s=5))


def test_p0_8_attested_sqlmap_run_keeps_coverage_and_excludes_its_raw_cookie(tmp_path):
    run, before = _three_sealed_rounds()
    output = _scan(run, tmp_path, "ok")
    assert not output.is_error
    assert run.transactions.run_secret_coverage_gaps(RUN) == {}
    # The scan's sanitized records are stored on the worker, not indexed again.
    assert len(run.transactions.ids("w-sqlmap")) == 3
    round_input, handoff = run.issue(4)
    assert round_input.exclusion.epoch.complete is True
    _assert_next_round_survives(round_input, handoff, before=before)
    # The Set-Cookie and bearer values seen only in the raw HAR are now run secrets.
    for value in (RAW_COOKIE, RAW_BEARER):
        assert _own(round_input, f"r4_{value}") is RejectionCode.ID_EXCLUDED, value
    # Labels survive: complete coverage suppresses nothing new.
    assert [record.card.label for record in round_input.snapshot.records] == [
        record.card.label for record in before.snapshot.records]


@pytest.mark.parametrize("mode", ["missing", "unparsable"])
def test_bug14_sqlmap_run_without_a_har_is_gateway_attested_and_keeps_lineage(tmp_path, mode):
    # BUG-14 (postmortem 14f39847 2.3): sqlmap stopped before it writes a readable HAR. The
    # gateway's exchange log attests every forwarded request, so no gap opens and the next
    # round's lineage keeps its labels instead of being blanked for the rest of the run.
    run, before = _three_sealed_rounds()
    _scan(run, tmp_path, mode)
    assert run.transactions.run_secret_coverage_gaps(RUN) == {}
    round_input, handoff = run.issue(4)
    assert round_input.exclusion.epoch.complete is True
    _assert_next_round_survives(round_input, handoff, before=before)
    assert [record.card.label for record in round_input.snapshot.records] == [
        record.card.label for record in before.snapshot.records]


@pytest.mark.parametrize("mode", ["missing", "unparsable", "timeout", "short"])
def test_p0_9_unattested_sqlmap_run_opens_a_gap_and_the_next_round_still_plans(
    tmp_path, monkeypatch, mode
):
    # Without a HAR, only a gateway log that could not record every exchange leaves the
    # scan unattested (BUG-14); a HAR that was read but cannot attest always does.
    if mode in {"missing", "unparsable"}:
        monkeypatch.setattr(sqlmap_module, "_GATEWAY_LOG_MAX_BYTES", 0)
    run, before = _three_sealed_rounds()
    _scan(run, tmp_path, mode)
    # One producer_unattested mark; each HAR entry the scan still imported is a sanitized
    # capture, a gap of its own reason (design 2.1).
    imported = {"missing": 0, "unparsable": 0, "timeout": 3, "short": 2}[mode]
    expected = {CoverageGap.PRODUCER_UNATTESTED.value: 1}
    if imported:
        expected[CoverageGap.CAPTURE_SANITIZED.value] = imported
    assert run.transactions.run_secret_coverage_gaps(RUN) == expected
    round_input, handoff = run.issue(4)
    assert round_input.exclusion.epoch.complete is False
    _assert_next_round_survives(round_input, handoff, before=before)
    for record in round_input.snapshot.records:
        assert record.card.label == ""


# JS that grounds both the account and the inquiry routes through one /api wrapper.
_DISCOVERY_JS = (
    'function T0(s){const o=s;return `/api${o}`}'
    'function Yy(s,o,f=A0){return `${Gy(f)}${T0(s)}`}'
    'async function To(s,o,{query:f,body:r}={}){return C0(Yy(o,f),T)}'
    'async function Q(s,o,f={}){try{return await To(s,o,f)}catch(r){return To(s,o,f)}}'
    'const ie={accounts:s=>Q("GET","/accounts",{query:{x:s}}),'
    'account:s=>Q("GET",`/accounts/${encodeURIComponent(s)}`)};'
    'const st={inquiries:s=>Q("GET","/inquiries",{query:s}),'
    'inquiry:s=>Q("GET",`/inquiries/${encodeURIComponent(s)}`)}'
)


class _DiscoveryTraffic:
    """The real TransactionStore plus the two seams the discovery registries read that it
    serves from a proxy ledger in production: the captured JS and the proxy comparison."""

    def __init__(self, transactions: TransactionStore) -> None:
        self._transactions = transactions
        self.traffic_store = SimpleNamespace(get=self._js)

    def __getattr__(self, name: str):
        return getattr(self._transactions, name)

    @staticmethod
    def _js(*, run_id: str, worker_run_id: str, transaction_id: str):
        if (run_id, worker_run_id, transaction_id) != (RUN, "w-js", "js-tx"):
            return None
        return SimpleNamespace(
            source="proxy", method="GET", status_code=200, url=ORIGIN + "/assets/app.js",
            record={
                "response": {"body": {
                    "state": "captured", "truncated": False, "text": _DISCOVERY_JS,
                }},
                "execution": {"upstream_dispatched": True, "error": None},
            },
        )

    def matches_proxy_response(self, worker: str, tx: str, record: dict, approved) -> bool:
        return self._transactions.get(worker, tx) == record and approved <= (
            datetime.fromisoformat(record["execution"]["sent_at"])
        )


def test_reference_accounts_run_js_discovery_by_alias_without_usernames(
    monkeypatch, tmp_path,
):
    """BUG-02 end to end: two credential-reference logins are offered to the discovery
    stage only as aliases. The stage gate, bola_seed_account_list, bola_pin_account_list and
    bola_seed_inquiry_list all accept those aliases, record the private account ID on the
    receipt, and no reply names an operator username."""
    from base_harness.app import _discovery_phase_account
    from base_harness.tools.builtin.bola import discovery_seed, inquiry_discovery, list_receipts
    from base_harness.tools.builtin.bola.discovery_seed import (
        AccountDiscoverySeedRegistry,
        ApprovedSeedList,
        bola_discovery_seed_tools,
    )
    from base_harness.tools.builtin.bola.family_receipts import BolaFamilyReceiptRegistry
    from base_harness.tools.builtin.bola.inquiry_discovery import (
        InquiryDiscoverySeedRegistry,
        bola_inquiry_discovery_tools,
    )
    from base_harness.tools.builtin.bola.list_receipts import (
        BolaListReceiptRegistry,
        bola_pin_account_list_tool,
    )

    run = _Run()
    usernames = ("operator.alice", "operator.bob")
    refs = {
        f"account_{n}": CredentialReference(f"account_{n}", name, f"password-{n}", ORIGIN)
        for n, name in enumerate(usernames)
    }
    tokens = iter(("tokenalpha", "tokenbravo"))
    monkeypatch.setattr(browser_login, "_browser_login", lambda *a, **k: next(tokens))
    login = browser_login.browser_login_tool(
        run.auth, PolicyConfig(), run.transactions, login_credentials=refs,
    )
    handoff = auth_context_handoff_tool(run.auth, run.transactions)
    replies: list[str] = []

    def reply(result) -> dict:
        replies.append(result.content)
        assert not result.is_error, result.content
        return json.loads(result.content)

    # Each operator account logs in by reference; the planner then shows only aliases.
    logins: list[tuple[ToolContext, str]] = []
    for n, credential_id in enumerate(refs):
        worker = ToolContext(f"w-login-{n}", f"login{n}")
        run.bind(worker.run_id)
        logins.append((worker, reply(login.handler(
            {"credential_id": credential_id, "url": ORIGIN + "/login",
             "page_url": ORIGIN + "/", "user_selector": "#user",
             "password_selector": "#password", "submit_selector": "#submit",
             "storage_key": "auth", "token_field": "token", "method": "POST",
             "context_id": f"session{n}"},
            worker,
        ))["auth_context_id"]))
    round_input, frozen = run.issue(1)
    payload = LineagePayloadBuilder("guidance").decide_payload(
        {"prior_summaries": []}, round_input, frozen, expected_run_id=RUN,
        round_index=1, expected_policy_id=POLICY_1_ID, open_required_work={},
    )
    replies.append(json.dumps(payload))
    planner_aliases = {row["account"] for row in payload["pinned_facts"]["accounts"]}

    # Each login worker publishes its context under the alias the planner showed.
    contexts: dict[str, str] = {}
    principals: dict[str, str] = {}
    for n, (worker, context_id) in enumerate(logins):
        alias = run.auth.describe_handoff_context_id(RUN, ORIGIN, context_id)
        assert alias in planner_aliases
        principal = f"7686{n}bce-074f-4ead-81bd-5473e6882a1{n}"
        proof_id = f"{worker.run_id}:me"
        run.auth.inject(context_id, ORIGIN + "/api/users/me", {}, identity_proof_id=proof_id)
        run.auth.finish_identity_attempt(context_id, proof_id, complete=True)
        run.transactions.add(worker.run_id, {
            "transaction_id": "me",
            "request": {"method": "GET", "url": ORIGIN + "/api/users/me",
                        "auth_context_id": context_id},
            "response": {"status": 200, "body": {
                "state": "captured", "truncated": False, "text": json.dumps({"id": principal}),
            }},
            "execution": {"sent_at": datetime.now(UTC).isoformat()},
        })
        assert reply(handoff.handler(
            {"action": "publish", "origin": ORIGIN, "account_id": alias,
             "auth_context_id": context_id, "transaction_id": "me", "identity_field": "id"},
            worker,
        )) == {"auth_context_id": context_id, "account_id": alias}
        contexts[alias], principals[alias] = context_id, principal

    # Workers and planner prompts get aliases; the private IDs stay host-side keys.
    labels = run.auth.verified_account_labels(RUN, ORIGIN)
    assert set(labels) == set(usernames)
    aliases = run.auth.verified_accounts(RUN, ORIGIN)
    assert set(aliases) == set(contexts)
    assert all(re.fullmatch(r"account-[0-9a-f]{32}", alias) for alias in aliases)
    phase = {"origin": ORIGIN, "accounts": aliases}
    for alias, username in ((labels[name], name) for name in usernames):
        assert _discovery_phase_account(run.auth, RUN, phase, alias) == username
    # Paired rejections: an alias this run never issued, a non-stage account, a non-string.
    assert _discovery_phase_account(run.auth, RUN, phase, "account-" + "0" * 32) is None
    assert _discovery_phase_account(
        run.auth, RUN, {**phase, "accounts": aliases[:1]}, aliases[1],
    ) is None
    assert _discovery_phase_account(run.auth, RUN, phase, ["x"]) is None

    # One discovery worker captures /me, the singleton account list and the inquiry page
    # under each acquired context (records stamped with the live auth snapshot).
    traffic = _DiscoveryTraffic(run.transactions)
    worker = ToolContext("w-disc", "pin")
    run.transactions.bind_worker(worker.run_id, RUN, "i-discovery")
    approvals: dict[tuple[str, str], datetime] = {}
    approved_at = datetime.now(UTC)
    paths = {"me": "/api/users/me", "accounts": "/api/accounts", "inquiries": "/api/inquiries"}

    def capture(tx: str, context_id: str, body: object) -> None:
        url = ORIGIN + paths[tx.split("-")[0]]
        approvals[(url, tx.split("-")[0] + "-ref")] = approved_at
        run.transactions.add(worker.run_id, {
            "run_id": worker.run_id, "transaction_id": tx,
            "request": {"method": "GET", "url": url, "auth_context_id": context_id,
                        "query": []},
            "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "body": {"state": "captured", "truncated": False, "text": json.dumps(body)},
            },
            "execution": {
                "sent_at": datetime.now(UTC).isoformat(),
                "auth_snapshot_id": run.auth.snapshot_id(context_id, url),
                "error": None, "timeout": False, "redirects": [],
                "prepared_request_sha256": "a" * 64,
            },
        })

    for n, alias in enumerate(aliases):
        context_id = contexts[alias]
        assert run.auth.acquire_account(RUN, ORIGIN, run.auth.resolve_account_id(
            RUN, ORIGIN, alias,
        )) == context_id
        capture(f"me-{n}", context_id, {"id": principals[alias]})
        capture(f"accounts-{n}", context_id, [{"id": f"acct{n}"}])
        capture(f"inquiries-{n}", context_id, {
            "items": [{"id": f"inq{n}"}], "nextCursor": None,
            "totalElements": 1, "size": 20, "totalPages": 1,
        })

    def lookup(root, worker_run_id, method, url, ref):
        assert (root, worker_run_id, method) == (RUN, worker.run_id, "GET")
        return approvals.get((url, ref))

    def review(list_path: str):
        """The app's stage gate, minus the planner/grant plumbing it reads."""
        def provider(args, context):
            account_id = _discovery_phase_account(run.auth, RUN, phase, args.get("account_id"))
            if account_id is None:
                return None
            return ApprovedSeedList(
                root_run_id=RUN, worker_run_id=context.run_id, account_id=account_id,
                auth_context_id=args["auth_context_id"],
                js_source_worker_run_id=args["js_source_worker_run_id"],
                js_transaction_id=args["js_transaction_id"],
                identity_transaction_id=args["identity_transaction_id"],
                list_transaction_id=args["list_transaction_id"],
                identity_approval_ref="me-ref", list_approval_ref=list_path + "-ref",
                expires_at=datetime.now(UTC) + timedelta(minutes=4),
            )
        return provider

    for module in (discovery_seed, inquiry_discovery):
        monkeypatch.setattr(module, "attested_capture", lambda *_args: True)
    monkeypatch.setattr(list_receipts, "_attested", lambda *_args: True)
    seeds = AccountDiscoverySeedRegistry(
        traffic, run.auth, lookup, tmp_path / "seeds.sqlite3",
    )
    inquiries = InquiryDiscoverySeedRegistry(
        traffic, run.auth, lookup, db_path=tmp_path / "inquiries.sqlite3",
    )
    lists = BolaListReceiptRegistry(run.transactions, run.auth)
    lists.bind_selected_candidate(worker.run_id, "candidate")
    seed_list, _detail, _transactions = bola_discovery_seed_tools(
        seeds, review("accounts"), lambda *_: None,
    )
    inquiry_list, _family = bola_inquiry_discovery_tools(
        inquiries, review("inquiries"), lambda *_: None,
        BolaFamilyReceiptRegistry(run.transactions, run.auth), lambda *_: None,
    )
    pin_list = bola_pin_account_list_tool(lists)
    assert (seed_list.name, inquiry_list.name, pin_list.name) == (
        "bola_seed_account_list", "bola_seed_inquiry_list", "bola_pin_account_list",
    )

    for n, alias in enumerate(aliases):
        common = {"account_id": alias, "auth_context_id": contexts[alias],
                  "identity_transaction_id": f"me-{n}"}
        stage = {**common, "js_source_worker_run_id": "w-js", "js_transaction_id": "js-tx"}
        seeded = reply(seed_list.handler(
            {**stage, "list_transaction_id": f"accounts-{n}"}, worker,
        ))
        assert seeded["account_id"] == alias and seeded["object_id"] == f"acct{n}"
        asked = reply(inquiry_list.handler(
            {**stage, "list_transaction_id": f"inquiries-{n}"}, worker,
        ))
        assert asked["account_id"] == alias
        pinned = reply(pin_list.handler(
            {**common, "candidate_id": "candidate", "list_transaction_id": f"accounts-{n}"},
            worker,
        ))
        assert set(pinned) == {"receipt_id"}
        # Receipts record the private ID that acquire_account and the planner key on.
        username = run.auth.resolve_account_id(RUN, ORIGIN, alias)
        assert seeds.get_list_receipt(seeded["receipt_id"]).account_id == username
        assert inquiries.get_list_receipt(asked["receipt_id"]).account_id == username
        assert lists.receipt(pinned["receipt_id"]).account_id == username

    assert {item.account_id for item in seeds.list_receipts(RUN)} == set(usernames)
    assert {item.account_id for item in inquiries.ready_lists(RUN, "js-tx")} == set(usernames)
    assert len(replies) == 2 + 1 + 2 + 3 * 2
    assert not any(name in text for text in replies for name in usernames)
