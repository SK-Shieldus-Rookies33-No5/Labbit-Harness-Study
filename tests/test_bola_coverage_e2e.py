"""Coverage settlement stage 1b through the real engine: BOLA read ledger and declaration.

Contract (design "탐색형 점검 커버리지 정산 설계" 4판 3절·4.2·4.3·5절, reviews I-1b-1..7 and
I-1b-Final-1..6): a run that declares `coverage_checks: {"bola": {"methods": ["GET"]}}` is
achieved only when every observed GET object route was tested by two accounts sending the three
requests of a read case and the verifier evaluated the cross response, and discovery left no gap.
Owner: the engine (ledger, receipt, settlement gate). What an operator sees when it breaks: an
exit code 0 for a run that tested nothing, or exit code 2 for a run that tested everything.

Each case runs the real AgentLoop, tools, worker summarizer, engine and settlement against a mock
bank (tests/support/bola_coverage_bank.py). The model, the planner and the browser are scripted.
A scripted model passing is not a provider or target verification.
"""

import json
import shutil
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from support.bola_coverage_bank import (
    MAP,
    OBJECTS,
    ORIGIN,
    ROUTE,
    SCOPE,
    UNIT,
    Bank,
    case,
    decisions,
    get,
    inventory,
    lead_id,
    login,
    run,
    signed_in,
    task,
    verify,
)

from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import Approval, CredentialReference
from base_harness.run_db import NAME, RunDB
from base_harness.settlement import (
    COVERAGE_COLUMNS,
    SettlementStore,
    coverage_ledger_status,
    coverage_unit_id,
    digest,
)
from base_harness.tools.builtin.bola.list_receipts import (
    BolaListReceiptRegistry,
    bola_pin_account_list_tool,
)
from base_harness.tools.builtin.bola.operator_proof import ScopedOperatorProof
from base_harness.tools.builtin.bola.policy_review_ledger import PolicyReviewLedger
from base_harness.types import ObjectiveSpec, ToolCall, ToolContext, Verdict
from base_harness.worker_profiles import load_snapshot

LEAD = lead_id()
HEADER = ",".join(COVERAGE_COLUMNS) + "\r\n"


def _csv(*rows):
    return (HEADER + "".join(",".join(row) + "\r\n" for row in rows)).encode()


def _ledger_bytes(store):
    with closing(sqlite3.connect(store.path)) as db:
        return db.execute(
            "SELECT data FROM receipts WHERE run='run' AND artifact='coverage_bola'"
        ).fetchone()[0]


def _bola(decision):
    return decision["coverage"]["bola"]


def _assert_invariant(decision, store):
    """Receipt closed exactly when the gate holds no `bola:` entry (design 3.7)."""
    rule = SimpleNamespace(artifact="coverage_bola")
    rows = [line.split(",") for line in _ledger_bytes(store).decode().split("\r\n")[1:] if line]
    closed = coverage_ledger_status(rule, rows) == "closed"
    gate = [item for item in decision["coverage_unfinished"] if item.startswith("bola:")]
    assert closed == (not gate)
    assert (decision["validations"]["coverage_bola"] in ("valid", "valid_empty")) == closed


# --- achieved: with a vulnerability and without --------------------------------------------------

def test_two_accounts_three_requests_close_the_route_and_the_run_is_achieved(tmp_path):
    result, decision, store, worker = run(
        tmp_path, Bank(), {"map": MAP, "case": case(LEAD)},
        decisions(task("map"), task("case", LEAD)),
    )
    assert result.exit_code == 0
    assert (decision["assessment"], decision["objective_outcome"]) == ("complete", "achieved")
    assert decision["validations"] == {"coverage_bola": "valid"}
    assert decision["coverage_unfinished"] == [] and "unfinished" not in decision
    # The operator reads "achieved" together with one confirmed cross-account read.
    assert _bola(decision) == {
        "pass": 0, "fail": 0, "review_verifier": 1, "unassessed": 0, "gaps": 0,
        "out_of_scope": 0, "details": [["BOLA_CASE_READ_CONFIRMED", 1]],
    }
    # The public verdict is untouched: still REVIEW under the verifier's own reason. The
    # built-in read attestation ran and refused to decide: the worker sent no anonymous control.
    finding = worker.artifacts["case"].result.findings[0]
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "AUTHENTICATION_UNVERIFIED")
    assert finding.collection == {
        "chain_evaluation": "BOLA_CASE_READ_CONFIRMED",
        "read_attestation": {"status": "not_attested", "reason": "ANONYMOUS_CONTROL_MISSING"},
        # Iter42 supersession stamp (RFC §1.3): the cross request's route names the object;
        # the requester's host auth context makes it authenticated.
        "subject": {"origin": "https://bank.test", "route": "/api/accounts/A1",
                    "parameters": [], "authenticated": True},
    }
    # Expected receipt bytes from inputs fixed before the run: the route and the worker's calls.
    expected = _csv((UNIT, "review", "verifier_review", "case-worker", "verify"))
    assert _ledger_bytes(store) == expected
    _assert_invariant(decision, store)

    # Restore: the closed run.sqlite3, opened apart from its folder, yields the same receipt,
    # decision and public report.
    with closing(sqlite3.connect(store.path)) as db:
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    detached = tmp_path / "detached" / NAME
    detached.parent.mkdir()
    shutil.copy2(store.path, detached)
    restored = SettlementStore(detached)
    assert _ledger_bytes(restored) == expected
    assert restored.read("run") == decision
    assert decision["selected"] == {"coverage_bola": digest(expected)}
    report = json.loads(RunDB(detached).report("run", "json", 0))
    assert report["settlement"] == decision
    record = report["state"]["summaries"][1]["bola_read_verifications"][0]
    # The ledger inputs survive the public-output filter unmasked.
    assert record["chain_evaluation"] == "BOLA_CASE_READ_CONFIRMED"
    assert record["evidence_call_ids"] == ["owner", "own", "cross"]
    assert record["response_statuses"] == [200, 200, 200]
    assert len(set(record["context_refs"])) == 2 and all(
        ref.startswith("cr1-") for ref in record["context_refs"]
    )
    logins = report["state"]["summaries"][0]["login_results"]
    assert [item["ok"] for item in logins] == [True, True]
    assert len({item["account_ref"] for item in logins}) == 2
    assert all(len(item["account_ref"]) == 32 for item in logins)


def test_denied_cross_request_closes_the_route_with_no_vulnerability(tmp_path):
    # The second fixture of design 5.2: the same three requests, the cross GET answered 404.
    result, decision, store, _ = run(
        tmp_path, Bank(cross_status=404), {"map": MAP, "case": case(LEAD)},
        decisions(task("map"), task("case", LEAD)),
    )
    assert result.exit_code == 0 and decision["objective_outcome"] == "achieved"
    assert _bola(decision)["details"] == [["BOLA_CASE_DENIED_IN_SCOPE", 1]]
    assert _bola(decision)["review_verifier"] == 1
    _assert_invariant(decision, store)


def test_success_without_no_store_is_still_a_valid_attempt(tmp_path):
    # The public verdict cannot rule out a cache and says so; the requests were sent all the
    # same, so the route is tested (design 3.2, last paragraph).
    result, decision, _, worker = run(
        tmp_path, Bank(no_store=False), {"map": MAP, "case": case(LEAD)},
        decisions(task("map"), task("case", LEAD)),
    )
    assert worker.artifacts["case"].result.findings[0].reason_code == "NOT_OBSERVABLE"
    assert result.exit_code == 0 and decision["objective_outcome"] == "achieved"


def test_out_of_scope_post_lead_does_not_keep_a_tested_run_open(tmp_path):
    # The legacy candidate gate would report the script POST lead as unassessed.
    script = '"GET /api/accounts/{object}";"POST /api/accounts/{object}/transfer";'
    result, decision, store, worker = run(
        tmp_path, Bank(script=script), {"map": MAP, "case": case(LEAD)},
        decisions(task("map"), task("case", LEAD)),
    )
    methods = sorted(c.method for c in worker.artifacts["map"].summary.discovered_bola_candidates)
    assert methods == ["GET", "POST"]
    assert result.exit_code == 0 and decision["objective_outcome"] == "achieved"
    assert (_bola(decision)["out_of_scope"], _bola(decision)["review_verifier"]) == (1, 1)
    post = lead_id("POST", ORIGIN + "/api/accounts/{object}/transfer")
    assert (coverage_unit_id("bola", ["POST", post]) + ",out_of_scope,").encode() in (
        _ledger_bytes(store)
    )
    assert not any("bola_" in item.reason for item in result.state.incomplete_work)


def test_no_candidates_after_full_discovery_and_two_logins_is_an_empty_closed_ledger(tmp_path):
    result, decision, store, _ = run(
        tmp_path, Bank(script='"GET /api/health";'), {"map": MAP}, decisions(task("map")),
    )
    assert result.exit_code == 0 and decision["objective_outcome"] == "achieved"
    assert decision["validations"] == {"coverage_bola": "valid_empty"}
    assert _ledger_bytes(store) == _csv()
    _assert_invariant(decision, store)


def test_digest_mode_with_two_distinct_baselines_closes_the_route(tmp_path):
    result, decision, _, _ = run(
        tmp_path, Bank(),
        {"map": MAP, "case": case(LEAD, evidence_mode="body_digest")},
        decisions(task("map"), task("case", LEAD)),
    )
    assert result.exit_code == 0
    assert _bola(decision)["details"] == [["BOLA_CASE_FILE_READ_CONFIRMED", 1]]


# --- incomplete: every way of reaching "achieved" without the test -------------------------------

def _guessed(*ids):
    paths = ["/api/accounts/" + item for item in ids]
    return [
        get("owner", paths[0], "a"), get("own", paths[1], "b"), get("cross", paths[0], "b"),
        verify("verify", LEAD, ("owner", "own", "cross"), evidence_mode="body_digest"),
    ]


ONE_ACCOUNT = [
    get("owner", "/api/accounts/A1", "a"), get("own", "/api/accounts/B2", "a"),
    get("cross", "/api/accounts/A1", "a"),
    verify("verify", LEAD, ("owner", "own", "cross")),
]
CARDS = lead_id("GET", ORIGIN + "/api/cards/{object}")
CARD_UNIT = coverage_unit_id("bola", ["GET", ORIGIN, "/api/cards/{object}", []])
OPEN = "bola:" + UNIT

VACUOUS = {
    # 4.2: an inventory that examined nothing, no candidate.
    "inventory_of_zero_transactions": (
        {}, {"map": [login("login-a", "a"), login("login-b", "b"), inventory()]}, ["map"],
        ["bola:gap_discovery_not_run"], "gap_discovery_not_run",
    ),
    # 4.2: one account sends all three requests.
    "single_account": (
        {}, {"map": MAP, "case": ONE_ACCOUNT}, ["map", "case"],
        [OPEN], "unassessed_verifier_review_unqualified",
    ),
    # 4.2: guessed IDs answered by one shared body, digest mode.
    "same_baseline_body_for_guessed_ids": (
        {"shell_for_unknown": True}, {"map": MAP, "case": _guessed("fake1", "fake2")},
        ["map", "case"], [OPEN], "unassessed_verifier_review_unqualified",
    ),
    # 4.2: the second account never logs in and nothing is found.
    "login_failure": (
        {"failing_logins": ("b",), "script": '"GET /api/health";'},
        {"map": [*signed_in("a"), login("login-b", "b"), *MAP[6:]]}, ["map"],
        ["bola:gap_accounts"], "gap_accounts",
    ),
    # 4.2: the verifier is called for one route with the requests of another.
    "route_mismatch": (
        {"script": '"GET /api/accounts/{object}";"GET /api/cards/{object}";'},
        {"map": MAP, "case": case(CARDS)}, ["map", ("case", CARDS)],
        sorted([OPEN, "bola:" + CARD_UNIT]), "unassessed_route_mismatch",
    ),
    # 4.2: the worker stops before the cross request and writes its own REVIEW.
    "worker_stops_before_the_case": (
        {}, {"map": MAP, "case": case(LEAD)[:2]}, ["map", "case"],
        [OPEN], "unassessed_worker_incomplete",
    ),
}


@pytest.mark.parametrize("name", sorted(VACUOUS))
def test_vacuous_run_settles_incomplete(tmp_path, name):
    bank_options, scripts, intents, unfinished, detail = VACUOUS[name]
    tasks = [
        task(*item) if isinstance(item, tuple) else task(item, LEAD if item == "case" else "")
        for item in intents
    ]
    result, decision, store, worker = run(
        tmp_path, Bank(**bank_options), scripts, decisions(*tasks),
    )
    assert sorted(worker.artifacts) == sorted(scripts)  # every scripted worker really ran
    # The planner proposed "achieved"; the ledger decides.
    assert result.exit_code == 2
    assert (decision["assessment"], decision["reason"], decision["objective_outcome"]) == (
        "incomplete", "coverage_unfinished", "incomplete")
    assert decision["unfinished"] == unfinished == decision["coverage_unfinished"]
    assert detail in [name for name, _count in _bola(decision)["details"]]
    assert decision["validations"] == {"coverage_bola": "invalid"}
    _assert_invariant(decision, store)
    # One incomplete-work record per open unit and gap, and none of the legacy candidate ones.
    recorded = {
        work.intent_id for work in result.state.incomplete_work
        if work.reason in {"coverage_unit_open", "coverage_gap"}
    }
    assert recorded == set(unfinished)
    assert not any(work.reason.startswith("bola_") for work in result.state.incomplete_work)
    # An operator cannot promote the run either.
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        store.correct("run", decision["id"], reason="promote", assessment="complete")


def test_permission_denials_alone_leave_the_route_open(tmp_path):
    bank = Bank(require_permissions=True)
    for index, (path, count) in enumerate(
        (("/api/users/me", 2), ("/", 1), ("/app.js", 1)), start=1,
    ):
        bank.guard.grant_http_permission(
            Approval(f"map-{index}", "http_request", "GET", ORIGIN + path, max_calls=count)
        )
    result, decision, store, worker = run(
        tmp_path, bank, {"map": MAP, "case": case(LEAD)},
        decisions(task("map"), task("case", LEAD)),
    )
    statuses = [a.status.value for a in worker.artifacts["case"].summary.tool_activities]
    assert statuses[:3] == ["blocked", "blocked", "blocked"]
    assert not any("/api/accounts/" in url for _account, url in bank.sent)
    assert result.exit_code == 2 and decision["unfinished"] == [OPEN]
    assert ["unassessed_permission_denied", 1] in _bola(decision)["details"]
    _assert_invariant(decision, store)
    # Paired allow: the same run with the three exact case grants is achieved.
    granted = Bank(require_permissions=True)
    for index, (path, count) in enumerate((
        ("/api/users/me", 2), ("/", 1), ("/app.js", 1),
        ("/api/accounts/A1", 2), ("/api/accounts/B2", 1),
    ), start=1):
        granted.guard.grant_http_permission(
            Approval(f"grant-{index}", "http_request", "GET", ORIGIN + path, max_calls=count)
        )
    allowed, decision, _, _ = run(
        tmp_path / "granted", granted, {"map": MAP, "case": case(LEAD)},
        decisions(task("map"), task("case", LEAD)),
    )
    assert allowed.exit_code == 0 and decision["objective_outcome"] == "achieved"


def test_html_received_without_inventory_is_a_gap_until_a_worker_inventories_it(tmp_path):
    # One worker receives the page and stops; another completes an inventory of one JSON
    # response. The page's script was never opened, so nothing was discovered (R3-B1-2).
    scripts = {
        "page": [*signed_in("a"), *signed_in("b"), get("home", "/")],
        "json": [get("me", "/api/users/me", "a"), inventory()],
    }
    result, decision, store, worker = run(
        tmp_path, Bank(), scripts, decisions(task("page"), task("json")),
    )
    assert worker.artifacts["json"].summary.bola_inventory_examined_ok_count == 1
    assert worker.artifacts["json"].summary.discovered_bola_candidates == ()
    assert result.exit_code == 2
    (gap,) = decision["unfinished"]
    assert gap.startswith("bola:gap_inventory_") and len(gap) == len("bola:gap_inventory_") + 16
    assert _bola(decision)["details"] == [["gap_inventory_html", 1]]
    _assert_invariant(decision, store)

    # Paired allow: a later worker fetches the same page again, inventories it with its script,
    # and the route it finds is tested.
    scripts = {**scripts, "remap": MAP[6:], "case": case(LEAD)}
    result, decision, _, _ = run(
        tmp_path / "again", Bank(), scripts,
        decisions(task("page"), task("json"), task("remap"), task("case", LEAD)),
    )
    assert result.exit_code == 0 and decision["objective_outcome"] == "achieved"


def test_proof_requests_and_the_same_shell_under_another_path_are_not_html_gaps(tmp_path):
    # I-1b-Final-1: an SPA answers /login with the bytes of / (already inventoried), and the
    # case chain itself is proof traffic. Neither is a document left to inventory.
    scripts = {"map": MAP, "extra": [get("login-page", "/login")], "case": case(LEAD)}
    result, decision, _, worker = run(
        tmp_path, Bank(), scripts,
        decisions(task("map"), task("extra"), task("case", LEAD)),
    )
    (document,) = worker.artifacts["extra"].summary.observed_html_documents
    assert document.url == ORIGIN + "/login"
    assert result.exit_code == 0 and decision["objective_outcome"] == "achieved"


def test_credential_reference_and_direct_login_count_as_one_account(tmp_path):
    # Two successful logins of the same account, named two ways, are not two accounts.
    reference = {"test-a": CredentialReference("test-a", "a", "pw-a")}
    same = [
        *signed_in("a"),
        ToolCall("again", "browser_login", {
            "url": ORIGIN + "/api/auth/login", "page_url": ORIGIN + "/login",
            "credential_id": "test-a",
        }),
        get("home", "/"), get("bundle", "/app.js"), inventory(),
    ]
    script = '"GET /api/health";'
    result, decision, _, worker = run(
        tmp_path, Bank(script=script, credentials=reference), {"map": same},
        decisions(task("map")),
    )
    logins = worker.artifacts["map"].summary.login_results
    assert [item.ok for item in logins] == [True, True]
    assert len({item.account_ref for item in logins}) == 1
    assert result.exit_code == 2 and decision["unfinished"] == ["bola:gap_accounts"]


# --- the two-stage fixture of design 5.1, declared -----------------------------------------------

def test_two_stage_read_case_with_operator_policy_review_is_achieved(tmp_path):
    """tests/test_bola_two_stage_e2e.py with the declaration: pinned list receipts, a claimed
    exact pair, the armed read gate, and the operator policy review that appends a fourth
    evidence reference to the finding."""
    template = ROUTE
    bank = Bank(require_permissions=True)
    receipts = BolaListReceiptRegistry(
        bank.traffic, bank.auth, db_path=tmp_path / "private" / "list.sqlite3"
    )
    pin = bola_pin_account_list_tool(receipts)
    registry = bank.registry()
    request = registry.get("http_request")
    handoff = registry.get("auth_context_handoff")
    pinned = {}
    for account in ("a", "b"):
        worker, context = "list-" + account, "ctx-" + account
        bank.traffic.bind_worker(worker, "run", "collect-" + account)
        receipts.bind_selected_candidate(worker, LEAD)
        bank.auth.register(
            context, origin=ORIGIN,
            headers={"Authorization": "Bearer session-token-for-" + account},
        )
        bank.auth.begin_account_login("run", ORIGIN, account)
        bank.auth.finish_account_login("run", ORIGIN, account, context)
        assert not request.handler(
            {"url": ORIGIN + "/api/users/me", "auth_context_id": context},
            ToolContext(worker, "me"),
        ).is_error
        assert not handoff.handler(
            {"action": "publish", "origin": ORIGIN, "account_id": account,
             "auth_context_id": context, "transaction_id": "me", "identity_field": "id"},
            ToolContext(worker, "publish"),
        ).is_error
        assert not request.handler(
            {"url": ORIGIN + "/api/accounts", "auth_context_id": context},
            ToolContext(worker, "list"),
        ).is_error
        pinned[account] = json.loads(pin.handler(
            {"candidate_id": LEAD, "account_id": account, "auth_context_id": context,
             "identity_transaction_id": "me", "list_transaction_id": "list"},
            ToolContext(worker, "pin"),
        ).content)["receipt_id"]
        bank.traffic.discard(worker)
    owner_url, own_url = receipts.derive_pair("run", LEAD, template, pinned["a"], pinned["b"])
    assert (owner_url, own_url) == (ORIGIN + "/api/accounts/A1", ORIGIN + "/api/accounts/B2")
    claim = receipts.claim_pair(
        "run", LEAD, "case", "owner-grant", template, pinned["a"], pinned["b"],
        {owner_url: 2, own_url: 1},
        approved_grants=((owner_url, "GET", 2, "owner-grant"), (own_url, "GET", 1, "own-grant")),
    )
    gate = BolaReadGate(bank.traffic, bank.auth, receipts)
    bank.read_gate = gate
    bank.on_bound = lambda worker: gate.arm(worker, claim) if worker == "case-worker" else None
    for ref, url, count in (
        ("owner-grant", owner_url, 2), ("own-grant", own_url, 1),
        ("home-grant", ORIGIN + "/", 1), ("bundle-grant", ORIGIN + "/app.js", 1),
    ):
        bank.guard.grant_http_permission(Approval(ref, "http_request", "GET", url, max_calls=count))
    policy_ledger = PolicyReviewLedger(tmp_path / "bola_policy_reviews.sqlite3", "run")

    def review_policy(selected, ids):
        proof = ScopedOperatorProof(
            "f" * 64, selected.run_id, selected.candidate_id, selected.intent_id,
            "accounts", "GET", template,
            selected.owner_context_id, selected.requester_context_id,
            "principal-a", "principal-b",
            selected.owner_object_id, selected.requester_object_id,
            datetime.now(UTC) + timedelta(minutes=2),
            SimpleNamespace(
                owned_object_ids=frozenset({"A1"}),
                delegated_object_ids=frozenset(), shared_object_ids=frozenset(),
            ),
            SimpleNamespace(
                owned_object_ids=frozenset({"B2"}),
                delegated_object_ids=frozenset(), shared_object_ids=frozenset(),
            ),
            "reviewer-ref",
        )
        return proof, policy_ledger.record(selected, proof, proof.review_ref, ids)

    bank.policy_reviewer = review_policy
    # Discovery in the run itself: the page, its script and a complete inventory.
    scripts = {
        "map": MAP[6:],
        "case": case(LEAD, owner_receipt_id=pinned["a"], requester_receipt_id=pinned["b"]),
    }
    result, decision, store, worker = run(
        tmp_path, bank, scripts, decisions(task("map"), task("case", LEAD)),
    )
    finding = worker.artifacts["case"].result.findings[0]
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "AUTHENTICATION_UNVERIFIED")
    # The policy review bound a fourth reference to the finding; the record drops it.
    assert [ref.call_id for ref in finding.evidence] == ["owner", "own", "cross", "owner"]
    assert finding.collection["operator_policy_review"]["evidence_transaction_ids"] == [
        "owner", "own", "cross"
    ]
    record = worker.artifacts["case"].summary.bola_read_verifications[0]
    assert record.evidence_call_ids == ("owner", "own", "cross")
    assert record.chain_evaluation == "BOLA_CASE_READ_CONFIRMED"
    # No browser login ran in this run: one valid attempt is what makes the accounts gap moot.
    assert all(not item.summary.login_results for item in worker.artifacts.values())
    assert result.exit_code == 0
    assert (decision["assessment"], decision["objective_outcome"]) == ("complete", "achieved")
    assert _bola(decision)["details"] == [["BOLA_CASE_READ_CONFIRMED", 1]]
    assert _ledger_bytes(store) == _csv(
        (UNIT, "review", "verifier_review", "case-worker", "verify")
    )
    assert OBJECTS["a"].encode() not in _ledger_bytes(store)


# --- a run that declares nothing takes none of these paths ---------------------------------------

def test_undeclared_run_never_touches_the_ledger_and_keeps_the_legacy_gate(tmp_path, monkeypatch):
    import base_harness.coverage as coverage
    import base_harness.engine.runtime as runtime

    def forbidden(*_args, **_kwargs):
        raise AssertionError("ledger computed for an undeclared run")

    monkeypatch.setattr(coverage, "bola_units", forbidden)
    monkeypatch.setattr(runtime, "bola_units", forbidden)
    script = '"GET /api/accounts/{object}";"POST /api/accounts/{object}/transfer";'
    result, decision, store, _ = run(
        tmp_path, Bank(script=script), {"map": MAP, "case": case(LEAD)},
        decisions(task("map"), task("case", LEAD)),
        spec=ObjectiveSpec("Check BOLA on the bank", metadata={"planner_guidance": "bola"}),
        snapshot=load_snapshot(),
    )
    # The legacy candidate gate decides, exactly as before the ledger existed: the script POST
    # lead it cannot assess keeps the run incomplete under its candidate ID.
    post = lead_id("POST", ORIGIN + "/api/accounts/{object}/transfer")
    assert (decision["assessment"], decision["reason"]) == ("incomplete", "coverage_unfinished")
    assert decision["unfinished"] == [post]
    assert not {"coverage", "coverage_unfinished", "file_download_unfinished"} & set(decision)
    assert store.receipt_history("run") == []
    reasons = {work.reason for work in result.state.incomplete_work}
    assert "bola_candidate_unassessed" in reasons
    assert not reasons & {"coverage_unit_open", "coverage_gap"}
    assert SCOPE not in json.dumps(decision)


# --- the UI start path applies the declaration like the CLI -------------------------------------

def test_ui_job_start_pins_the_declared_scope_and_never_achieves_without_work(tmp_path):
    from test_ui_existing_jobs import _http_json, _ScriptedModel

    from base_harness.ui_jobs import UiJobServer, UiJobService

    checks = {"bola": {"methods": ["GET"]}}
    experiments = tmp_path / "experiments"
    experiments.mkdir()
    (experiments / "coverage-job.json").write_text(json.dumps({
        "schema_version": "experiment-1", "name": "coverage-job",
        "objective": "Inspect {base_url}.", "coverage_checks": checks,
        "target": {"base_url": "http://127.0.0.1:18080/", "allowed_hosts": ["127.0.0.1:18080"]},
    }), encoding="utf-8")
    out_dir = tmp_path / "runs"
    service = UiJobService(
        experiments_dir=experiments, providers_dir=tmp_path / "providers", out_dir=out_dir,
        model_factory=lambda _cfg: _ScriptedModel(),
    )
    try:
        with UiJobServer(service, port=0) as server:
            status, started = _http_json(
                f"{server.url}/jobs/coverage-job/start", method="POST",
                body={"start_request_id": "req-coverage-0001"},
            )
            assert status == 201
            run_id = started["run_id"]
            service.wait_run(run_id, timeout_s=5.0)
        effective = json.loads((out_dir / run_id / "experiment.effective.json").read_text())
        assert effective["criteria_approval"] == "auto_proposed:coverage-ledger-v1"
        assert effective["coverage_checks"] == checks
        assert [rule["producer"] for rule in effective["criteria"]["rules"]] == ["coverage_ledger"]
        report = json.loads(RunDB(out_dir / run_id / NAME).report(run_id, "json"))
        metadata = report["objective"]["metadata"]
        assert metadata["coverage_scope"] == SCOPE
        assert metadata["criteria_approval"] == "auto_proposed:coverage-ledger-v1"
        # The scripted model ends at once: nothing was discovered or tested.
        decision = report["settlement"]
        assert decision["validations"] == {"coverage_bola": "invalid"}
        assert decision["objective_outcome"] != "achieved"
        assert "bola:gap_discovery_not_run" in decision["unfinished"]
    finally:
        service.close()
