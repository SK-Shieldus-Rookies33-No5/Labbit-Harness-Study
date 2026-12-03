"""Negative regressions: BOLA discovery reviewers keep their own URL-role comparison.

The permission gate in `Harness._build_engine` records exact-GET grants per intent. The
reviewer closures (list, detail, transactions, inquiry list, inquiry family) must
derive every URL role from the pending case and the stored receipt, assign approval
refs by exact URL, and refuse anything else, independently of whatever the model or
the planner state says. These tests drive the real run-bound wiring (permission gate
-> grants -> bound worker -> registered tool) and assert both the denial and that no
receipt, seed or family source is issued.

Two paths are intentionally not reachable through public wiring and are documented
where they are exercised:

* The permission-gate single-case fallback (`pending_discovery_case` without
  `pending_bola_cases`) is never produced by `Planner.decide`, which fills both
  together. The tests set the planner attribute directly, as the existing wiring tests
  do for `pending_bola_cases`.
* Approval refs are issued only by the gate and are not model arguments. They cannot be
  swapped through the tool call, so swapped refs are exercised against the run's real
  registries (whose approval lookup is the same closure the reviewers feed).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.errors import PermissionRequestDenied
from base_harness.model import ScriptedClient
from base_harness.tools.builtin.bola import discovery_seed, family_receipts, inquiry_discovery
from base_harness.tools.builtin.bola.discovery_seed import ApprovedSeedList
from base_harness.types import BolaApiCandidate, ObjectiveSpec, ToolContext

ORIGIN = "https://bank.example.test"
IDENTITY_URL = ORIGIN + "/api/users/me"
ACCOUNT_LIST_URL = ORIGIN + "/api/accounts"
INQUIRY_LIST_URL = ORIGIN + "/api/inquiries"
JS_WORKER = "js-worker"
JS_TX = "js-tx"
JS_SOURCE = (
    "function T0(s){const o=s;return `/api${o}`}"
    "function Yy(s,o,f=A0){return `${Gy(f)}${T0(s)}`}"
    "async function To(s,o,{query:f,body:r}={}){return C0(Yy(o,f),T)}"
    "async function Q(s,o,f={}){try{return await To(s,o,f)}catch(r){return To(s,o,f)}}"
    'const ie={accounts:s=>Q("GET","/accounts",{query:{x:s}}),'
    'account:s=>Q("GET",`/accounts/${encodeURIComponent(s)}`),'
    'transactions:(s,o)=>Q("GET",`/accounts/${encodeURIComponent(s)}/transactions`,{query:o})};'
    'const st={inquiries:s=>Q("GET","/inquiries",{query:s}),'
    'inquiry:s=>Q("GET",`/inquiries/${encodeURIComponent(s)}`)}'
)
INQUIRY_PAGE_KEYS = {"nextCursor": None, "totalElements": 1, "size": 20, "totalPages": 1}


def _lead(tx: str = JS_TX, cid: str = "bola_1111111111111111") -> BolaApiCandidate:
    return BolaApiCandidate(
        cid, "GET", ORIGIN + "/api/accounts/{object}", "javascript", "source",
        JS_WORKER, "inventory-call", tx,
    )


def _capture(worker: str, tx: str, url: str, ctx: str, body: object) -> dict:
    return {
        "run_id": worker, "transaction_id": tx,
        "request": {
            "method": "GET", "url": url, "auth_context_id": ctx, "query": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "body": {"state": "captured", "truncated": False, "text": json.dumps(body)},
        },
        "execution": {
            "sent_at": datetime.now(UTC).isoformat(), "auth_snapshot_id": "snap-" + ctx,
            "error": None, "timeout": False, "redirects": [],
            "prepared_request_sha256": "a" * 64,
        },
    }


class _Sink:
    """Durable proxy ledger stand-in: JS source plus one entry per proxied capture."""

    def __init__(self) -> None:
        self.entries: dict[tuple[str, str], SimpleNamespace] = {
            (JS_WORKER, JS_TX): self._js(), (JS_WORKER, "js-tx-2"): self._js(),
        }

    @staticmethod
    def _js() -> SimpleNamespace:
        return SimpleNamespace(
            source="proxy", method="GET", status_code=200, url=ORIGIN + "/assets/app.js",
            record={
                "response": {"body": {"state": "captured", "truncated": False,
                                      "text": JS_SOURCE}},
                "execution": {"upstream_dispatched": True, "error": None},
            },
        )

    def get(self, *, run_id: str, worker_run_id: str, transaction_id: str):
        return self.entries.get((worker_run_id, transaction_id))

    def append(self, **_kwargs: object) -> None:
        return None


def _req(url: str, calls: int, tool: str = "http_request", method: str = "GET") -> dict:
    return {"tool": tool, "method": method, "url": url, "max_calls": calls}


class _Rig:
    """One real run-bound engine whose evidence layer is a fixture, not the code under test."""

    def __init__(self, tmp_path, monkeypatch) -> None:
        self.proposals: list = []
        self.run_dir = tmp_path / "run-root"
        self.run_dir.mkdir()
        self.root = self.run_dir.name
        self.engine = Harness(
            HarnessConfig(
                capture_model_exchanges=False,
                policy=PolicyConfig(allowed_hosts=("bank.example.test",)),
            ),
            model=ScriptedClient([]),
            operator_family_source_reviewer=lambda _review: True,
        )._build_engine(
            ObjectiveSpec("Check BOLA"), self.run_dir, planner_model=None,
            revalidator=None, exporter=None,
            permission_reviewer=self._review,
        )
        worker = self.engine._worker
        self.store = worker._store
        self.registry = worker._registry
        self.family = worker._bola_family_registry
        self.accounts = worker._bola_discovery_registry.accounts
        self.inquiries = worker._bola_discovery_registry.inquiries
        self.guard = worker._executor.guard
        self.sink = _Sink()
        self.store.set_durable_sink(self.sink)
        auth = self.family.auth
        monkeypatch.setattr(auth, "acquire_account", lambda _r, _o, a: "ctx-" + a, raising=False)
        monkeypatch.setattr(auth, "observed_principal_id", lambda c: "principal-" + c,
                            raising=False)
        monkeypatch.setattr(auth, "snapshot_id", lambda c, _u: "snap-" + c, raising=False)
        monkeypatch.setattr(
            self.store, "candidate_contains_run_secret", lambda *_a: False, raising=False,
        )
        monkeypatch.setattr(
            self.store, "matches_proxy_response",
            lambda w, t, record, approved: self.store.get(w, t) is record
            and approved <= datetime.fromisoformat(record["execution"]["sent_at"]),
        )
        monkeypatch.setattr(discovery_seed, "attested_capture", lambda *_: True)
        monkeypatch.setattr(inquiry_discovery, "attested_capture", lambda *_: True)
        monkeypatch.setattr(family_receipts, "_attested", lambda *_: True)

    def _review(self, approvals) -> bool:
        self.proposals.extend(approvals)
        return True

    # -- planner state and permission gate --------------------------------------------
    def case(self, phase: str, intent: str, exact_urls: dict[str, int], **extra) -> dict:
        lead = extra.pop("lead", _lead())
        return {
            "phase": phase, "lead": lead, "accounts": ("acct-a", "acct-b"),
            "origin": ORIGIN, "exact_urls": exact_urls, "intent_id": intent,
            "run_id": self.root, **extra,
        }

    def plan(self, *cases: dict, bola_cases: bool = True) -> None:
        """Mirror Planner.decide: the last case is pending_discovery_case."""
        planner = self.engine._planner
        planner.pending_bola_cases = {}
        planner.pending_discovery_case = cases[-1] if cases else None
        if bola_cases:
            planner.pending_bola_cases = {
                case["intent_id"]: {**case, "kind": "discovery"} for case in cases
            }

    def gate(self, requests, mapping=None):
        reviewed = self.engine._permission_gate(tuple(requests), mapping)
        if hasattr(reviewed, "grant"):
            reviewed.grant()
        return True

    def approve(self, case: dict) -> None:
        requests = [_req(url, calls) for url, calls in case["exact_urls"].items()]
        mapping = {index: (case["intent_id"],) for index in range(len(requests))}
        self.plan(case)
        assert self.gate(requests, mapping) is True

    def ref(self, url: str) -> str:
        return [p.approval_ref for p in self.proposals if p.url == url][-1]

    # -- workers, captures, tools -------------------------------------------------------
    def bind(self, worker: str, intent: str, root: str | None = None) -> None:
        self.store.bind_worker(worker, root or self.root, intent)

    def capture(self, worker: str, tx: str, url: str, account: str, body: object) -> None:
        record = _capture(worker, tx, url, "ctx-" + account, body)
        self.store.add(worker, record)
        self.sink.entries[(worker, tx)] = SimpleNamespace(
            source="proxy", method="GET", status_code=200, url=url,
            record={**record, "execution": {
                **record["execution"], "upstream_dispatched": True,
                "proxy_request_sha256": "a" * 64,
            }},
        )

    def call(self, name: str, args: dict, worker: str):
        return self.registry.get(name).handler(args, ToolContext(worker, "call-" + name))

    def list_args(self, account: str, **override) -> dict:
        return {
            "account_id": account, "auth_context_id": "ctx-" + account,
            "js_source_worker_run_id": JS_WORKER, "js_transaction_id": JS_TX,
            "identity_transaction_id": "me", "list_transaction_id": "list", **override,
        }

    def capture_list(self, worker: str, account: str, inquiry: bool) -> None:
        self.capture(worker, "me", IDENTITY_URL, account, {"id": "principal-ctx-" + account})
        if inquiry:
            self.capture(worker, "list", INQUIRY_LIST_URL, account, {
                "items": [{"id": "inq-" + account}], **INQUIRY_PAGE_KEYS,
            })
        else:
            self.capture(worker, "list", ACCOUNT_LIST_URL, account, {
                "accounts": [{"id": "obj-" + account}],
            })

    def pin_list(self, account: str, *, inquiry: bool, intent: str,
                 args: dict | None = None, bind: str | None = None,
                 worker: str | None = None):
        """Capture one account's identity+list GETs in a bound worker, then call the tool."""
        worker = worker or "list-" + account
        self.bind(worker, bind or intent)
        self.capture_list(worker, account, inquiry)
        tool = "bola_seed_inquiry_list" if inquiry else "bola_seed_account_list"
        return self.call(tool, args or self.list_args(account), worker)

    def pinned_list_receipts(self, *, inquiry: bool) -> tuple:
        registry = self.inquiries if inquiry else self.accounts
        return registry.list_receipts(self.root)


@pytest.fixture
def rig(tmp_path, monkeypatch) -> _Rig:
    return _Rig(tmp_path, monkeypatch)


def _ok(output) -> dict:
    assert not output.is_error, output.content
    return json.loads(output.content)


def _refused(output, message: str = "REVIEW") -> None:
    assert output.is_error and message in output.content, output.content


def _read_allowed(rig: _Rig, worker: str, url: str) -> bool:
    return rig.guard.check(
        rig.registry.get("http_request"), {"method": "GET", "url": url}, worker_run_id=worker,
    ).allowed


# ---- stage helpers shared by several reviewers ---------------------------------------------

LIST_GRANTS = {IDENTITY_URL: 2, ACCOUNT_LIST_URL: 2}
INQUIRY_LIST_GRANTS = {IDENTITY_URL: 2, INQUIRY_LIST_URL: 2}


def _two_account_lists(rig: _Rig, *, prefix: str = "list-") -> tuple:
    """Real list stage for acct-a/acct-b; returns the two receipts."""
    rig.approve(rig.case("list", "intent-list", LIST_GRANTS))
    for account in ("acct-a", "acct-b"):
        _ok(rig.pin_list(account, inquiry=False, intent="intent-list",
                         worker=prefix + account))
    receipts = sorted(rig.accounts.list_receipts(rig.root), key=lambda r: r.account_id)
    assert len(receipts) == 2
    return tuple(receipts)


def _two_inquiry_lists(rig: _Rig) -> tuple:
    case = rig.case("inquiry_list", "intent-inq", INQUIRY_LIST_GRANTS)
    rig.approve(case)
    for account in ("acct-a", "acct-b"):
        _ok(rig.pin_list(account, inquiry=True, intent="intent-inq"))
    receipts = sorted(rig.inquiries.list_receipts(rig.root), key=lambda r: r.account_id)
    assert len(receipts) == 2
    return tuple(receipts)


# ==== discovery_list_review (phase "list") ==================================================


def test_list_positive_control_bound_roles_are_approved(rig):
    rig.approve(rig.case("list", "intent-list", LIST_GRANTS))
    body = _ok(rig.pin_list("acct-a", inquiry=False, intent="intent-list"))
    assert body["account_id"] == "acct-a" and body["detail_url"].endswith("/obj-acct-a")
    receipt = rig.accounts.list_receipts(rig.root)[0]
    assert receipt.identity_approval_ref == rig.ref(IDENTITY_URL)
    assert receipt.list_approval_ref == rig.ref(ACCOUNT_LIST_URL)
    assert receipt.identity_approval_ref != receipt.list_approval_ref


def test_list_swapped_identity_and_list_transactions_are_refused(rig):
    rig.approve(rig.case("list", "intent-list", LIST_GRANTS))
    swapped = rig.list_args("acct-a", identity_transaction_id="list",
                            list_transaction_id="me")
    _refused(rig.pin_list("acct-a", inquiry=False, intent="intent-list", args=swapped))
    assert rig.pinned_list_receipts(inquiry=False) == ()
    # The identical grant set still approves the correctly ordered roles.
    _ok(rig.call("bola_seed_account_list", rig.list_args("acct-a"), "list-acct-a"))
    assert len(rig.pinned_list_receipts(inquiry=False)) == 1


def test_list_same_transaction_in_both_roles_is_refused(rig):
    rig.approve(rig.case("list", "intent-list", LIST_GRANTS))
    both = rig.list_args("acct-a", identity_transaction_id="me", list_transaction_id="me")
    _refused(rig.pin_list("acct-a", inquiry=False, intent="intent-list", args=both))
    assert rig.pinned_list_receipts(inquiry=False) == ()


def test_list_swapped_approval_refs_are_not_accepted_by_the_registry(rig):
    rig.approve(rig.case("list", "intent-list", LIST_GRANTS))
    worker = "list-acct-a"
    rig.bind(worker, "intent-list")
    rig.capture_list(worker, "acct-a", inquiry=False)
    expires = datetime.now(UTC) + timedelta(minutes=3)

    def review(identity_ref: str, list_ref: str) -> ApprovedSeedList:
        return ApprovedSeedList(
            rig.root, worker, "acct-a", "ctx-acct-a", JS_WORKER, JS_TX, "me", "list",
            identity_ref, list_ref, expires,
        )

    # Same grants, same transactions, refs exchanged between the URL roles.
    with pytest.raises(ValueError, match="approval is unavailable"):
        rig.accounts.pin_list(review(rig.ref(ACCOUNT_LIST_URL), rig.ref(IDENTITY_URL)))
    assert rig.pinned_list_receipts(inquiry=False) == ()
    receipt = rig.accounts.pin_list(review(rig.ref(IDENTITY_URL), rig.ref(ACCOUNT_LIST_URL)))
    assert receipt.identity_approval_ref == rig.ref(IDENTITY_URL)


def test_list_model_supplied_refs_never_replace_gate_refs(rig):
    rig.approve(rig.case("list", "intent-list", LIST_GRANTS))
    forged = rig.list_args(
        "acct-a", identity_approval_ref=rig.ref(ACCOUNT_LIST_URL),
        list_approval_ref=rig.ref(IDENTITY_URL),
    )
    _ok(rig.pin_list("acct-a", inquiry=False, intent="intent-list", args=forged))
    receipt = rig.accounts.list_receipts(rig.root)[0]
    assert receipt.identity_approval_ref == rig.ref(IDENTITY_URL)
    assert receipt.list_approval_ref == rig.ref(ACCOUNT_LIST_URL)


def test_list_other_lead_or_unlisted_account_is_refused(rig):
    rig.approve(rig.case("list", "intent-list", LIST_GRANTS))
    worker = "list-acct-a"
    rig.bind(worker, "intent-list")
    rig.capture_list(worker, "acct-a", inquiry=False)
    for override in (
        {"js_transaction_id": "js-tx-2"}, {"js_source_worker_run_id": "other-js"},
        {"account_id": "acct-z", "auth_context_id": "ctx-acct-z"},
    ):
        _refused(rig.call("bola_seed_account_list", rig.list_args("acct-a", **override),
                          worker))
    assert rig.pinned_list_receipts(inquiry=False) == ()
    _ok(rig.call("bola_seed_account_list", rig.list_args("acct-a"), worker))


@pytest.mark.parametrize("binding", ["other-intent", "other-root", "unbound"])
def test_list_worker_bound_elsewhere_is_refused(rig, binding):
    rig.approve(rig.case("list", "intent-list", LIST_GRANTS))
    worker = "list-acct-a"
    if binding == "other-intent":
        rig.bind(worker, "intent-other")
    elif binding == "other-root":
        rig.bind(worker, "intent-list", root="other-root")
    if binding != "unbound":
        rig.capture_list(worker, "acct-a", inquiry=False)
    _refused(rig.call("bola_seed_account_list", rig.list_args("acct-a"), worker))
    assert rig.pinned_list_receipts(inquiry=False) == ()


def test_list_grants_issued_to_another_intent_are_not_reused(rig):
    rig.approve(rig.case("list", "intent-first", LIST_GRANTS))
    # Planner state moves to a new intent of the same phase that was never approved.
    rig.plan(rig.case("list", "intent-second", LIST_GRANTS))
    _refused(rig.pin_list("acct-a", inquiry=False, intent="intent-second"))
    assert rig.pinned_list_receipts(inquiry=False) == ()


def test_list_duplicate_grants_for_one_url_are_refused(rig):
    case = rig.case("list", "intent-list", LIST_GRANTS)
    rig.approve(case)
    rig.approve(case)  # a second exact grant for the same URLs under the same intent
    assert len([p for p in rig.proposals if p.url == IDENTITY_URL]) == 2
    _refused(rig.pin_list("acct-a", inquiry=False, intent="intent-list"))
    assert rig.pinned_list_receipts(inquiry=False) == ()


# ==== inquiry_list_review (phase "inquiry_list") ============================================


def test_inquiry_list_positive_control_bound_roles_are_approved(rig):
    rig.approve(rig.case("inquiry_list", "intent-inq", INQUIRY_LIST_GRANTS))
    body = _ok(rig.pin_list("acct-a", inquiry=True, intent="intent-inq"))
    assert body["detail_url"] == ORIGIN + "/api/inquiries/inq-acct-a"
    receipt = rig.inquiries.list_receipts(rig.root)[0]
    assert receipt.identity_approval_ref == rig.ref(IDENTITY_URL)
    assert receipt.list_approval_ref == rig.ref(INQUIRY_LIST_URL)


def test_inquiry_list_swapped_identity_and_list_transactions_are_refused(rig):
    rig.approve(rig.case("inquiry_list", "intent-inq", INQUIRY_LIST_GRANTS))
    swapped = rig.list_args("acct-a", identity_transaction_id="list",
                            list_transaction_id="me")
    _refused(rig.pin_list("acct-a", inquiry=True, intent="intent-inq", args=swapped))
    assert rig.pinned_list_receipts(inquiry=True) == ()
    _ok(rig.call("bola_seed_inquiry_list", rig.list_args("acct-a"), "list-acct-a"))


def test_inquiry_list_cannot_borrow_an_account_list_phase_or_its_grants(rig):
    # Account-list grants and phase must not satisfy the inquiry-list reviewer.
    rig.approve(rig.case("list", "intent-list", LIST_GRANTS))
    worker = "list-acct-a"
    rig.bind(worker, "intent-list")
    rig.capture_list(worker, "acct-a", inquiry=True)
    _refused(rig.call("bola_seed_inquiry_list", rig.list_args("acct-a"), worker))
    # Conversely, inquiry-list grants do not open the account-list reviewer.
    rig.approve(rig.case("inquiry_list", "intent-inq", INQUIRY_LIST_GRANTS))
    worker_b = "list-acct-b"
    rig.bind(worker_b, "intent-inq")
    rig.capture_list(worker_b, "acct-b", inquiry=False)
    _refused(rig.call("bola_seed_account_list", rig.list_args("acct-b"), worker_b))
    assert rig.pinned_list_receipts(inquiry=True) == ()
    assert rig.pinned_list_receipts(inquiry=False) == ()


@pytest.mark.parametrize("binding", ["other-intent", "other-root"])
def test_inquiry_list_worker_bound_elsewhere_is_refused(rig, binding):
    rig.approve(rig.case("inquiry_list", "intent-inq", INQUIRY_LIST_GRANTS))
    worker = "list-acct-a"
    rig.bind(worker, "intent-inq" if binding == "other-root" else "intent-other",
             root="other-root" if binding == "other-root" else None)
    rig.capture_list(worker, "acct-a", inquiry=True)
    _refused(rig.call("bola_seed_inquiry_list", rig.list_args("acct-a"), worker))
    assert rig.pinned_list_receipts(inquiry=True) == ()


def test_inquiry_list_duplicate_grants_for_one_url_are_refused(rig):
    case = rig.case("inquiry_list", "intent-inq", INQUIRY_LIST_GRANTS)
    rig.approve(case)
    rig.approve(case)
    _refused(rig.pin_list("acct-a", inquiry=True, intent="intent-inq"))
    assert rig.pinned_list_receipts(inquiry=True) == ()


def test_inquiry_list_other_lead_is_refused(rig):
    rig.approve(rig.case("inquiry_list", "intent-inq", INQUIRY_LIST_GRANTS))
    _refused(rig.pin_list("acct-a", inquiry=True, intent="intent-inq",
                          args=rig.list_args("acct-a", js_transaction_id="js-tx-2")))
    assert rig.pinned_list_receipts(inquiry=True) == ()


# ==== discovery_detail_review (phase "detail") ==============================================


def _approve_detail(rig: _Rig, receipt, intent: str = "intent-detail") -> dict:
    case = rig.case("detail", intent, {receipt.detail_url: 1}, receipt_id=receipt.receipt_id,
                    object_id=receipt.object_id)
    rig.approve(case)
    return case


def _detail_worker(rig: _Rig, receipt, worker: str, intent: str, *, url: str | None = None,
                   body_id: str | None = None) -> None:
    rig.bind(worker, intent)
    rig.capture(worker, "detail", url or receipt.detail_url, receipt.account_id,
                {"id": body_id or receipt.object_id})


def test_detail_positive_control_bound_receipt_is_approved(rig):
    first, _second = _two_account_lists(rig)
    _approve_detail(rig, first)
    _detail_worker(rig, first, "detail-a", "intent-detail")
    out = _ok(rig.call("bola_seed_account_detail",
                       {"receipt_id": first.receipt_id, "detail_transaction_id": "detail"},
                       "detail-a"))
    assert out["source_kind"] == "approved_discovery_get"
    assert rig.accounts.eligible_ids("detail-a") == frozenset({"detail"})


def test_detail_receipt_other_than_the_pending_one_is_refused(rig):
    first, second = _two_account_lists(rig)
    _approve_detail(rig, first)
    _detail_worker(rig, second, "detail-b", "intent-detail")
    for receipt_id in (second.receipt_id, "bsl_unknown"):
        _refused(rig.call("bola_seed_account_detail",
                          {"receipt_id": receipt_id, "detail_transaction_id": "detail"},
                          "detail-b"))
    assert rig.accounts.eligible_ids("detail-b") == frozenset()


def test_detail_capture_of_another_receipts_url_is_refused_under_same_grant(rig):
    first, second = _two_account_lists(rig)
    # One grant for the first detail URL; the worker captured the second one's URL
    # (roles swapped) and presents the first receipt.
    _approve_detail(rig, first)
    _detail_worker(rig, second, "detail-x", "intent-detail", url=second.detail_url)
    _refused(rig.call("bola_seed_account_detail",
                      {"receipt_id": first.receipt_id, "detail_transaction_id": "detail"},
                      "detail-x"))
    assert rig.accounts.eligible_ids("detail-x") == frozenset()


@pytest.mark.parametrize("binding", ["other-intent", "other-root"])
def test_detail_worker_bound_elsewhere_is_refused(rig, binding):
    first, _second = _two_account_lists(rig)
    _approve_detail(rig, first)
    worker = "detail-a"
    if binding == "other-intent":
        rig.bind(worker, "intent-other")
    else:
        rig.bind(worker, "intent-detail", root="other-root")
    rig.capture(worker, "detail", first.detail_url, first.account_id, {"id": first.object_id})
    _refused(rig.call("bola_seed_account_detail",
                      {"receipt_id": first.receipt_id, "detail_transaction_id": "detail"},
                      worker))
    assert rig.accounts.eligible_ids(worker) == frozenset()


def test_detail_duplicate_grants_for_one_url_are_refused(rig):
    first, _second = _two_account_lists(rig)
    _approve_detail(rig, first)
    _approve_detail(rig, first)
    _detail_worker(rig, first, "detail-a", "intent-detail")
    _refused(rig.call("bola_seed_account_detail",
                      {"receipt_id": first.receipt_id, "detail_transaction_id": "detail"},
                      "detail-a"))
    assert rig.accounts.eligible_ids("detail-a") == frozenset()


# ==== discovery_detail_review (phase "transactions") ========================================


def _approve_transactions(rig: _Rig, receipts: tuple, intent: str = "intent-tx") -> dict:
    case = rig.case(
        "transactions", intent, {r.transactions_url: 1 for r in receipts},
        receipt_ids=tuple(r.receipt_id for r in receipts),
    )
    rig.approve(case)
    return case


def _tx_worker(rig: _Rig, receipt, worker: str, intent: str = "intent-tx", *,
               url: str | None = None) -> None:
    rig.bind(worker, intent)
    rig.capture(worker, "tx", url or receipt.transactions_url, receipt.account_id,
                {"items": [], "nextCursor": None, "totalCount": 0})


def _tx_args(receipt) -> dict:
    return {"receipt_id": receipt.receipt_id, "detail_transaction_id": "tx"}


def test_transactions_positive_control_each_receipt_uses_its_own_url(rig):
    receipts = _two_account_lists(rig)
    _approve_transactions(rig, receipts)
    for index, receipt in enumerate(receipts):
        worker = f"tx-{index}"
        _tx_worker(rig, receipt, worker)
        out = _ok(rig.call("bola_seed_account_transactions", _tx_args(receipt), worker))
        assert out["receipt_id"] == receipt.receipt_id
        seed = rig.accounts.eligible(worker, "tx")
        assert seed is not None and seed.detail_url == receipt.transactions_url
        assert seed.detail_approval_ref == rig.ref(receipt.transactions_url)


def test_transactions_swapped_receipt_url_roles_under_identical_grants_are_refused(rig):
    first, second = _two_account_lists(rig)
    _approve_transactions(rig, (first, second))
    # Worker 0 captured second's page but presents first's receipt, and vice versa.
    _tx_worker(rig, second, "tx-0", url=second.transactions_url)
    _tx_worker(rig, first, "tx-1", url=first.transactions_url)
    _refused(rig.call("bola_seed_account_transactions", _tx_args(first), "tx-0"))
    _refused(rig.call("bola_seed_account_transactions", _tx_args(second), "tx-1"))
    assert rig.accounts.eligible_ids("tx-0") == frozenset()
    assert rig.accounts.eligible_ids("tx-1") == frozenset()
    # Each page binds only to its own receipt under the very same grant set.
    _ok(rig.call("bola_seed_account_transactions", _tx_args(second), "tx-0"))
    _ok(rig.call("bola_seed_account_transactions", _tx_args(first), "tx-1"))


def test_transactions_receipt_from_another_lead_is_refused(rig):
    first, second = _two_account_lists(rig)
    # A third receipt, pinned for another JS lead, is not part of this stage's cases.
    other_case = rig.case(
        "list", "intent-other-lead", LIST_GRANTS, lead=_lead("js-tx-2", "bola_2"),
        accounts=("acct-c", "acct-d"),
    )
    rig.approve(other_case)
    foreign = _ok(rig.pin_list(
        "acct-c", inquiry=False, intent="intent-other-lead",
        args=rig.list_args("acct-c", js_transaction_id="js-tx-2"),
    ))
    foreign_receipt = rig.accounts.get_list_receipt(foreign["receipt_id"])
    assert foreign_receipt is not None
    case = _approve_transactions(rig, (first, second))
    assert foreign["receipt_id"] not in case["receipt_ids"]
    _tx_worker(rig, foreign_receipt, "tx-foreign", url=foreign_receipt.transactions_url)
    _refused(rig.call("bola_seed_account_transactions", _tx_args(foreign_receipt), "tx-foreign"))
    assert rig.accounts.eligible_ids("tx-foreign") == frozenset()


def test_transactions_unlisted_receipt_with_matching_first_page_url_is_refused(rig):
    first, second = _two_account_lists(rig)
    _approve_transactions(rig, (first,))
    # second is a real receipt but not in receipt_ids, even though the worker
    # fetched a page for it and the identical grant set contains first's URL.
    _tx_worker(rig, second, "tx-second", url=second.transactions_url)
    _refused(rig.call("bola_seed_account_transactions", _tx_args(second), "tx-second"))
    assert rig.accounts.eligible_ids("tx-second") == frozenset()


@pytest.mark.parametrize("binding", ["other-intent", "other-root"])
def test_transactions_worker_bound_elsewhere_is_refused(rig, binding):
    receipts = _two_account_lists(rig)
    _approve_transactions(rig, receipts)
    first = receipts[0]
    worker = "tx-0"
    if binding == "other-intent":
        rig.bind(worker, "intent-other")
    else:
        rig.bind(worker, "intent-tx", root="other-root")
    rig.capture(worker, "tx", first.transactions_url, first.account_id,
                {"items": [], "nextCursor": None, "totalCount": 0})
    _refused(rig.call("bola_seed_account_transactions", _tx_args(first), worker))
    assert rig.accounts.eligible_ids(worker) == frozenset()


def test_transactions_duplicate_grants_for_one_url_are_refused(rig):
    receipts = _two_account_lists(rig)
    _approve_transactions(rig, receipts)
    _approve_transactions(rig, receipts)
    first = receipts[0]
    _tx_worker(rig, first, "tx-0")
    _refused(rig.call("bola_seed_account_transactions", _tx_args(first), "tx-0"))
    assert rig.accounts.eligible_ids("tx-0") == frozenset()


# ==== inquiry_family_review (phase "inquiry_family") ========================================


def _approve_family(rig: _Rig, receipt, intent: str = "intent-fam") -> dict:
    case = rig.case(
        "inquiry_family", intent,
        {IDENTITY_URL: 1, INQUIRY_LIST_URL: 1, receipt.detail_url: 1},
        receipt_id=receipt.receipt_id, object_id=receipt.object_id,
    )
    rig.approve(case)
    return case


def _family_worker(rig: _Rig, receipt, worker: str, intent: str = "intent-fam",
                   root: str | None = None) -> None:
    rig.bind(worker, intent, root)
    account = receipt.account_id
    rig.capture(worker, "me", IDENTITY_URL, account, {"id": receipt.observed_principal_id})
    rig.capture(worker, "list", INQUIRY_LIST_URL, account, {
        "items": [{"id": receipt.object_id}], **INQUIRY_PAGE_KEYS,
    })
    rig.capture(worker, "detail", receipt.detail_url, account, {"id": receipt.object_id})


def _family_args(receipt, **override) -> dict:
    return {
        "receipt_id": receipt.receipt_id, "identity_transaction_id": "me",
        "list_transaction_id": "list", "detail_transaction_id": "detail", **override,
    }


def _no_family_source(rig: _Rig) -> None:
    assert rig.inquiries.family_candidate_id(rig.root) is None
    assert rig.family.list_receipts(rig.root, "anything") == ()
    assert rig.accounts.eligible_ids("fam-a") == frozenset()
    assert rig.inquiries.eligible_ids("fam-a") == frozenset()


def test_family_positive_control_bound_roles_are_approved(rig):
    first, _second = _two_inquiry_lists(rig)
    _approve_family(rig, first)
    _family_worker(rig, first, "fam-a")
    out = _ok(rig.call("bola_pin_inquiry_family", _family_args(first), "fam-a"))
    assert out["source_kind"] == "approved_discovery_get"
    assert rig.inquiries.family_candidate_id(rig.root) == out["candidate_id"]
    assert rig.family.receipt(out["family_receipt_id"]).object_id == first.object_id
    seed = rig.inquiries.eligible("fam-a", "detail")
    assert seed is not None and seed.detail_approval_ref == rig.ref(first.detail_url)


@pytest.mark.parametrize("swap", [
    {"identity_transaction_id": "list", "list_transaction_id": "me"},
    {"list_transaction_id": "detail", "detail_transaction_id": "list"},
    {"identity_transaction_id": "detail", "detail_transaction_id": "me"},
], ids=["identity-list", "list-detail", "identity-detail"])
def test_family_swapped_transaction_roles_under_identical_grants_are_refused(rig, swap):
    first, _second = _two_inquiry_lists(rig)
    _approve_family(rig, first)
    _family_worker(rig, first, "fam-a")
    _refused(rig.call("bola_pin_inquiry_family", _family_args(first, **swap), "fam-a"))
    _no_family_source(rig)
    # The very same grants still approve the correct role assignment.
    _ok(rig.call("bola_pin_inquiry_family", _family_args(first), "fam-a"))


def test_family_swapped_approval_refs_are_refused_by_the_registry(rig):
    first, _second = _two_inquiry_lists(rig)
    _approve_family(rig, first)
    _family_worker(rig, first, "fam-a")
    expires = datetime.now(UTC) + timedelta(minutes=3)
    refs = {name: rig.ref(url) for name, url in (
        ("identity", IDENTITY_URL), ("list", INQUIRY_LIST_URL), ("detail", first.detail_url),
    )}

    def pin(identity: str, listing: str, detail: str):
        return rig.inquiries.pin_family_source(
            rig.family, first.receipt_id, "fam-a", "me", "list", "detail",
            refs[identity], refs[listing], refs[detail], expires,
        )

    for roles in (("list", "identity", "detail"), ("detail", "list", "identity"),
                  ("identity", "detail", "list")):
        with pytest.raises(ValueError):
            pin(*roles)
        _no_family_source(rig)
    assert pin("identity", "list", "detail")[0].startswith("bola_")


def test_family_model_supplied_refs_never_replace_gate_refs(rig):
    first, _second = _two_inquiry_lists(rig)
    _approve_family(rig, first)
    _family_worker(rig, first, "fam-a")
    forged = _family_args(
        first, identity_approval_ref=rig.ref(first.detail_url),
        list_approval_ref=rig.ref(IDENTITY_URL), detail_approval_ref=rig.ref(INQUIRY_LIST_URL),
    )
    _ok(rig.call("bola_pin_inquiry_family", forged, "fam-a"))
    seed = rig.inquiries.eligible("fam-a", "detail")
    assert seed is not None and seed.detail_approval_ref == rig.ref(first.detail_url)


def test_family_receipt_other_than_the_pending_one_is_refused(rig):
    first, second = _two_inquiry_lists(rig)
    _approve_family(rig, first)
    _family_worker(rig, second, "fam-a")
    for receipt_id in (second.receipt_id, "bil_unknown"):
        _refused(rig.call("bola_pin_inquiry_family",
                          _family_args(second, receipt_id=receipt_id), "fam-a"))
    _no_family_source(rig)


def test_family_receipt_from_account_list_stage_is_not_an_inquiry_receipt(rig):
    first, _second = _two_inquiry_lists(rig)
    account_receipts = _two_account_lists(rig, prefix="acct-list-")
    case = _approve_family(rig, first)
    case["receipt_id"] = account_receipts[0].receipt_id  # tampered planner state
    rig.plan(case)
    _family_worker(rig, first, "fam-a")
    _refused(rig.call("bola_pin_inquiry_family",
                      _family_args(first, receipt_id=account_receipts[0].receipt_id), "fam-a"))
    _no_family_source(rig)


@pytest.mark.parametrize("binding", ["other-intent", "other-root"])
def test_family_worker_bound_elsewhere_is_refused(rig, binding):
    first, _second = _two_inquiry_lists(rig)
    _approve_family(rig, first)
    if binding == "other-intent":
        _family_worker(rig, first, "fam-a", intent="intent-other")
    else:
        _family_worker(rig, first, "fam-a", root="other-root")
    _refused(rig.call("bola_pin_inquiry_family", _family_args(first), "fam-a"))
    _no_family_source(rig)


def test_family_grants_issued_to_another_intent_are_not_reused(rig):
    first, _second = _two_inquiry_lists(rig)
    _approve_family(rig, first, intent="intent-first")
    case = rig.case(
        "inquiry_family", "intent-second",
        {IDENTITY_URL: 1, INQUIRY_LIST_URL: 1, first.detail_url: 1},
        receipt_id=first.receipt_id, object_id=first.object_id,
    )
    rig.plan(case)  # never approved
    _family_worker(rig, first, "fam-a", intent="intent-second")
    _refused(rig.call("bola_pin_inquiry_family", _family_args(first), "fam-a"))
    _no_family_source(rig)


@pytest.mark.parametrize("duplicated", ["identity", "list", "detail"])
def test_family_duplicate_grants_for_one_url_are_refused(rig, duplicated):
    first, _second = _two_inquiry_lists(rig)
    case = _approve_family(rig, first)
    before = len(rig.proposals)
    url = {"identity": IDENTITY_URL, "list": INQUIRY_LIST_URL,
           "detail": first.detail_url}[duplicated]
    # A second exact grant for just this URL under the same intent and phase.
    rig.approve({**case, "exact_urls": {url: 1}})
    _family_worker(rig, first, "fam-a")
    _refused(rig.call("bola_pin_inquiry_family", _family_args(first), "fam-a"))
    _no_family_source(rig)
    assert len([p for p in rig.proposals[before:] if p.url == url]) == 1


def test_family_missing_detail_grant_is_refused(rig):
    first, _second = _two_inquiry_lists(rig)
    # Grants cover identity and list only; the case wants the detail URL too.
    case = rig.case(
        "inquiry_family", "intent-fam", {IDENTITY_URL: 1, INQUIRY_LIST_URL: 1},
        receipt_id=first.receipt_id, object_id=first.object_id,
    )
    rig.approve(case)
    _family_worker(rig, first, "fam-a")
    _refused(rig.call("bola_pin_inquiry_family", _family_args(first), "fam-a"))
    _no_family_source(rig)


# ---- guards that must hold even when every grant exists (not just a missing one) ------------


def _grant_for_other_intent(rig: _Rig, case: dict, other_intent: str) -> None:
    """Issue the very same exact grants to a second intent, then restore the pending case."""
    rig.approve({**case, "intent_id": other_intent})
    rig.plan(case)


@pytest.mark.parametrize("inquiry", [False, True], ids=["list", "inquiry-list"])
def test_list_worker_of_another_intent_with_its_own_grants_is_refused(rig, inquiry):
    phase, grants = ("inquiry_list", INQUIRY_LIST_GRANTS) if inquiry else ("list", LIST_GRANTS)
    case = rig.case(phase, "intent-main", grants)
    rig.approve(case)
    _grant_for_other_intent(rig, case, "intent-other")
    tool = "bola_seed_inquiry_list" if inquiry else "bola_seed_account_list"
    rig.bind("w-other", "intent-other")
    rig.capture_list("w-other", "acct-a", inquiry)
    _refused(rig.call(tool, rig.list_args("acct-a"), "w-other"))
    assert rig.pinned_list_receipts(inquiry=inquiry) == ()
    # The worker bound to the pending intent is approved under the same grants.
    _ok(rig.pin_list("acct-a", inquiry=inquiry, intent="intent-main", worker="w-main"))


def test_detail_worker_of_another_intent_with_its_own_grants_is_refused(rig):
    first, _second = _two_account_lists(rig)
    case = _approve_detail(rig, first, "intent-main")
    _grant_for_other_intent(rig, case, "intent-other")
    _detail_worker(rig, first, "w-other", "intent-other")
    _refused(rig.call("bola_seed_account_detail",
                      {"receipt_id": first.receipt_id, "detail_transaction_id": "detail"},
                      "w-other"))
    assert rig.accounts.eligible_ids("w-other") == frozenset()


def test_family_worker_of_another_intent_with_its_own_grants_is_refused(rig):
    first, _second = _two_inquiry_lists(rig)
    case = _approve_family(rig, first, "intent-main")
    _grant_for_other_intent(rig, case, "intent-other")
    _family_worker(rig, first, "fam-a", intent="intent-other")
    _refused(rig.call("bola_pin_inquiry_family", _family_args(first), "fam-a"))
    _no_family_source(rig)


def test_detail_other_receipt_with_its_own_grant_is_refused(rig):
    first, second = _two_account_lists(rig)
    case = _approve_detail(rig, first)
    # A real grant for the other receipt's detail URL exists under the same intent.
    rig.approve({**case, "receipt_id": second.receipt_id,
                 "exact_urls": {second.detail_url: 1}})
    rig.plan(case)
    _detail_worker(rig, second, "detail-b", "intent-detail")
    _refused(rig.call("bola_seed_account_detail",
                      {"receipt_id": second.receipt_id, "detail_transaction_id": "detail"},
                      "detail-b"))
    assert rig.accounts.eligible_ids("detail-b") == frozenset()


def test_family_other_receipt_with_its_own_detail_grant_is_refused(rig):
    first, second = _two_inquiry_lists(rig)
    case = _approve_family(rig, first)
    # identity and list stay singly granted; only the other receipt's detail is added.
    rig.approve({**case, "receipt_id": second.receipt_id,
                 "exact_urls": {second.detail_url: 1}})
    rig.plan(case)
    _family_worker(rig, second, "fam-a")
    _refused(rig.call("bola_pin_inquiry_family", _family_args(second), "fam-a"))
    _no_family_source(rig)


def test_transactions_unlisted_receipt_with_its_own_grant_is_refused(rig):
    first, second = _two_account_lists(rig)
    case = _approve_transactions(rig, (first,))
    rig.approve({**case, "exact_urls": {second.transactions_url: 1},
                 "receipt_ids": (second.receipt_id,)})
    rig.plan(case)
    _tx_worker(rig, second, "tx-second", url=second.transactions_url)
    _refused(rig.call("bola_seed_account_transactions", _tx_args(second), "tx-second"))
    assert rig.accounts.eligible_ids("tx-second") == frozenset()


# ==== permission gate: expected-URL-set check on both active paths =========================

ASYMMETRIC = {IDENTITY_URL: 2, ACCOUNT_LIST_URL: 1}
DETAIL_URL = ORIGIN + "/api/accounts/obj-acct-a"


def _mapped(requests, intent: str) -> dict:
    return {index: (intent,) for index in range(len(requests))}


def _probe_nothing_granted(rig: _Rig, intent: str, urls) -> None:
    rig.guard.set_worker_intent_resolver({"probe": intent}.get)
    for url in urls:
        assert not _read_allowed(rig, "probe", url), url


BAD_REQUEST_SETS = {
    "swapped-max-calls": [_req(IDENTITY_URL, 1), _req(ACCOUNT_LIST_URL, 2)],
    "inflated-max-calls": [_req(IDENTITY_URL, 2), _req(ACCOUNT_LIST_URL, 3)],
    "extra-url": [_req(IDENTITY_URL, 2), _req(ACCOUNT_LIST_URL, 1),
                  _req(ORIGIN + "/api/inquiries", 1)],
    "missing-url": [_req(IDENTITY_URL, 2)],
    "wrong-url": [_req(IDENTITY_URL, 2), _req(ORIGIN + "/api/accounts/", 1)],
    "wrong-method": [_req(IDENTITY_URL, 2), _req(ACCOUNT_LIST_URL, 1, method="HEAD")],
}


@pytest.mark.parametrize("name", sorted(BAD_REQUEST_SETS))
def test_gate_multi_case_path_refuses_mismatched_url_set_and_grants_nothing(rig, name):
    case = rig.case("list", "intent-list", ASYMMETRIC)
    other = rig.case("detail", "intent-detail", {DETAIL_URL: 1}, receipt_id="r", object_id="o")
    rig.plan(case, other)
    requests = BAD_REQUEST_SETS[name] + [_req(DETAIL_URL, 1)]
    mapping = {index: (("intent-detail",) if request["url"] == DETAIL_URL
                       else ("intent-list",))
               for index, request in enumerate(requests)}
    with pytest.raises(PermissionRequestDenied) as denied:
        rig.gate(requests, mapping)
    assert str(denied.value) == "bola_permission_mismatch"
    _probe_nothing_granted(rig, "intent-list", (IDENTITY_URL, ACCOUNT_LIST_URL, DETAIL_URL))
    # No reviewer closure can see a grant either: stage the list worker and call the tool.
    rig.plan(rig.case("list", "intent-list", LIST_GRANTS))
    _refused(rig.pin_list("acct-a", inquiry=False, intent="intent-list"))
    assert rig.pinned_list_receipts(inquiry=False) == ()


def test_gate_multi_case_path_positive_control_approves_exact_set(rig):
    case = rig.case("list", "intent-list", ASYMMETRIC)
    other = rig.case("detail", "intent-detail", {DETAIL_URL: 1}, receipt_id="r", object_id="o")
    rig.plan(case, other)
    requests = [_req(IDENTITY_URL, 2), _req(ACCOUNT_LIST_URL, 1), _req(DETAIL_URL, 1)]
    mapping = {0: ("intent-list",), 1: ("intent-list",), 2: ("intent-detail",)}
    assert rig.gate(requests, mapping) is True
    rig.guard.set_worker_intent_resolver({"w-list": "intent-list"}.get)
    assert _read_allowed(rig, "w-list", IDENTITY_URL)
    assert _read_allowed(rig, "w-list", ACCOUNT_LIST_URL)


def test_gate_multi_case_path_refuses_one_cases_overlap_with_another(rig):
    case = rig.case("list", "intent-list", ASYMMETRIC)
    other = rig.case("inquiry_list", "intent-inq", {IDENTITY_URL: 2, INQUIRY_LIST_URL: 1})
    rig.plan(case, other)
    requests = [_req(IDENTITY_URL, 2), _req(ACCOUNT_LIST_URL, 1),
                _req(IDENTITY_URL, 2), _req(INQUIRY_LIST_URL, 1)]
    mapping = {0: ("intent-list",), 1: ("intent-list",), 2: ("intent-inq",),
               3: ("intent-inq",)}
    with pytest.raises(PermissionRequestDenied, match="bola_permission_overlap"):
        rig.gate(requests, mapping)
    _probe_nothing_granted(rig, "intent-list", (IDENTITY_URL, ACCOUNT_LIST_URL))


@pytest.mark.parametrize("name", sorted(BAD_REQUEST_SETS))
def test_gate_single_case_fallback_refuses_mismatched_url_set_and_grants_nothing(rig, name):
    # Planner.decide always fills pending_bola_cases together with
    # pending_discovery_case, so the fallback is only reachable by state injection.
    case = rig.case("list", "intent-list", ASYMMETRIC)
    rig.plan(case, bola_cases=False)
    with pytest.raises(PermissionRequestDenied, match="discovery_permission_mismatch"):
        rig.gate(BAD_REQUEST_SETS[name])
    _probe_nothing_granted(rig, "intent-list", (IDENTITY_URL, ACCOUNT_LIST_URL))
    rig.plan(rig.case("list", "intent-list", LIST_GRANTS), bola_cases=False)
    _refused(rig.pin_list("acct-a", inquiry=False, intent="intent-list"))
    assert rig.pinned_list_receipts(inquiry=False) == ()


def test_gate_single_case_fallback_positive_control_approves_exact_set(rig):
    rig.plan(rig.case("list", "intent-list", LIST_GRANTS), bola_cases=False)
    requests = [_req(IDENTITY_URL, 2), _req(ACCOUNT_LIST_URL, 2)]
    assert rig.gate(requests) is True
    body = _ok(rig.pin_list("acct-a", inquiry=False, intent="intent-list"))
    assert body["account_id"] == "acct-a"


def test_gate_single_case_fallback_refuses_request_for_a_different_phase_set(rig):
    rig.plan(rig.case("list", "intent-list", LIST_GRANTS), bola_cases=False)
    with pytest.raises(PermissionRequestDenied, match="discovery_permission_mismatch"):
        rig.gate([_req(IDENTITY_URL, 2), _req(INQUIRY_LIST_URL, 2)])
    _probe_nothing_granted(rig, "intent-list", (IDENTITY_URL, INQUIRY_LIST_URL))
