"""Coverage settlement stage 1b: the BOLA read ledger, the verifier marker and the declaration.

Contracts (design "탐색형 점검 커버리지 정산 설계" 4판 3절, 4.2·4.3 표; review conditions I-1b-1..7
and I-1b-Final-1..6):
- `bola_verify_case` keeps its public verdict and adds `collection.chain_evaluation` only when
  two contexts' three requests were evaluated up to the cross response (owner: the verifier);
- a route unit closes only on a record passing E1..E5, and discovery or account gaps keep the
  ledger open whether or not it has units (owner: `coverage.bola_units`);
- the planner, the queue and the compaction read "closed" from that same function;
- `coverage_checks` is the only declaration field, validated on every input surface;
- a run without the declaration reads none of this.
What breaks for an operator otherwise: exit code 0 for an untested target, or a tested run that
the planner itself forces to incomplete. Offline only: no model, network, target or experiment.
The engine path is covered in tests/test_bola_coverage_e2e.py.
"""

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_planner_conditional_guidance import NEUTRAL, _messages, _payload

import base_harness.settlement as settlement
from base_harness.bola_coverage import observed_get_candidate_id
from base_harness.context_compaction import _pinned_references
from base_harness.coverage import (
    BOLA_ARTIFACT,
    CLOSING_EVALUATIONS,
    bola_scope,
    bola_units,
    planner_ledger,
    scope_hash,
)
from base_harness.errors import ConfigError
from base_harness.model import ScriptedClient
from base_harness.planner import Planner
from base_harness.planner.bola_queue import distinct_bola_candidates
from base_harness.planner.planning import _unfinished_selected_get
from base_harness.prompts import load_prompt
from base_harness.redaction import is_sensitive_name, sanitize_output
from base_harness.run_plan import (
    COVERAGE_CHECKS_APPROVAL,
    apply_auto_criteria,
    apply_coverage_checks,
    auto_criteria_approval,
    coverage_metadata,
    load_experiment,
)
from base_harness.settlement import (
    COVERAGE_COLUMNS,
    Criteria,
    Rule,
    coverage_ledger_status,
    coverage_scope_attempt,
    coverage_unit_id,
)
from base_harness.tools import ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.case import (
    CHAIN_EVALUATION_CODES,
    _bystander_can_read,
    _same_baseline_body,
    _same_exposed_body,
    _unobservable,
    evaluate_case,
)
from base_harness.tools.builtin.bola.target_routes import BANK_ROUTES
from base_harness.types import (
    BolaApiCandidate,
    BolaHtmlDocument,
    BolaJsCapture,
    BolaReadVerification,
    EvidenceRef,
    ExplorationState,
    Finding,
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    LoginResult,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunResult,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
    WorkerExecutionArtifact,
    to_jsonable,
)
from base_harness.ui_jobs import UiJobApiError, public_job_summary, save_job

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://bank.example"
ROUTE = ORIGIN + "/api/accounts/{object}"
SCOPE_TEXT = '{"bola":{"methods":["GET"]}}'
SCOPE = {"methods": ["GET"]}
ATTEMPT = coverage_scope_attempt(SCOPE_TEXT)
RULE = Rule(
    BOLA_ARTIFACT, "csv", required=True, allow_empty=True, columns=COVERAGE_COLUMNS,
    attempts=(ATTEMPT,), producer="coverage_ledger",
)
DECLARED = ObjectiveSpec(
    NEUTRAL, criteria=Criteria((RULE,)), metadata={"coverage_scope": SCOPE_TEXT},
)
UNDECLARED = ObjectiveSpec(
    "Check BOLA on account routes", metadata={"planner_guidance": "bola"},
)
UNIT = coverage_unit_id("bola", ["GET", ORIGIN, "/api/accounts/{object}", []])


# --- the verifier's chain evaluation marker (I-1b-1) ----------------------------------------------

def _record(tx, object_id, context, *, status=200, body=None, text=None, headers=None,
            content_type=None, path="/api/accounts/"):
    response_headers = [{"name": "Cache-Control", "value": "no-store"}]
    if content_type:
        response_headers.append({"name": "Content-Type", "value": content_type})
    return {
        "transaction_id": tx, "run_id": "run",
        "request": {"method": "GET", "url": ORIGIN + path + object_id,
                    "auth_context_id": context, "headers": [], "body": {"text": ""}},
        "response": {
            "status": status,
            "headers": response_headers if headers is None else headers,
            "body": {
                "text": text if text is not None else json.dumps(
                    {"id": object_id} if body is None else body
                ),
                "truncated": False, "state": "captured",
            },
        },
        "execution": {"error": None, "timeout": False, "redirects": []},
    }


def _auth(*, inventory=False):
    auth = AuthContextStore()
    for context, principal, owned in (("A", "pa", "A1"), ("B", "pb", "B2"), ("C", "pc", "C3")):
        auth.register(
            context, origin=ORIGIN, headers={"Authorization": "Bearer token-" + context},
            principal_id=principal,
            **({"owned_object_ids": frozenset({owned}), "delegated_object_ids": frozenset()}
               if inventory else {}),
        )
    return auth


ARGS = {
    "operation": "read", "owner_context_id": "A", "requester_context_id": "B",
    "location": "path", "path_index": 2, "object_pointer": "/id",
}


def _chain(cross_status=200, cross_body=None, **changes):
    records = [
        _record("owner", "A1", "A"), _record("own", "B2", "B"),
        _record("cross", "A1", "B", status=cross_status,
                body=({"id": "A1"} if cross_status == 200 else {"error": "x"})
                if cross_body is None else cross_body),
    ]
    for index, change in changes.items():
        records[int(index[1:])] = change
    return records


def _marker(finding):
    return (finding.collection or {}).get("chain_evaluation")


@pytest.mark.parametrize("records,args,public,marker", [
    # No ownership inventory (every real run): the public result returns before the cross
    # response, the marker evaluates it all the same.
    (_chain(), {}, "AUTHORIZATION_UNKNOWN", "BOLA_CASE_READ_CONFIRMED"),
    (_chain(404), {}, "AUTHORIZATION_UNKNOWN", "BOLA_CASE_DENIED_IN_SCOPE"),
    (_chain(403, {"id": "A1"}), {}, "AUTHORIZATION_UNKNOWN", "CONFLICTING"),
    (_chain(200, {"id": "A1", "extra": 1}), {}, "AUTHORIZATION_UNKNOWN",
     "OWNER_VIEW_NOT_CORROBORATED"),
    (_chain(200, {"id": "zzz"}), {}, "AUTHORIZATION_UNKNOWN", "SUSPECTED_UNCONFIRMED"),
    (_chain(429), {}, "CHALLENGE_RESPONSE_NOT_DATA", "CHALLENGE_RESPONSE_NOT_DATA"),
    # A success without no-store is not observable for the public verdict, yet was sent.
    (_chain(r0=_record("owner", "A1", "A", headers=[])), {}, "NOT_OBSERVABLE",
     "BOLA_CASE_READ_CONFIRMED"),
])
def test_marker_is_computed_apart_from_the_public_branch(records, args, public, marker):
    finding = evaluate_case(records, {**ARGS, **args}, _auth())
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, public)
    assert _marker(finding) == marker and marker in CHAIN_EVALUATION_CODES


@pytest.mark.parametrize("records,args,public", [
    # One context for all three requests.
    (_chain(r1=_record("own", "B2", "A"), r2=_record("cross", "A1", "A")), {},
     "CONFLICTING_CONTEXT"),
    # Anonymous requests: no registered context at all.
    ([_record(tx, obj, None) for tx, obj in (("owner", "A1"), ("own", "B2"), ("cross", "A1"))],
     {}, "AUTHENTICATION_UNVERIFIED"),
    # The cross request targets another object than the owner's.
    (_chain(r2=_record("cross", "C3", "B")), {}, "AUTHORIZATION_UNKNOWN"),
    # A baseline that is not a normal read.
    (_chain(r1=_record("own", "B2", "B", status=403)), {}, "NOT_OBSERVABLE"),
    # Both baselines return the same object.
    (_chain(r1=_record("own", "B2", "B", body={"id": "A1"})), {}, "CONFLICTING_CONTEXT"),
    # A response the verifier screens out beforehand (session cookie change).
    (_chain(r2=_record("cross", "A1", "B", headers=[
        {"name": "Cache-Control", "value": "no-store"}, {"name": "Set-Cookie", "value": "s=1"},
    ])), {}, "NOT_OBSERVABLE"),
    # JSON mode without an object pointer.
    (_chain(), {"object_pointer": ""}, "OBJECT_ID_UNOBSERVED"),
])
def test_no_marker_when_a_precondition_of_the_chain_fails(records, args, public):
    finding = evaluate_case(records, {**ARGS, **args}, _auth())
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, public)
    assert _marker(finding) is None and finding.collection is None


NO_STORE = {"name": "Cache-Control", "value": "no-store"}
SESSION_CHANGE = "점검 중 세션 쿠키 변경으로 인증 문맥 혼선 가능"


def _with_set_cookie(*values):
    return [NO_STORE, *({"name": "Set-Cookie", "value": value} for value in values)]


@pytest.mark.parametrize("record_index", [0, 1, 2])
def test_preference_cookie_on_bearer_only_contexts_keeps_the_chain_observable(record_index):
    # Run a6049572: a bearer-only API set `transferGrade` and five verifications were blocked.
    # Bearer contexts never take such a cookie in (`update_cookies`), so nothing changed.
    records = _chain()
    records[record_index]["response"]["headers"] = _with_set_cookie(
        "transferGrade=vip; Path=/; SameSite=Lax"
    )
    finding = evaluate_case(records, ARGS, _auth())
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "AUTHORIZATION_UNKNOWN")
    assert _marker(finding) == "BOLA_CASE_READ_CONFIRMED"
    # Paired refusal: the same chain on contexts that authenticate with a cookie.
    cookie_auth = AuthContextStore()
    for context, principal in (("A", "pa"), ("B", "pb"), ("C", "pc")):
        cookie_auth.register(
            context, origin=ORIGIN,
            headers={"Authorization": "Bearer token-" + context, "Cookie": "bank=" + context},
            principal_id=principal,
        )
    refused = evaluate_case(records, ARGS, cookie_auth)
    assert (refused.verdict, refused.reason_code) == (Verdict.REVIEW, "NOT_OBSERVABLE")
    assert _marker(refused) is None
    assert any(SESSION_CHANGE in item for item in refused.missing_evidence + refused.limitations)


@pytest.mark.parametrize("cookies", [
    ("JSESSIONID=abc; Path=/; HttpOnly",),
    ("session=abc; Path=/",),
    ("auth_token=abc",),
    ("prefs=1; HttpOnly",),
    ("s=1",),
    # One session-like cookie among preference cookies still blocks the case.
    ("transferGrade=vip; Path=/", "sid=abc"),
])
def test_session_like_set_cookie_on_bearer_only_contexts_stays_not_observable(cookies):
    records = _chain(r2=_record("cross", "A1", "B", headers=_with_set_cookie(*cookies)))
    finding = evaluate_case(records, ARGS, _auth())
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "NOT_OBSERVABLE")
    assert _marker(finding) is None and finding.collection is None


def test_preference_cookie_is_tolerated_only_with_the_store_and_registered_header_contexts():
    preference = _with_set_cookie("transferGrade=vip; Path=/")
    tolerated = _chain(r2=_record("cross", "A1", "B", headers=preference))
    assert _unobservable(tolerated, auth_store=_auth()) == ""
    # Without the store (the legacy call), an anonymous request or an unregistered context,
    # nothing shows the cookie stayed out of every credential set.
    assert _unobservable(tolerated) == SESSION_CHANGE
    anonymous = _chain(r1=_record("own", "B2", None, headers=preference))
    assert _unobservable(anonymous, auth_store=_auth()) == SESSION_CHANGE
    unregistered = _chain(r2=_record("cross", "A1", "Z", headers=preference))
    assert _unobservable(unregistered, auth_store=_auth()) == SESSION_CHANGE
    # A context with no credential header (cookie or nothing authenticates it) is refused.
    headerless = _auth()
    headerless.register("D", origin=ORIGIN, headers={"Accept": "application/json"})
    no_header = _chain(r2=_record("cross", "A1", "D", headers=preference))
    assert _unobservable(no_header, auth_store=headerless) == SESSION_CHANGE


def test_digest_mode_needs_two_different_baseline_bodies():
    # R3-B1-1: digest mode reads the object IDs from the request URLs. Two guessed IDs answered
    # by one shared body pass every other step and would read as a confirmed file read.
    shell = "<!doctype html><title>app</title>"
    same = [_record(tx, obj, ctx, text=shell, content_type="text/html")
            for tx, obj, ctx in (("owner", "fake1", "A"), ("own", "fake2", "B"),
                                 ("cross", "fake1", "B"))]
    args = {**ARGS, "evidence_mode": "body_digest", "object_pointer": ""}
    finding = evaluate_case(same, args, _auth())
    assert finding.reason_code == "AUTHORIZATION_UNKNOWN" and _marker(finding) is None
    # Paired allow: two different bodies, the cross body equal to the owner's.
    different = [
        _record("owner", "A1", "A", text="file of A"),
        _record("own", "B2", "B", text="file of B"),
        _record("cross", "A1", "B", text="file of A"),
    ]
    finding = evaluate_case(different, args, _auth())
    assert _marker(finding) == "BOLA_CASE_FILE_READ_CONFIRMED"


def test_bystander_chain_marks_a_public_resource_and_write_cases_get_no_marker():
    records = [*_chain(), _record("third", "A1", "C")]
    args = {**ARGS, "bystander_context_id": "C"}
    finding = evaluate_case(records, args, _auth())
    assert _marker(finding) == "PUBLIC_OR_SHARED_RESOURCE"
    # The bystander context repeats the requester's: not an independent third subject.
    finding = evaluate_case(
        [*_chain(), _record("third", "A1", "B")], {**ARGS, "bystander_context_id": "B"}, _auth(),
    )
    assert _marker(finding) is None
    write = evaluate_case(_chain(), {**ARGS, "operation": "write"}, _auth())
    assert _marker(write) is None


@pytest.mark.parametrize("cross_status,cross_body,public", [
    (404, None, "AUTHENTICATION_UNVERIFIED"),          # PASS lowered to REVIEW
    (200, None, "AUTHENTICATION_UNVERIFIED"),          # FAIL lowered to REVIEW
    (403, {"id": "A1"}, "CONFLICTING"),
    (200, {"id": "A1", "extra": 1}, "OWNER_VIEW_NOT_CORROBORATED"),
    (200, {"id": "zzz"}, "SUSPECTED_UNCONFIRMED"),
])
def test_public_verdicts_with_a_registered_inventory_are_what_they_were(
    cross_status, cross_body, public,
):
    # With an ownership inventory the public path reaches the read branch itself. Its verdict
    # and reason code are unchanged, and for the REVIEW codes the marker names the same branch.
    finding = evaluate_case(_chain(cross_status, cross_body), ARGS, _auth(inventory=True))
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, public)
    assert set(finding.collection) == {"chain_evaluation"}
    if public != "AUTHENTICATION_UNVERIFIED":
        assert _marker(finding) == public


def _digest_args(**extra):
    return {**ARGS, "evidence_mode": "body_digest", "object_pointer": "", **extra}


def _page(owner, cursor):
    return {"items": [{"txId": f"tx-{owner}-{n}", "amount": 100 + n} for n in range(2)],
            "nextCursor": cursor}


def test_digest_marker_ignores_a_per_request_cursor_but_not_the_items():
    # d0731766: owner and cross carried the same items, only `nextCursor` differed.
    records = [
        _record("owner", "A1", "A", body=_page("A", "c1")),
        _record("own", "B2", "B", body=_page("B", "c2")),
        _record("cross", "A1", "B", body=_page("A", "c3")),
    ]
    finding = evaluate_case(records, _digest_args(), _auth())
    assert _marker(finding) == "BOLA_CASE_FILE_READ_CONFIRMED"
    # Paired reject: other items under the same envelope are not the owner's body.
    records[2] = _record("cross", "A1", "B", body=_page("B", "c3"))
    assert _marker(evaluate_case(records, _digest_args(), _auth())) == "SUSPECTED_UNCONFIRMED"


@pytest.mark.parametrize("key", ["nextCursor", "requestId", "traceId", "page_token"])
def test_digest_baselines_differing_only_in_a_volatile_key_get_no_marker(key):
    items = [{"txId": "tx-1", "amount": 100}]
    records = [
        _record("owner", "A1", "A", body={"items": items, key: "v1"}),
        _record("own", "B2", "B", body={"items": items, key: "v2"}),
        _record("cross", "A1", "B", body={"items": items, key: "v3"}),
    ]
    finding = evaluate_case(records, _digest_args(), _auth())
    assert finding.reason_code == "AUTHORIZATION_UNKNOWN" and _marker(finding) is None
    # Even bodies that normalize to nothing are one body, not two distinct baselines.
    empty = [_record(tx, obj, ctx, body={key: tx})
             for tx, obj, ctx in (("owner", "A1", "A"), ("own", "B2", "B"), ("cross", "A1", "B"))]
    assert _marker(evaluate_case(empty, _digest_args(), _auth())) is None


@pytest.mark.parametrize("owner_body,cross_body", [
    ({"nextCursor": "a"}, {"nextCursor": "b"}),
    ([{"requestId": "a"}], [{"requestId": "b"}]),
    ({"items": [], "cursor": "a"}, {"items": [], "cursor": "b"}),
])
def test_digest_bodies_that_reduce_to_nothing_do_not_confirm_exposure(owner_body, cross_body):
    records = [
        _record("owner", "A1", "A", body=owner_body),
        _record("own", "B2", "B", body=_page("B", "c2")),
        _record("cross", "A1", "B", body=cross_body),
    ]
    finding = evaluate_case(records, _digest_args(), _auth())
    assert _marker(finding) == "SUSPECTED_UNCONFIRMED"
    with_inventory = evaluate_case(records, _digest_args(), _auth(inventory=True))
    assert with_inventory.reason_code == "SUSPECTED_UNCONFIRMED"


def test_digest_bystander_with_the_owner_items_and_another_cursor_is_a_public_resource():
    records = [
        _record("owner", "A1", "A", body=_page("A", "c1")),
        _record("own", "B2", "B", body=_page("B", "c2")),
        _record("cross", "A1", "B", body=_page("A", "c3")),
        _record("third", "A1", "C", body=_page("A", "c4")),
    ]
    args = _digest_args(bystander_context_id="C")
    finding = evaluate_case(records, args, _auth())
    assert _marker(finding) == "PUBLIC_OR_SHARED_RESOURCE"
    public = evaluate_case(records, args, _auth(inventory=True))
    assert public.reason_code == "PUBLIC_OR_SHARED_RESOURCE"
    # Paired allow: a bystander shown other items does not read the owner's object.
    records[3] = _record("third", "A1", "C", body=_page("C", "c4"))
    assert _marker(evaluate_case(records, args, _auth())) == "BOLA_CASE_FILE_READ_CONFIRMED"


def test_digest_non_json_bodies_compare_exact_bytes_only():
    records = [
        _record("owner", "A1", "A", text="%PDF-1.4 file of A", content_type="application/pdf"),
        _record("own", "B2", "B", text="%PDF-1.4 file of B", content_type="application/pdf"),
        _record("cross", "A1", "B", text="%PDF-1.4 file of A ", content_type="application/pdf"),
    ]
    assert _marker(evaluate_case(records, _digest_args(), _auth())) == "SUSPECTED_UNCONFIRMED"
    # A JSON cross body never matches a non-JSON owner body after normalization.
    records[2] = _record("cross", "A1", "B", body={"file": "%PDF-1.4 file of A"})
    assert _marker(evaluate_case(records, _digest_args(), _auth())) == "SUSPECTED_UNCONFIRMED"
    records[2] = _record("cross", "A1", "B", text="%PDF-1.4 file of A")
    assert _marker(evaluate_case(records, _digest_args(), _auth())) == (
        "BOLA_CASE_FILE_READ_CONFIRMED"
    )


def test_json_owner_view_of_only_volatile_keys_is_not_corroborated():
    # The pointer names a volatile key: after normalization both views are `{}`.
    records = [
        _record("owner", "A1", "A", body={"requestId": "A1"}),
        _record("own", "B2", "B", body={"requestId": "B2"}),
        _record("cross", "A1", "B", body={"requestId": "A1"}),
    ]
    finding = evaluate_case(records, {**ARGS, "object_pointer": "/requestId"}, _auth())
    assert _marker(finding) == "OWNER_VIEW_NOT_CORROBORATED"


# --- Astra 6.2: lossless body_digest comparison and no raw shortcut for an empty JSON shell ------


def _digest_chain(owner_text, cross_text, own_text=None):
    return [
        _record("owner", "A1", "A", text=owner_text),
        _record("own", "B2", "B", text=own_text or json.dumps(_page("B", "c2"))),
        _record("cross", "A1", "B", text=cross_text),
    ]


@pytest.mark.parametrize("owner_text,cross_text", [
    ('{"items":[{"tx":"t1","createdAt":"2026-12-01"}]}',
     '{"items":[{"tx":"t1","createdAt":"2026-12-02"}]}'),
    ('{"items":[{"tx":"t1","updated_at":"a"}],"nextCursor":"c1"}',
     '{"items":[{"tx":"t1","updated_at":"b"}],"nextCursor":"c2"}'),
    ('{"tx":"t1","token":"owner-api-key"}', '{"tx":"t1","token":"other-api-key"}'),
    ('{"tx":"t1","amount":1,"amount":9}', '{"tx":"t1","amount":2,"amount":9}'),
    ('{"tx":"t1","amount":1.0000000000000001}', '{"tx":"t1","amount":1.0}'),
    ('{"tx":"t1","amount":1.0}', '{"tx":"t1","amount":1.00}'),
    ('{"tx":"t1","amount":1.0}', '{"tx":"t1","amount":1}'),
    ('{"tx":"t1","flag":1}', '{"tx":"t1","flag":true}'),
    ('{"tx":"t1","amount":"1"}', '{"tx":"t1","amount":1}'),
    ('{"tx":"t1","amount":NaN,"cursor":"a"}', '{"tx":"t1","amount":NaN,"cursor":"b"}'),
])
def test_digest_distinct_bodies_never_compare_equal(owner_text, cross_text):
    finding = evaluate_case(_digest_chain(owner_text, cross_text), _digest_args(), _auth())
    assert _marker(finding) == "SUSPECTED_UNCONFIRMED"
    public = evaluate_case(
        _digest_chain(owner_text, cross_text), _digest_args(), _auth(inventory=True),
    )
    assert public.reason_code == "SUSPECTED_UNCONFIRMED"


def test_digest_baselines_differing_only_in_a_nested_timestamp_are_two_bodies():
    owner = '{"items":[{"tx":"t1","createdAt":"2026-12-01"}]}'
    own = '{"items":[{"tx":"t1","createdAt":"2026-12-02"}]}'
    finding = evaluate_case(_digest_chain(owner, owner, own), _digest_args(), _auth())
    assert _marker(finding) == "BOLA_CASE_FILE_READ_CONFIRMED"


@pytest.mark.parametrize("shell", [
    '{"items": []}', '{"nextCursor": "x"}', '{"items": [], "nextCursor": "x"}', "[]", "{}",
    '{"items": [], "items": []}',
])
def test_byte_identical_empty_json_shell_is_neither_exposed_nor_readable(shell):
    records = _digest_chain(shell, shell)
    finding = evaluate_case(records, _digest_args(), _auth())
    assert _marker(finding) == "SUSPECTED_UNCONFIRMED"
    public = evaluate_case(records, _digest_args(), _auth(inventory=True))
    assert public.reason_code == "SUSPECTED_UNCONFIRMED"
    bystander = _record("third", "A1", "C", text=shell)
    assert not _bystander_can_read(records[0], bystander, _digest_args(), "body_digest", "A1")
    # Paired allow: a byte-identical body with object data is exposed and readable.
    full = json.dumps(_page("A", "c1"))
    records = _digest_chain(full, full)
    assert _marker(evaluate_case(records, _digest_args(), _auth())) == (
        "BOLA_CASE_FILE_READ_CONFIRMED"
    )
    bystander = _record("third", "A1", "C", text=full)
    assert _bystander_can_read(records[0], bystander, _digest_args(), "body_digest", "A1")


# --- Astra 6.2 R2: deeply nested JSON never raises and never confirms an empty shell ------------


def _nested(depth, core=""):
    return "[" * depth + core + "]" * depth


def _too_deep(text):
    """Whether this interpreter's JSON parser refuses `text` for its nesting depth."""
    try:
        json.loads(text)
    except RecursionError:
        return True
    return False


@pytest.mark.parametrize("depth", [600, 1100, 10_000])
@pytest.mark.parametrize("wrap", [lambda body: body, lambda body: '{"items":' + body + "}"])
def test_byte_identical_deeply_nested_empty_shell_fails_closed(depth, wrap):
    shell = wrap(_nested(depth))
    records = _digest_chain(shell, shell)
    bystander = _record("third", "A1", "C", text=shell)
    # Depth 600 parses and is walked without recursion; a body the parser refuses fails closed
    # instead of passing as an opaque file through the raw shortcut. For a bystander the
    # closed side is "may read": an indeterminate comparison withholds a FAIL.
    assert _same_exposed_body(records[0], records[2]) is False
    assert _bystander_can_read(
        records[0], bystander, _digest_args(), "body_digest", "A1"
    ) is _too_deep(shell)
    # An owner baseline the parser refuses is indeterminate, so no distinct pair and no marker.
    finding = evaluate_case(records, _digest_args(), _auth())
    assert _marker(finding) == (None if _too_deep(shell) else "SUSPECTED_UNCONFIRMED")
    public = evaluate_case(records, _digest_args(), _auth(inventory=True))
    assert public.reason_code == "SUSPECTED_UNCONFIRMED"
    # Byte-identical deep baselines stay one body: two guessed IDs, not two objects.
    assert _same_baseline_body(records[0], _record("own", "B2", "B", text=shell)) is True
    finding = evaluate_case([*records[:1], _record("own", "B2", "B", text=shell), records[2]],
                            _digest_args(), _auth())
    assert _marker(finding) is None


@pytest.mark.parametrize("depth,exposed", [(600, True), (1100, True), (10_000, False)])
def test_deeply_nested_body_with_data_is_walked_or_fails_closed(depth, exposed):
    # Paired allow: data at the bottom of a 600- or 1100-deep body (past Python's recursion
    # limit of 1000, within the C parser's own) is found by the iterative walk, so the
    # empty-shell rejection above is not an always-False comparison. 10000 exceeds the parser.
    body = _nested(depth, '"statement of A"')
    records = _digest_chain(body, body)
    assert _same_exposed_body(records[0], records[2]) is exposed
    assert _marker(evaluate_case(records, _digest_args(), _auth())) == (
        "BOLA_CASE_FILE_READ_CONFIRMED" if exposed else None
    )
    # Two different deep bodies are never one exposed body. As baselines they are distinct
    # when parsed, and indeterminate, so one body that withholds a FAIL, when too deep.
    other = _record("cross", "A1", "B", text=_nested(depth, '"statement of B"'))
    assert _same_baseline_body(records[0], other) is _too_deep(body)
    assert _same_exposed_body(records[0], other) is False


# --- Astra 6.2 R3: an indeterminate requester or bystander comparison withholds the FAIL ------


def _deep_cursor_page(owner, depth=10_000):
    """A normal page whose ignored root cursor is nested deeper than the parser accepts."""
    page = json.dumps(_page(owner, "c"))
    return page[:-1] + ',"nextCursor":' + _nested(depth) + "}"


def test_requester_baseline_too_deep_to_parse_withholds_the_marker():
    deep = _deep_cursor_page("B")
    assert _too_deep(deep)
    records = [
        _record("owner", "A1", "A", body=_page("A", "c1")),
        _record("own", "B2", "B", text=deep),
        _record("cross", "A1", "B", body=_page("A", "c3")),
    ]
    assert _same_baseline_body(records[0], records[1]) is True
    assert _same_baseline_body(records[1], records[0]) is True
    finding = evaluate_case(records, _digest_args(), _auth())
    assert _marker(finding) is None
    # Paired allow: the same requester page at normal depth is a distinct baseline.
    records[1] = _record("own", "B2", "B", body=_page("B", "c2"))
    assert _same_baseline_body(records[0], records[1]) is False
    assert _marker(evaluate_case(records, _digest_args(), _auth())) == (
        "BOLA_CASE_FILE_READ_CONFIRMED"
    )


@pytest.mark.parametrize("bystander_items", ["A", "C"])
def test_bystander_too_deep_to_parse_is_a_possibly_public_resource(bystander_items):
    deep = _deep_cursor_page(bystander_items)
    assert _too_deep(deep)
    records = [
        _record("owner", "A1", "A", body=_page("A", "c1")),
        _record("own", "B2", "B", body=_page("B", "c2")),
        _record("cross", "A1", "B", body=_page("A", "c3")),
        _record("third", "A1", "C", text=deep),
    ]
    args = _digest_args(bystander_context_id="C")
    assert _bystander_can_read(records[0], records[3], args, "body_digest", "A1") is True
    # The cross comparison keeps its own polarity: a deep cross body is never exposed.
    assert _same_exposed_body(records[0], records[3]) is False
    assert _marker(evaluate_case(records, args, _auth())) == "PUBLIC_OR_SHARED_RESOURCE"
    public = evaluate_case(records, args, _auth(inventory=True))
    assert public.reason_code == "PUBLIC_OR_SHARED_RESOURCE"
    # Paired allow: a normal-depth bystander shown other items does not read the object.
    records[3] = _record("third", "A1", "C", body=_page("C", "c4"))
    assert _bystander_can_read(records[0], records[3], args, "body_digest", "A1") is False
    assert _marker(evaluate_case(records, args, _auth())) == "BOLA_CASE_FILE_READ_CONFIRMED"


# --- Astra 6.2 R4: a denial whose body cannot be compared never attests a PASS -------------------


def _deep_error(depth=10_000):
    return '{"error":"denied","detail":' + _nested(depth) + "}"


@pytest.mark.parametrize("status,marker", [
    (403, "CONFLICTING"), (404, "CONFLICTING"),
    # A success keeps its own polarity: an indeterminate body withholds the FAIL instead.
    (200, "SUSPECTED_UNCONFIRMED"),
])
def test_cross_body_too_deep_to_parse_withholds_both_pass_and_fail(status, marker):
    deep = _deep_error()
    assert _too_deep(deep)
    records = _chain(r2=_record("cross", "A1", "B", status=status, text=deep))
    records[0] = _record("owner", "A1", "A", body=_page("A", "c1"))
    records[1] = _record("own", "B2", "B", body=_page("B", "c2"))
    finding = evaluate_case(records, _digest_args(), _auth())
    assert _marker(finding) == marker
    public = evaluate_case(records, _digest_args(), _auth(inventory=True))
    assert (public.verdict, public.reason_code) == (Verdict.REVIEW, marker)


@pytest.mark.parametrize("status", [403, 404])
def test_normal_denied_cross_body_still_marks_denied_in_scope(status):
    records = [
        _record("owner", "A1", "A", body=_page("A", "c1")),
        _record("own", "B2", "B", body=_page("B", "c2")),
        _record("cross", "A1", "B", status=status, body={"error": "denied"}),
    ]
    assert _marker(evaluate_case(records, _digest_args(), _auth())) == (
        "BOLA_CASE_DENIED_IN_SCOPE"
    )
    public = evaluate_case(records, _digest_args(), _auth(inventory=True))
    assert public.reason_code == "AUTHENTICATION_UNVERIFIED"  # the PASS, lowered to REVIEW
    # A denial status that still carries the owner's body is no denial.
    records[2] = _record("cross", "A1", "B", status=status, body=_page("A", "c3"))
    assert _marker(evaluate_case(records, _digest_args(), _auth())) == "CONFLICTING"
    public = evaluate_case(records, _digest_args(), _auth(inventory=True))
    assert public.reason_code == "CONFLICTING"


# --- Astra 6.2 R5: a denial byte-identical to the owner's body is no denial, shell or not ------


@pytest.mark.parametrize("status", [403, 404])
@pytest.mark.parametrize("owner_text,own_text", [
    ('{"collection-A": []}', '{"collection-B": []}'),
    ('{"items": []}', '{"items": [], "extra": []}'),
    ('{"collection-A": [], "nextCursor": "c1"}', '{"collection-B": []}'),
])
def test_denial_with_the_owner_empty_shell_body_is_conflicting(status, owner_text, own_text):
    cross_text = owner_text.replace('"c1"', '"c3"')
    records = [
        _record("owner", "A1", "A", text=owner_text),
        _record("own", "B2", "B", text=own_text),
        _record("cross", "A1", "B", status=status, text=cross_text),
    ]
    finding = evaluate_case(records, _digest_args(), _auth())
    assert _marker(finding) == "CONFLICTING"
    public = evaluate_case(records, _digest_args(), _auth(inventory=True))
    assert (public.verdict, public.reason_code) == (Verdict.REVIEW, "CONFLICTING")
    # Paired allow: the same baselines with a distinct error body are a denial in scope.
    records[2] = _record("cross", "A1", "B", status=status, body={"error": "denied"})
    assert _marker(evaluate_case(records, _digest_args(), _auth())) == (
        "BOLA_CASE_DENIED_IN_SCOPE"
    )
    public = evaluate_case(records, _digest_args(), _auth(inventory=True))
    assert public.reason_code == "AUTHENTICATION_UNVERIFIED"  # the PASS, lowered to REVIEW


# --- Astra 6.2 R6: an empty body_digest baseline decides neither a denial nor a read ------------


@pytest.mark.parametrize("status", [403, 404])
@pytest.mark.parametrize("blank", ["", "  \n\t "])
@pytest.mark.parametrize("empty", ["owner", "own"])
def test_empty_digest_baseline_gives_no_marker_and_no_denial(status, blank, empty):
    owner_text = blank if empty == "owner" else json.dumps(_page("A", "1"))
    own_text = blank if empty == "own" else json.dumps(_page("B", "2"))
    records = [
        _record("owner", "A1", "A", text=owner_text),
        _record("own", "B2", "B", text=own_text),
        _record("cross", "A1", "B", status=status, text=blank),
    ]
    for auth in (_auth(), _auth(inventory=True)):
        finding = evaluate_case(records, _digest_args(), auth)
        assert _marker(finding) is None
        assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "NOT_OBSERVABLE")
    # Paired allow: a non-empty owner baseline answered by the same empty denial is in scope.
    records[0] = _record("owner", "A1", "A", body=_page("A", "1"))
    records[1] = _record("own", "B2", "B", body=_page("B", "2"))
    assert _marker(evaluate_case(records, _digest_args(), _auth())) == (
        "BOLA_CASE_DENIED_IN_SCOPE"
    )
    public = evaluate_case(records, _digest_args(), _auth(inventory=True))
    assert public.reason_code == "AUTHENTICATION_UNVERIFIED"  # the PASS, lowered to REVIEW


@pytest.mark.parametrize("status", [200, 403])
def test_empty_digest_baseline_with_an_empty_success_gives_no_marker(status):
    records = [
        _record("owner", "A1", "A", text=""),
        _record("own", "B2", "B", body=_page("B", "2")),
        _record("cross", "A1", "B", status=status, text=""),
    ]
    finding = evaluate_case(records, _digest_args(), _auth())
    assert _marker(finding) is None and finding.reason_code == "NOT_OBSERVABLE"


# --- ledger fixtures -----------------------------------------------------------------------------

REF_A, REF_B, REF_C = "cr1-" + "a" * 32, "cr1-" + "b" * 32, "cr1-" + "c" * 32


def lead(url=ROUTE, method="GET"):
    candidate_id = "bola_" + hashlib.sha256((method + "\x00" + url).encode()).hexdigest()[:16]
    return BolaApiCandidate(candidate_id, method, url, "javascript", "map", "map-worker",
                            "inventory", "bundle")


def observed(object_id, url=ROUTE, tx=None, index=2):
    tx = tx or "tx-" + object_id
    selector = json.dumps({"path_index": index}, sort_keys=True)
    sha = hashlib.sha256(tx.encode()).hexdigest()
    return BolaApiCandidate(
        observed_get_candidate_id(url, tx, sha, "path", selector, object_id), "GET", url,
        "observed_get", "map", "map-worker", tx, tx, "path", selector, object_id, sha,
    )


def attempt(case_id, owner="A1", requester="B2", *, route=ROUTE, call="verify", **changes):
    owner_url = route.replace("{object}", owner)
    fields = dict(
        call_id=call, transaction_ids=("owner", "own", "cross"),
        request_urls=(owner_url, route.replace("{object}", requester), owner_url),
        case_id=case_id, verdict="REVIEW", reason_code="AUTHENTICATION_UNVERIFIED",
        chain_evaluation="BOLA_CASE_DENIED_IN_SCOPE",
        evidence_call_ids=("owner", "own", "cross"), response_statuses=(200, 200, 404),
        context_refs=(REF_A, REF_B, REF_B),
    )
    return BolaReadVerification(**{**fields, **changes})


def worker(intent_id, *, round_index=1, records=(), transaction_ids=None,
           stop_reason=StopReason.COMPLETED, **fields):
    ids = transaction_ids
    if ids is None:
        ids = tuple(dict.fromkeys(tx for record in records for tx in record.transaction_ids))
    return IntentExecutionSummary(
        intent_id, intent_id + "-worker", round_index, "work", ORIGIN, stop_reason,
        "done", 4, 4, transaction_ids=ids, bola_read_verifications=tuple(records), **fields,
    )


# Discovery done and two accounts logged in: nothing but the units is open.
MAPPED = worker(
    "map", bola_inventory_examined_ok_count=1,
    login_results=(LoginResult("1" * 32, True), LoginResult("2" * 32, True)),
)


def ledger(candidates, *summaries, **state_fields):
    return bola_units(
        ExplorationState("run", summaries=(MAPPED, *summaries),
                         bola_candidates=tuple(candidates), **state_fields),
        SCOPE,
    )


def unit_state(candidates, *summaries):
    (unit,) = [u for u in ledger(candidates, *summaries).units if u.method == "GET"]
    return unit.state, unit.reason


CLOSED = ("review", "verifier_review")


# --- E1..E5 (I-1b-2, I-1b-Final-6) ---------------------------------------------------------------

def test_one_valid_attempt_closes_the_route_for_both_accounts_candidates():
    # 4.3: two accounts each observed their own object on one path. One case closes the unit.
    a, b = observed("A1"), observed("B2")
    result = ledger([a, b], worker("case", records=(attempt(a.candidate_id),)))
    (unit,) = result.units
    assert (unit.unit_id, unit.state, unit.reason) == (UNIT, *CLOSED)
    assert set(unit.candidate_ids) == {a.candidate_id, b.candidate_id}
    assert (unit.worker_run_id, unit.verifier_call_id) == ("case-worker", "verify")
    assert result.closed_candidate_ids() == {a.candidate_id, b.candidate_id}
    assert result.open_items() == () and result.gaps == ()
    assert result.rows() == [(UNIT, "review", "verifier_review", "case-worker", "verify")]
    assert result.counts() == {
        "pass": 0, "fail": 0, "review_verifier": 1, "unassessed": 0, "gaps": 0,
        "out_of_scope": 0, "details": [["BOLA_CASE_DENIED_IN_SCOPE", 1]],
    }


QUERY_ROUTE = ROUTE + "?view=summary"


@pytest.mark.parametrize("candidate,changes,expected", [
    # E1: the requests of another route.
    (lead(), dict(request_urls=tuple(ORIGIN + "/api/cards/" + i for i in ("A1", "B2", "A1"))),
     ("unassessed", "route_mismatch")),
    # E1: another origin.
    (lead(), dict(request_urls=tuple(
        "https://other.example/api/accounts/" + i for i in ("A1", "B2", "A1"))),
     ("unassessed", "route_mismatch")),
    # E1: the case ID of another candidate.
    (lead(), dict(case_id="bola_ffffffffffffffff"), ("unassessed", "not_dispatched")),
    # E1: a query key the route does not have.
    (lead(), dict(request_urls=tuple(
        ORIGIN + "/api/accounts/" + i + "?debug=1" for i in ("A1", "B2", "A1"))),
     ("unassessed", "route_mismatch")),
    # E1: owner baseline and cross request differ.
    (lead(), dict(request_urls=(ROUTE.replace("{object}", "A1"), ROUTE.replace("{object}", "B2"),
                                ROUTE.replace("{object}", "C3"))),
     ("unassessed", "verifier_review_unqualified")),
    # E1 (I-1b-Final-6): the same object, only a query value differs.
    (lead(QUERY_ROUTE), dict(request_urls=(
        ORIGIN + "/api/accounts/A1?view=summary", ORIGIN + "/api/accounts/A1?view=detail",
        ORIGIN + "/api/accounts/A1?view=summary")),
     ("unassessed", "verifier_review_unqualified")),
    # E1: a cited transaction the worker never captured.
    (lead(), dict(transaction_ids=("owner", "own", "ghost"),
                  evidence_call_ids=("owner", "own", "ghost")),
     ("unassessed", "verifier_review_unqualified")),
    # E2: a finding without evidence (gate mismatch).
    (lead(), dict(evidence_call_ids=()), ("unassessed", "verifier_review_unqualified")),
    (lead(), dict(evidence_call_ids=("owner", "own")),
     ("unassessed", "verifier_review_unqualified")),
    # E3: a request that got no response, and an anonymous 401 baseline.
    (lead(), dict(response_statuses=(200, 200, 0)), ("unassessed", "verifier_review_unqualified")),
    (lead(), dict(response_statuses=(401, 200, 401)),
     ("unassessed", "verifier_review_unqualified")),
    (lead(), dict(response_statuses=(200, 403, 404)),
     ("unassessed", "verifier_review_unqualified")),
    # E4: one account three times, a request without context, the cross sent as the owner.
    (lead(), dict(context_refs=(REF_A, REF_A, REF_A)),
     ("unassessed", "verifier_review_unqualified")),
    (lead(), dict(context_refs=(REF_A, REF_B, "")), ("unassessed", "verifier_review_unqualified")),
    (lead(), dict(context_refs=(REF_A, REF_B, REF_A)),
     ("unassessed", "verifier_review_unqualified")),
    # E5: the verifier ended before the cross response, or wrote a code it does not own.
    (lead(), dict(chain_evaluation=""), ("unassessed", "verifier_review_unqualified")),
    (lead(), dict(chain_evaluation="AUTHORIZATION_UNKNOWN"),
     ("unassessed", "verifier_review_unqualified")),
])
def test_record_failing_a_condition_leaves_the_unit_open(candidate, changes, expected):
    record = replace(
        attempt(candidate.candidate_id, route=candidate.url.split("?")[0]), **changes
    )
    assert unit_state([candidate], worker(
        "case", records=(record,), transaction_ids=("owner", "own", "cross"),
    )) == expected
    # Paired allow: the same candidate with an unchanged record closes.
    urls = tuple(candidate.url.replace("{object}", i) for i in ("A1", "B2", "A1"))
    assert unit_state([candidate], worker("case", records=(
        attempt(candidate.candidate_id, request_urls=urls),
    ))) == CLOSED


@pytest.mark.parametrize("marker", sorted(CLOSING_EVALUATIONS))
def test_every_evaluated_cross_response_closes(marker):
    candidate = lead()
    result = ledger([candidate], worker("case", records=(
        attempt(candidate.candidate_id, chain_evaluation=marker),
    )))
    assert result.open_items() == ()
    assert result.counts()["details"] == [[marker, 1]]


def test_query_values_may_differ_between_the_two_accounts_but_keys_may_not():
    # R3-B2-1 / 4.3: the legacy binder wanted the candidate's exact query string.
    a = observed("A1", ROUTE + "?view=summary")
    b = observed("B2", ROUTE + "?view=detail")
    urls = (ORIGIN + "/api/accounts/A1?view=summary", ORIGIN + "/api/accounts/B2?view=detail",
            ORIGIN + "/api/accounts/A1?view=summary")
    result = ledger([a, b], worker("case", records=(
        attempt(a.candidate_id, request_urls=urls),
    )))
    (unit,) = result.units
    assert unit.query_keys == ("view",) and unit.state == "review"
    assert unit.unit_id == coverage_unit_id(
        "bola", ["GET", ORIGIN, "/api/accounts/{object}", ["view"]]
    )
    # A blank value is still a key (parse_qsl keep_blank_values), and a different key list is
    # another unit.
    blank = observed("A1", ROUTE + "?view=")
    other = observed("A1", ROUTE + "?tab=1", tx="tx-other")
    units = ledger([blank, other]).units
    assert sorted(unit.query_keys for unit in units) == [("tab",), ("view",)]


def test_observed_route_is_not_closed_with_guessed_object_ids():
    a = observed("A1")
    guessed = attempt(a.candidate_id, "X8", "X9")
    assert unit_state([a], worker("case", records=(guessed,))) == (
        "unassessed", "verifier_review_unqualified")
    # Paired allow: the requester's side is the observed object.
    assert unit_state([a], worker("case", records=(attempt(a.candidate_id, "Z9", "A1"),))) == (
        CLOSED)
    # A script-only route has no observed object to require (as before).
    script = lead()
    assert unit_state([script], worker("case", records=(
        attempt(script.candidate_id, "X8", "X9"),
    ))) == CLOSED


def test_four_request_chain_needs_a_third_context():
    candidate = lead()
    owner = ROUTE.replace("{object}", "A1")
    four = dict(
        transaction_ids=("owner", "own", "cross", "third"),
        request_urls=(owner, ROUTE.replace("{object}", "B2"), owner, owner),
        evidence_call_ids=("owner", "own", "cross", "third"),
        response_statuses=(200, 200, 200, 403), chain_evaluation="BOLA_CASE_READ_CONFIRMED",
    )
    for refs, expected in (
        ((REF_A, REF_B, REF_B, REF_C), CLOSED),
        ((REF_A, REF_B, REF_B, REF_A), ("unassessed", "verifier_review_unqualified")),
        ((REF_A, REF_B, REF_B, REF_B), ("unassessed", "verifier_review_unqualified")),
    ):
        record = attempt(candidate.candidate_id, context_refs=refs, **four)
        assert unit_state([candidate], worker("case", records=(record,))) == expected


def test_public_resource_alone_does_not_close_a_route_with_another_observed_object():
    a, b = observed("A1"), observed("B2")
    public = dict(
        transaction_ids=("owner", "own", "cross", "third"),
        evidence_call_ids=("owner", "own", "cross", "third"),
        response_statuses=(200, 200, 200, 200), context_refs=(REF_A, REF_B, REF_B, REF_C),
        chain_evaluation="PUBLIC_OR_SHARED_RESOURCE",
    )

    def chain(owner, requester):
        url = ROUTE.replace("{object}", owner)
        return (url, ROUTE.replace("{object}", requester), url, url)

    only_a = attempt(a.candidate_id, request_urls=chain("A1", "B2"), **public)
    result = ledger([a, b], worker("case", records=(only_a,)))
    assert [(u.state, u.reason) for u in result.units] == [("unassessed", "public_resource_only")]
    # The route's one observed object was the public one: nothing else is left to test.
    assert unit_state([a], worker("case", records=(only_a,))) == CLOSED
    # Both observed objects tested as public closes as well.
    both = worker("case2", round_index=2, records=(
        attempt(b.candidate_id, request_urls=chain("B2", "A1"), call="verify2", **public),
    ))
    assert unit_state([a, b], worker("case", records=(only_a,)), both) == CLOSED
    # A script-only route closes on the public attempt (no observed object exists).
    script = lead()
    assert unit_state([script], worker("case", records=(
        attempt(script.candidate_id, request_urls=chain("A1", "B2"), **public),
    ))) == CLOSED


@pytest.mark.parametrize("url", [
    ORIGIN + "/api/users/{object}/accounts/{object}",
    ORIGIN + "/api/search?account={object}",
    ORIGIN + "/api/accounts/{id}/items/{itemId}",
])
def test_route_without_exactly_one_path_slot_stays_unassessed(url):
    candidate = lead(url)
    record = attempt(candidate.candidate_id)
    result = ledger([candidate], worker("case", records=(record,)))
    assert [(u.state, u.reason) for u in result.units] == [
        ("unassessed", "unsupported_route_shape")
    ]
    assert len(result.open_items()) == 1


def test_named_placeholder_folds_into_the_same_unit_as_the_observed_request():
    script = lead(ORIGIN + "/api/accounts/{accountId}")
    (unit,) = ledger([script, observed("A1")]).units
    assert unit.unit_id == UNIT and len(unit.candidate_ids) == 2


def test_post_candidates_are_out_of_scope_rows_and_never_open():
    post = lead(ORIGIN + "/api/accounts/{object}/transfer", "POST")
    result = ledger([post])
    (unit,) = result.units
    assert (unit.state, unit.reason) == ("out_of_scope", "method_out_of_scope")
    assert unit.unit_id == coverage_unit_id("bola", ["POST", post.candidate_id])
    assert result.open_items() == () and result.counts()["out_of_scope"] == 1
    assert result.closed_candidate_ids() == frozenset()


@pytest.mark.parametrize("summary,reason", [
    (None, "not_dispatched"),
    (worker("case", stop_reason=StopReason.MAX_STEPS), "budget"),
    (worker("case", stop_reason=StopReason.MAX_TOOL_CALLS), "budget"),
    (worker("case", tool_activities=(
        ToolActivitySummary("c1", "http_request", ToolStatus.BLOCKED),)), "permission_denied"),
    # A REVIEW the model wrote with report_finding: a finding, but no verifier record.
    (worker("case", findings=(Finding("bola", Verdict.REVIEW, "t", ROUTE, "could not test"),)),
     "worker_incomplete"),
])
def test_untested_route_is_open_whatever_ended_the_worker(summary, reason):
    candidate = lead()
    decisions = (PlannerDecision(1, PlannerAction.CONTINUE, "go", (IntentTask(
        "case", "i", "t", "inst", (), 4, 4, bola_candidate_id=candidate.candidate_id),)),)
    state = ExplorationState(
        "run", decisions=decisions if summary else (),
        summaries=(MAPPED, *([summary] if summary else [])),
        bola_candidates=(candidate,),
    )
    result = bola_units(state, SCOPE)
    assert [(u.state, u.reason) for u in result.units] == [("unassessed", reason)]
    assert result.open_items() == ("bola:" + UNIT,)
    assert ["unassessed_" + reason, 1] in result.counts()["details"]


# --- settlement-time recheck (I-1b-2, I-1b-Final-6) ----------------------------------------------

def _stored(tx, url, ref, status=200):
    return {
        "transaction_id": tx,
        "request": {"method": "GET", "url": url, "auth_context_id": "[masked]",
                    "context_ref": ref},
        "response": {"status": status},
        "execution": {"error": None, "timeout": False},
    }


def _artifact(record, summary, *, transactions=None, finding=None):
    transactions = transactions if transactions is not None else {
        tx: _stored(tx, url, ref, status)
        for tx, url, ref, status in zip(
            record.transaction_ids, record.request_urls, record.context_refs,
            record.response_statuses, strict=True,
        )
    }
    finding = finding or Finding(
        "bola", Verdict.REVIEW, "t", "BOLA case", "r",
        evidence=tuple(EvidenceRef(tx) for tx in record.transaction_ids),
        collection={"chain_evaluation": record.chain_evaluation},
    )
    result = RunResult("w", "task", StopReason.COMPLETED, "done", (finding,), 1, 1, "", "")
    return WorkerExecutionArtifact(
        summary.intent_id, summary.worker_run_id, result, "", "", summary=summary,
        masked_transactions=transactions,
    )


def test_engine_rechecks_every_record_against_the_masked_transactions():
    candidate = lead()
    record = attempt(candidate.candidate_id)
    summary = worker("case", records=(record,))
    state = ExplorationState("run", summaries=(MAPPED, summary), bola_candidates=(candidate,))

    def units(artifact):
        return [u.state for u in bola_units(
            state, SCOPE, artifacts={} if artifact is None else {artifact.worker_run_id: artifact},
        ).units]

    assert units(_artifact(record, summary)) == ["review"]
    # The planner's view (state only) agrees with the engine's when the records are true.
    assert [u.state for u in bola_units(state, SCOPE).units] == ["review"]
    good = _artifact(record, summary).masked_transactions
    # A record whose statuses or context references differ from the captures is no attempt.
    for tx, change in (
        ("cross", {"response": {"status": 200}}),
        ("own", {"request": {**good["own"]["request"], "context_ref": REF_A}}),
        ("owner", {"request": {**good["owner"]["request"], "url": ORIGIN + "/api/x/A1"}}),
        ("cross", {"execution": {"error": "timeout", "timeout": True}}),
    ):
        tampered = {**good, tx: {**good[tx], **change}}
        assert units(_artifact(record, summary, transactions=tampered)) == ["unassessed"]
    assert units(_artifact(record, summary, transactions={})) == ["unassessed"]
    assert units(None) == ["unassessed"]  # no artifact for the worker
    # The finding the record was read from must exist with the same evidence and marker.
    other = Finding("bola", Verdict.REVIEW, "t", "x", "r", evidence=(EvidenceRef("owner"),),
                    collection={"chain_evaluation": record.chain_evaluation})
    assert units(_artifact(record, summary, finding=other)) == ["unassessed"]
    # The operator policy review's fourth reference repeats the first capture (R3-B2-1).
    reviewed = Finding(
        "bola", Verdict.REVIEW, "t", "x", "r",
        evidence=(*(EvidenceRef(tx) for tx in record.transaction_ids),
                  EvidenceRef("owner", note="operator_policy_review_sha256:" + "f" * 64)),
        collection={"chain_evaluation": record.chain_evaluation, "operator_policy_review": {}},
    )
    assert units(_artifact(record, summary, finding=reviewed)) == ["review"]


# --- discovery and account gaps (I-1b-3, I-1b-4, I-1b-Final-1) -----------------------------------

def _gaps(*summaries, candidates=()):
    return bola_units(
        ExplorationState("run", summaries=tuple(summaries), bola_candidates=tuple(candidates)),
        SCOPE,
    ).gaps


def _doc(tx, path, body="shell", relative=False):
    return BolaHtmlDocument(
        tx, ORIGIN + path, hashlib.sha256(body.encode()).hexdigest(), relative,
    )


LOGGED_IN = (LoginResult("1" * 32, True), LoginResult("2" * 32, True))


def test_gaps_are_checked_whether_or_not_the_ledger_has_units():
    assert [gap.unit_id for gap in _gaps()] == ["gap_accounts", "gap_discovery_not_run"]
    # 4.2: only an out-of-scope row (an observed login POST), no inventory.
    post = lead(ORIGIN + "/api/auth/login", "POST")
    result = bola_units(ExplorationState("run", bola_candidates=(post,)), SCOPE)
    assert [unit.state for unit in result.units] == ["out_of_scope"]
    assert "bola:gap_discovery_not_run" in result.open_items()
    # An inventory that examined no successful response is not discovery.
    assert "gap_discovery_not_run" in [
        gap.unit_id for gap in _gaps(worker("map", bola_inventory_examined_ok_count=0))
    ]
    # Paired allow: discovery ran and two accounts logged in.
    assert _gaps(MAPPED) == ()


@pytest.mark.parametrize("results,gap", [
    ((), True),
    ((LoginResult("1" * 32, True),), True),
    ((LoginResult("1" * 32, True), LoginResult("1" * 32, True)), True),    # one account twice
    ((LoginResult("1" * 32, True), LoginResult("2" * 32, False)), True),   # second never in
    ((LoginResult("1" * 32, False), LoginResult("1" * 32, True),
      LoginResult("2" * 32, True)), False),                                  # failure, then success
    ((LoginResult("1" * 32, True), LoginResult("2" * 32, True),
      LoginResult("3" * 32, False)), False),                                 # a third one fails
])
def test_accounts_gap_counts_logged_in_accounts_in_any_order(results, gap):
    summaries = (
        worker("first", bola_inventory_examined_ok_count=1, login_results=results[:1]),
        worker("second", round_index=2, login_results=results[1:]),
    )
    assert ("gap_accounts" in [g.unit_id for g in _gaps(*summaries)]) is gap


def test_one_valid_attempt_makes_the_accounts_gap_moot():
    candidate = lead()
    discovered = worker("map", bola_inventory_examined_ok_count=1)
    assert [g.unit_id for g in _gaps(discovered, candidates=[candidate])] == ["gap_accounts"]
    tested = worker("case", round_index=2, records=(attempt(candidate.candidate_id),))
    assert _gaps(discovered, tested, candidates=[candidate]) == ()


def test_javascript_and_inventory_blockers_count_without_a_keyword_in_the_objective():
    # 4.2: the legacy gate needs "BOLA" in the objective; the declaration is the condition.
    summary = worker(
        "map", bola_inventory_examined_ok_count=1, login_results=LOGGED_IN,
        observed_js_captures=(BolaJsCapture("bundle", ORIGIN + "/app.js"),),
        bola_inventory_partial_count=1, bola_candidate_omitted_count=3,
    )
    gaps = _gaps(summary)
    assert sorted(gap.reason for gap in gaps) == [
        "candidate_limit", "inventory_js", "inventory_partial",
    ]
    assert all(gap.unit_id.startswith("gap_inventory_") for gap in gaps)
    blocked = replace(summary, bola_inventory_secret_blocked=True)
    assert "inventory_secret_blocked" in [gap.reason for gap in _gaps(blocked)]
    done = replace(
        summary, completed_js_inventories=("bundle",), bola_inventory_partial_count=0,
        bola_candidate_omitted_count=0,
    )
    assert _gaps(done) == ()


def test_html_document_nobody_inventoried_is_a_gap_per_document():
    page = worker("page", observed_html_documents=(_doc("home", "/"),))
    json_only = worker("json", round_index=2, bola_inventory_examined_ok_count=1,
                       login_results=LOGGED_IN)
    (gap,) = _gaps(page, json_only)
    assert (gap.reason, gap.url) == ("inventory_html", ORIGIN + "/")
    # R3-B1-2 narrowed: inventorying another, script-less page does not discharge this one.
    other = replace(json_only, inventoried_html_documents=(_doc("about", "/about", "other"),))
    assert [g.url for g in _gaps(page, other)] == [ORIGIN + "/"]
    # A later worker fetches the same document again and inventories it.
    again = replace(json_only, inventoried_html_documents=(_doc("home2", "/"),))
    assert _gaps(page, again) == ()


def test_same_bytes_under_another_path_count_as_inventoried_unless_references_are_relative():
    # I-1b-Final-1: an SPA serves one index.html for /, /login and /dashboard.
    inventoried = worker(
        "map", bola_inventory_examined_ok_count=1, login_results=LOGGED_IN,
        observed_html_documents=(_doc("home", "/"),),
        inventoried_html_documents=(_doc("home", "/"),),
    )
    later = worker("login", round_index=2, observed_html_documents=(
        _doc("l", "/login"), _doc("d", "/app/dashboard"),
    ))
    assert _gaps(inventoried, later) == ()
    # Another body under another path is a different document.
    assert [g.url for g in _gaps(inventoried, worker(
        "x", round_index=2, observed_html_documents=(_doc("p", "/admin/portal.html", "portal"),),
    ))] == [ORIGIN + "/admin/portal.html"]
    # Relative references resolve against the document's own directory.
    relative = replace(inventoried, observed_html_documents=(_doc("home", "/a/index", "s", True),),
                       inventoried_html_documents=(_doc("home", "/a/index", "s", True),))
    same_dir = worker("y", round_index=2, observed_html_documents=(
        _doc("p", "/a/other", "s", True),))
    other_dir = worker("z", round_index=2, observed_html_documents=(
        _doc("p", "/b/other", "s", True),))
    assert _gaps(relative, same_dir) == ()
    assert [g.url for g in _gaps(relative, other_dir)] == [ORIGIN + "/b/other"]
    # The same bytes at another origin are not the inventoried document.
    foreign = BolaHtmlDocument("f", "https://other.example/", _doc("home", "/").body_sha256)
    assert len(_gaps(inventoried, worker("f", round_index=2,
                                         observed_html_documents=(foreign,)))) == 1


def test_requests_of_a_valid_case_chain_are_not_html_documents_to_inventory():
    # I-1b-Final-1: a digest-mode case reads HTML objects; the proof worker has no inventory.
    candidate = lead(ORIGIN + "/invoices/{object}")
    route = ORIGIN + "/invoices/{object}"
    record = attempt(candidate.candidate_id, "101", "102", route=route,
                     chain_evaluation="BOLA_CASE_FILE_READ_CONFIRMED",
                     response_statuses=(200, 200, 200))
    documents = (_doc("owner", "/invoices/101", "one"), _doc("own", "/invoices/102", "two"),
                 _doc("cross", "/invoices/101", "one"))
    proof = worker("case", round_index=2, records=(record,), observed_html_documents=documents)
    assert _gaps(MAPPED, proof, candidates=[candidate]) == ()
    # The same captures without a valid attempt are ordinary uninspected documents.
    invalid = worker(
        "case", round_index=2, records=(replace(record, context_refs=(REF_A, REF_A, REF_A)),),
        observed_html_documents=documents,
    )
    assert sorted(g.url for g in _gaps(MAPPED, invalid, candidates=[candidate])) == [
        ORIGIN + "/invoices/101", ORIGIN + "/invoices/102",
    ]


def test_html_documents_past_the_record_limit_are_a_gap():
    summary = replace(MAPPED, observed_html_omitted_count=2)
    assert [gap.unit_id for gap in _gaps(summary)] == ["gap_inventory_html_overflow"]
    assert [gap.unit_id for gap in _gaps(replace(MAPPED, inventoried_html_omitted_count=1))] == [
        "gap_inventory_html_overflow"
    ]


def test_ledger_rows_satisfy_the_stage_1a_receipt_contract(tmp_path):
    # I-1b-Final-4: gap IDs match the receipt's ID grammar and no unit ID repeats, even when
    # several workers hit the same kind of gap. A malformed ledger would be dropped on intake.
    route_a, route_b = lead(), lead(ORIGIN + "/home/x/{object}?sid=1")
    summaries = [
        worker(f"w{index}", round_index=index,
               observed_js_captures=(BolaJsCapture("bundle", ORIGIN + "/private/app.js"),),
               observed_html_documents=(_doc("home", "/home/"),),
               observed_html_omitted_count=1, bola_inventory_partial_count=1,
               bola_candidate_omitted_count=1)
        for index in (1, 2, 3)
    ]
    result = bola_units(
        ExplorationState("run", summaries=tuple(summaries), bola_candidates=(
            route_a, route_b, lead(ORIGIN + "/api/pay/{object}", "POST"),
            lead(ORIGIN + "/api/a/{object}/b/{object}"),
        )),
        SCOPE,
    )
    rows = result.rows()
    assert len({row[0] for row in rows}) == len(rows) == len(result.units) + len(result.gaps)
    assert coverage_ledger_status(RULE, rows) == "open"
    assert {row[1] for row in rows} == {"unassessed", "out_of_scope", "gap"}
    # No URL, path or parameter reaches the receipt: the public-output filter would rewrite it.
    text = json.dumps(rows)
    assert "/home/" not in text and "sid" not in text and "private" not in text
    assert sanitize_output(rows) == [list(row) for row in rows] or sanitize_output(rows) == rows
    # The counts are the fixed public shape the settlement accepts.
    store = settlement.SettlementStore(tmp_path / "run.sqlite3")
    store.start("run", Criteria((RULE,)))
    store.collect_outputs("run", Criteria((RULE,)), {}, (),
                          coverage={BOLA_ARTIFACT: (scope_hash(DECLARED), rows)})
    decision = store.settle(
        "run", "completed", "planner_completed", planner_outcome="achieved",
        coverage_unfinished=list(result.open_items()), coverage_counts={"bola": result.counts()},
    )
    assert decision["assessment"] == "incomplete"
    assert decision["unfinished"] == sorted(result.open_items())
    assert decision["coverage"]["bola"]["gaps"] == len(result.gaps)


@pytest.mark.parametrize("build", [
    lambda: ledger([]),
    lambda: ledger([lead()]),
    lambda: ledger([lead()], worker("case", records=(attempt(lead().candidate_id),))),
    lambda: bola_units(ExplorationState("run", bola_candidates=(lead(),)), SCOPE),
])
def test_receipt_is_closed_exactly_when_the_gate_has_no_bola_entry(build):
    # Design 3.7: both are read from one ledger.
    result = build()
    closed = coverage_ledger_status(RULE, result.rows()) == "closed"
    assert closed == (result.open_items() == ())
    assert all(item.startswith("bola:") for item in result.open_items())


# --- declaration helper and A-N1 (I-1b-Final-2) --------------------------------------------------

def test_declaration_is_read_through_one_helper():
    assert bola_scope(DECLARED) == SCOPE
    assert bola_scope(UNDECLARED) is None and bola_scope(ObjectiveSpec(NEUTRAL)) is None
    assert planner_ledger(UNDECLARED, ExplorationState("run")) is None
    assert "scope:" + scope_hash(DECLARED) == ATTEMPT
    # Another check's ledger rule would not make a run a BOLA coverage run.
    other = SimpleNamespace(
        criteria=SimpleNamespace(rules=(SimpleNamespace(
            producer="coverage_ledger", artifact="coverage_xss"),)),
        metadata={"coverage_scope": '{"xss":{}}'},
    )
    assert bola_scope(other) is None


def test_scope_metadata_without_a_ledger_rule_is_refused():
    with pytest.raises(ValueError, match="requires a coverage_ledger criterion"):
        ObjectiveSpec(NEUTRAL, metadata={"coverage_scope": SCOPE_TEXT})
    with pytest.raises(ValueError, match="requires a coverage_ledger criterion"):
        ObjectiveSpec(NEUTRAL, criteria=Criteria((Rule("table", "csv", columns=("n",)),)),
                      metadata={"coverage_scope": "not-even-json"})
    with pytest.raises(ValueError, match="require coverage_scope metadata"):
        ObjectiveSpec(NEUTRAL, criteria=Criteria((RULE,)))
    assert ObjectiveSpec(NEUTRAL, metadata={"experiment": "x"}).criteria.rules == ()


# --- the planner reads the same ledger (I-1b-6, I-1b-Final-3) ------------------------------------

def _selected(candidate, *tools):
    return PlannerDecision(1, PlannerAction.CONTINUE, "go", (IntentTask(
        "case", "i", "t", "inst", tuple(tools), 8, 8, bola_candidate_id=candidate.candidate_id,
        profile_id="bola_idor"),))


def _two_account_state(record_changes=None, **changes):
    a, b = observed("A1"), observed("B2")
    record = attempt(a.candidate_id, **(record_changes or {}))
    case = worker("case", round_index=2, records=(record,), tool_activities=(
        ToolActivitySummary("owner", "http_request", ToolStatus.OK,
                            ROUTE.replace("{object}", "A1")),))
    return a, b, ExplorationState(
        "run", round_index=2,
        decisions=(_selected(a, "http_request", "bola_verify_case"),),
        summaries=(MAPPED, case), bola_candidates=(a, b), **changes,
    )


ONE_ACCOUNT = {"context_refs": (REF_A, REF_A, REF_A)}


def _complete(summary="all routes assessed"):
    return ModelResponse(Message("assistant", json.dumps({
        "action": "complete", "summary": summary, "intents": [],
        "proposed_outcome": "achieved",
    })), FinishReason.STOP)


def _planner(responses=3):
    registry = SimpleNamespace(list_receipts=lambda *_args: ())
    return Planner(
        ScriptedClient([_complete() for _ in range(responses)]), ToolRegistry(),
        bola_routes=BANK_ROUTES, bola_list_registry=registry,
    )


def test_second_account_candidate_of_a_closed_route_does_not_block_completion():
    # R3-B2-3: the candidate-level rule sees cand_B2 as an unselected account read, rejects the
    # completion three times and then rewrites the planner's outcome to incomplete.
    _a, b, state = _two_account_state()
    decision = _planner(1).decide(DECLARED, state)
    assert (decision.action, decision.proposed_outcome) == (PlannerAction.COMPLETE, "achieved")
    assert decision.summary == "all routes assessed"
    # Paired deny, same declared run: the unit is open (one account sent all three requests),
    # so the planner refuses to end as it did before.
    _a, b, open_state = _two_account_state(ONE_ACCOUNT)
    decision = _planner().decide(DECLARED, open_state)
    assert decision.proposed_outcome == "incomplete"
    assert "planner_case_rejected" in decision.summary
    # A run without the declaration keeps the candidate-level rule for the same closed state.
    decision = _planner().decide(UNDECLARED, state)
    assert decision.proposed_outcome == "incomplete"
    assert b.candidate_id in decision.summary


def test_planner_payload_queue_and_ledger_name_the_same_open_units():
    a, b, closed = _two_account_state()
    _a, _b, opened = _two_account_state(ONE_ACCOUNT)
    extra = lead(ORIGIN + "/api/cards/{object}")
    for state, open_routes in (
        (replace(closed, bola_candidates=(a, b, extra)), {"/api/cards/{object}"}),
        (replace(opened, bola_candidates=(a, b, extra)),
         {"/api/accounts/{object}", "/api/cards/{object}"}),
    ):
        result = planner_ledger(DECLARED, state)
        assert {unit.path for unit in result.open_units()} == open_routes
        payload = _payload(DECLARED, state)
        status = payload["coverage_status"]
        assert {unit["url"] for unit in status["open_units"]} == {
            ORIGIN + path for path in open_routes
        }
        assert {unit["unit_id"] for unit in status["open_units"]} == {
            unit.unit_id for unit in result.open_units()
        }
        by_id = {item["candidate_id"]: item for item in payload["bola_candidates"]}
        closed_ids = result.closed_candidate_ids()
        for candidate in (a, b, extra):
            shown = by_id[candidate.candidate_id]
            is_closed = candidate.candidate_id in closed_ids
            # Status and evidence stage agree with the ledger, never with each other only.
            assert (shown["status"] == "attempted") is is_closed
            assert (shown["evidence_stage"] == "verifier_recorded") is is_closed
            assert shown["status"] in {"attempted", "unassessed"}
        queued = {c.candidate_id for c in distinct_bola_candidates(
            state, limit=10, ledger=result)}
        assert not queued & closed_ids
        assert {item["candidate_id"] for item in payload["bola_distinct_route_queue"]} <= (
            {a.candidate_id, b.candidate_id} - closed_ids
        )


def test_unqualified_attempt_is_not_hidden_as_attempted_in_a_declared_run():
    a, _b, state = _two_account_state(ONE_ACCOUNT)
    declared = {i["candidate_id"]: i for i in _payload(DECLARED, state)["bola_candidates"]}
    legacy = {i["candidate_id"]: i for i in _payload(UNDECLARED, state)["bola_candidates"]}
    # The legacy view calls the one-account case attempted and stops assigning the route.
    assert legacy[a.candidate_id]["status"] == "attempted"
    assert legacy[a.candidate_id]["evidence_stage"] == "verifier_recorded"
    assert declared[a.candidate_id]["status"] == "unassessed"
    assert declared[a.candidate_id]["evidence_stage"] == "normal_request_captured"
    budgets = (5, 40, 40, 3)
    assert _unfinished_selected_get(state, budgets) is None
    ledger_now = planner_ledger(DECLARED, state)
    assert _unfinished_selected_get(state, budgets, None, ledger_now) == a
    # Bounded: two completed case rounds end the continuation.
    twice = replace(state, decisions=(*state.decisions, replace(
        state.decisions[0], intents=(replace(state.decisions[0].intents[0], id="case2"),))),
        summaries=(*state.summaries, worker("case2", round_index=3)))
    assert _unfinished_selected_get(twice, budgets, None, planner_ledger(DECLARED, twice)) is None
    # A closed unit ends it as well.
    _a, _b, closed = _two_account_state()
    assert _unfinished_selected_get(
        closed, budgets, None, planner_ledger(DECLARED, closed)) is None


def test_post_candidates_read_out_of_scope_and_gaps_reach_the_planner():
    post = lead(ORIGIN + "/api/accounts/{object}/transfer", "POST")
    page = worker("page", observed_html_documents=(_doc("home", "/admin/portal.html"),))
    state = ExplorationState("run", summaries=(page,), bola_candidates=(post,))
    payload = _payload(DECLARED, state)
    assert payload["bola_candidates"][0]["status"] == "out_of_scope"
    status = payload["coverage_status"]
    assert status["out_of_scope_count"] == 1 and status["open_units"] == []
    # I-1b-Final-1: the planner sees which URL the HTML gap is about.
    assert ORIGIN + "/admin/portal.html" in [gap["url"] for gap in status["gaps"]]
    assert {gap["reason"] for gap in status["gaps"]} == {
        "accounts", "discovery_not_run", "inventory_html",
    }
    guidance = payload["bola_coverage_guidance"]
    assert guidance == load_prompt("planner/bola_coverage_guidance.md")
    for sentence in (
        "The engine computes the result from its coverage ledger",
        "A permission denial, a route mismatch, a budget stop",
        "only after both accounts sent all three requests",
        "must call api_inventory before it ends",
    ):
        assert sentence in guidance


def test_undeclared_planner_input_carries_none_of_the_ledger():
    _a, _b, state = _two_account_state(findings=(Finding(
        "bola", Verdict.REVIEW, "t", "x", "r",
        collection={"chain_evaluation": "BOLA_CASE_READ_CONFIRMED"},
    ), Finding(
        "bola", Verdict.REVIEW, "t", "x", "r",
        collection={"chain_evaluation": "CONFLICTING", "operator_policy_review": {"a": 1}},
    )))
    state = replace(state, summaries=(
        replace(state.summaries[0], observed_html_documents=(_doc("home", "/"),)),
        *state.summaries[1:],
    ))
    payload = _payload(UNDECLARED, state)
    text = json.dumps(payload)
    for word in ("coverage_status", "bola_coverage_guidance", "chain_evaluation",
                 "context_refs", "response_statuses", "evidence_call_ids", "login_results",
                 "observed_html_documents", "inventoried_html", "examined_ok"):
        assert word not in text
    # The read record keeps exactly the four fields it had.
    record = payload["prior_summaries"][1]["bola_read_verifications"][0]
    assert set(record) == {"call_id", "transaction_ids", "request_urls", "case_id"}
    assert [finding["collection"] for finding in payload["findings"]] == [
        None, {"operator_policy_review": {"a": 1}},
    ]
    # messages[0] is one string for declared and undeclared runs alike.
    assert _messages(UNDECLARED, state)[0].content == _messages(DECLARED, state)[0].content
    assert _messages(DECLARED, ExplorationState("r1"))[0].content == (
        _messages(DECLARED, state)[0].content
    )


def test_compaction_pins_the_candidate_of_every_open_unit():
    payload = {"coverage_status": {"open_units": [
        {"unit_id": "bola_" + "0" * 16, "candidate_id": "bola_keepme"}, {"unit_id": "x"},
    ]}}
    assert "bola_keepme" in _pinned_references(payload)
    assert _pinned_references({}) == set()


def test_new_record_fields_pass_the_public_output_filter_unmasked():
    # R3-B2-2: a field named after auth, credentials or tokens would be blanked in the report.
    summary = worker(
        "case", records=(attempt("bola_" + "1" * 16),),
        login_results=(LoginResult("9" * 32, True),),
        observed_html_documents=(_doc("home", "/"),),
    )
    public = to_jsonable(summary)
    filtered = sanitize_output(public)
    for key in ("login_results", "observed_html_documents", "bola_read_verifications",
                "bola_inventory_examined_ok_count"):
        assert filtered[key] == public[key]
    names = {"login_results", "account_ref", "ok", "context_refs", "response_statuses",
             "evidence_call_ids", "chain_evaluation", "observed_html_documents",
             "body_sha256", "relative_references"}
    assert not any(is_sensitive_name(name) for name in names)


def test_login_account_is_normalized_and_counted_only_inside_the_target():
    # I-1b-Final-5: a credential reference and a direct user_id name one account, and a login
    # at an origin outside the run's scope is no account of the target.
    from base_harness.app import _LoopIntentWorker
    from base_harness.config import CredentialReference, PolicyConfig

    worker_config = SimpleNamespace(
        _candidate_policy=PolicyConfig(allowed_hosts=("bank.example",)),
        _config=SimpleNamespace(
            login_credentials={"test1": CredentialReference("test1", "alice", "pw")}
        ),
    )

    def ref(**arguments):
        return _LoopIntentWorker._login_account_ref(worker_config, arguments)

    direct = ref(url=ORIGIN + "/api/auth/login", user_id="alice")
    assert direct is not None and len(direct) == 32 and "alice" not in direct
    assert ref(url=ORIGIN + ":443/api/auth/login?next=1", credential_id="test1") == direct
    assert ref(url=ORIGIN + "/api/auth/login", user_id="bob") not in (None, direct)
    assert ref(url="https://other.example/api/auth/login", user_id="alice") is None
    assert ref(url=ORIGIN + "/api/auth/login", credential_id="unknown") is None
    assert ref(url=ORIGIN + "/api/auth/login") is None
    assert ref(user_id="alice") is None


# --- the declaration field (I-1b-7) --------------------------------------------------------------

BASE = {
    "schema_version": "experiment-1", "name": "job", "objective": "Inspect {base_url}",
    "target": {"base_url": "http://127.0.0.1:8080/", "allowed_hosts": ["127.0.0.1:8080"]},
}
CHECKS = {"bola": {"methods": ["GET"]}}


def _load(tmp_path, **extra):
    path = tmp_path / "e.json"
    path.write_text(json.dumps({**BASE, **extra}), encoding="utf-8")
    return load_experiment(path)


def test_declared_experiment_gets_one_bound_rule_and_the_pinned_scope(tmp_path):
    cfg = _load(tmp_path, coverage_checks=CHECKS)
    assert cfg.coverage_checks == CHECKS and cfg.criteria.rules == ()
    applied = apply_coverage_checks(cfg)
    assert applied.criteria.rules == (RULE,)
    assert coverage_metadata(applied) == {"coverage_scope": SCOPE_TEXT}
    assert apply_coverage_checks(applied).criteria.rules == (RULE,)  # idempotent
    final, auto = apply_auto_criteria(applied)
    assert auto is False and auto_criteria_approval(final, auto) == COVERAGE_CHECKS_APPROVAL
    assert COVERAGE_CHECKS_APPROVAL == "auto_proposed:coverage-ledger-v1"
    spec = ObjectiveSpec("x", criteria=final.criteria, metadata=coverage_metadata(final))
    assert bola_scope(spec) == SCOPE
    assert applied.to_dict()["coverage_checks"] == CHECKS
    # Other criteria may stand beside it.
    table = {"rules": [{"artifact": "table", "kind": "csv", "columns": ["name"]}]}
    both = apply_coverage_checks(_load(tmp_path, coverage_checks=CHECKS, criteria=table))
    assert sorted(rule.producer for rule in both.criteria.rules) == [
        "coverage_ledger", "receipt",
    ]
    # An undeclared experiment is untouched.
    plain = _load(tmp_path)
    assert plain.coverage_checks is None and apply_coverage_checks(plain) is plain
    assert coverage_metadata(plain) == {} and "coverage_checks" not in plain.to_dict()
    assert auto_criteria_approval(*apply_auto_criteria(plain)) == ""


@pytest.mark.parametrize("extra,path", [
    ({"coverage_checks": {"bola": {"methods": []}}}, "coverage_checks.bola.methods"),
    ({"coverage_checks": {"bola": {"methods": ["DELETE"]}}}, "coverage_checks.bola.methods"),
    ({"coverage_checks": {"bola": {"methods": ["GET", "POST"]}}}, "coverage_checks.bola.methods"),
    ({"coverage_checks": {"bola": {"methods": ["get"]}}}, "coverage_checks.bola.methods"),
    ({"coverage_checks": {"bola": {"methods": "GET"}}}, "coverage_checks.bola.methods"),
    ({"coverage_checks": {"bola": {}}}, "coverage_checks.bola"),
    ({"coverage_checks": {"bola": {"methods": ["GET"], "paths": ["/api"]}}},
     "coverage_checks.bola"),
    ({"coverage_checks": {"bola": ["GET"]}}, "coverage_checks.bola"),
    ({"coverage_checks": {"xss": {}}}, "not supported yet"),
    ({"coverage_checks": {"bola": {"methods": ["GET"]}, "ssrf": {}}}, "not supported yet"),
    ({"coverage_checks": {}}, "nonempty object"),
    ({"coverage_checks": ["bola"]}, "nonempty object"),
    ({"coverage_checks": CHECKS, "auto_criteria": True}, "auto_criteria"),
    ({"coverage_checks": CHECKS, "criteria": {"rules": [
        {"artifact": "coverage_bola", "kind": "csv", "columns": ["unit_id"]}]}},
     "same coverage artifact"),
])
def test_invalid_declaration_is_a_configuration_error(tmp_path, extra, path):
    with pytest.raises(ConfigError, match=path):
        _load(tmp_path, **extra)
    assert _load(tmp_path, coverage_checks=CHECKS).coverage_checks == CHECKS


def test_declaration_with_sqlmap_is_a_configuration_error(tmp_path):
    # A sqlmap scan leaves every later inventory partial; the ledger could never close.
    sqlmap = tmp_path / "sqlmap.py"
    sqlmap.write_text("", encoding="utf-8")
    private = {"sqlmap_sqli_scan": {
        "executable": str(sqlmap), "approval_url": "http://127.0.0.1:8080/item",
        "methods": ["GET"],
    }}
    with pytest.raises(ConfigError, match="sqlmap_sqli_scan"):
        _load(tmp_path, coverage_checks=CHECKS, private_tools=private)
    assert _load(tmp_path, private_tools=private).private_sqlmap is not None


def test_ui_job_declares_coverage_and_refuses_what_the_file_refuses(tmp_path):
    experiments, providers = tmp_path / "experiments", tmp_path / "providers"
    providers.mkdir()
    payload = {key: BASE[key] for key in ("name", "objective", "target")}
    save_job(experiments, providers, "job", {**payload, "coverage_checks": CHECKS},
             create_only=True)
    cfg = load_experiment(experiments / "job.json")
    assert cfg.coverage_checks == CHECKS
    assert public_job_summary("job", cfg, providers_dir=providers)["coverage_checks"] == CHECKS
    save_job(experiments, providers, "plain", payload, create_only=True)
    assert load_experiment(experiments / "plain.json").coverage_checks is None
    for extra in (
        {"coverage_checks": {"bola": {"methods": []}}},
        {"coverage_checks": {"bola": {"methods": ["POST"]}}},
        {"coverage_checks": {"xss": {}}},
        {"coverage_checks": CHECKS, "auto_criteria": True},
    ):
        with pytest.raises(UiJobApiError) as exc:
            save_job(experiments, providers, "bad", {**payload, **extra}, create_only=True)
        assert exc.value.status == 400
        assert not (experiments / "bad.json").exists()


# ---------------------------------------------- A-N1: repeated HTML captures count once
# Review "커버리지 1b 구현과 정정 방어선 검토 (carbon)" A-N1: _html_documents appended a repeated
# (url, body, relative-reference) capture, so one page fetched 55 times passed the 50-record limit
# and pushed a second, distinct page into gap_inventory_html_overflow.


def _html_capture(tx, path, text):
    return _record(tx, "", "A", text=text, content_type="text/html", path=path)


def test_repeated_html_captures_count_once_toward_the_record_limit():
    from base_harness.app import _HTML_DOCUMENT_LIMIT, _html_documents

    shell = "<html><script src='/app.js'></script></html>"
    records = {f"p{i}": _html_capture(f"p{i}", f"/?page={i}", shell) for i in range(55)}
    records["other"] = _html_capture("other", "/other", "<html>other</html>")
    documents, omitted = _html_documents(tuple(records), records, None)
    assert [(d.transaction_id, d.url) for d in documents] == [
        ("p0", ORIGIN + "/"), ("other", ORIGIN + "/other"),
    ]
    assert omitted == 0
    # Paired case: the limit still holds for distinct documents and reports the overflow.
    distinct = {
        f"d{i}": _html_capture(f"d{i}", f"/page{i}", f"<html>{i}</html>")
        for i in range(_HTML_DOCUMENT_LIMIT + 1)
    }
    documents, omitted = _html_documents(tuple(distinct), distinct, None)
    assert (len(documents), omitted) == (_HTML_DOCUMENT_LIMIT, 1)
    assert documents[-1].transaction_id == f"d{_HTML_DOCUMENT_LIMIT - 1}"


def test_a_verifier_capture_does_not_absorb_an_ordinary_capture_of_the_same_document():
    # Settlement exempts a verifier capture by transaction ID, and only when its attempt is
    # valid; the ordinary capture of the same page must stay so its gap is not hidden.
    from base_harness.app import _html_documents

    shell = "<html>shell</html>"
    records = {tx: _html_capture(tx, "/invoices/101", shell) for tx in ("proof", "seen", "again")}
    documents, omitted = _html_documents(
        tuple(records), records, None, frozenset({"proof"}),
    )
    assert [d.transaction_id for d in documents] == ["proof", "seen"]
    assert omitted == 0
    summary = worker("case", round_index=2, observed_html_documents=documents)
    assert [g.url for g in _gaps(MAPPED, summary) if g.url] == [ORIGIN + "/invoices/101"]



def test_inventory_of_one_capture_closes_byte_identical_captures_of_other_workers():
    # The settled ledger (coverage_unfinished) and the planner read these gaps: one bundle
    # fetched by several workers and inventoried once must leave no inventory_js gap.
    body = hashlib.sha256(b"bundle bytes").hexdigest()

    def fetch(intent_id, round_index, digest=body, url=ORIGIN + "/assets/app.js", done=False):
        return worker(
            intent_id, round_index=round_index, bola_inventory_examined_ok_count=1,
            login_results=LOGGED_IN,
            observed_js_captures=(BolaJsCapture("bundle", url, digest),),
            completed_js_inventories=("bundle",) if done else (),
        )

    siblings = [fetch(f"fetch{index}", index) for index in range(1, 5)]
    assert [g.reason for g in _gaps(*siblings, fetch("inv", 5))] == ["inventory_js"] * 5
    assert _gaps(*siblings, fetch("inv", 5, done=True)) == ()
    # Paired: other bytes at the URL, or the bytes at another URL, still need an inventory.
    changed = fetch("changed", 6, digest=hashlib.sha256(b"rebuilt").hexdigest())
    moved = fetch("moved", 7, url=ORIGIN + "/assets/other.js")
    assert sorted(g.url for g in _gaps(*siblings, fetch("inv", 5, done=True), changed, moved)) == [
        ORIGIN + "/assets/app.js", ORIGIN + "/assets/other.js",
    ]
