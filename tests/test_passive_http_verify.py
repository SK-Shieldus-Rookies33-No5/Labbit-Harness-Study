"""Coverage Unlock Slice 1 (ENH-10): `passive_http_verify`, one host-sent read graded by the host.

Contracts protected (docs/engineering/coverage-unlock-rfc.md sections 4.1-4.4), each with the
user-visible consequence of breaking it:

- Check catalog (section 4.2): every check string decides FAIL / PASS / REVIEW with the exact
  reason code of the table. A wrong FAIL publishes a false `specialist_verifier` defect; a
  wrong PASS closes a real one.
- B4 traps (section 4.4 item 2): substring PIN hits, run-written content and cookie-clearing
  headers never FAIL; each trap is paired with the FAIL it must not hide.
- M2 / S1: a matched declared password or PIN is in the run secret index before anything is
  written or returned, and never appears raw in the tool output, the finding or the artifacts.
- Gate parity (item 6): the one read is refused exactly where the worker's own `http_request`
  GET would be (scope, missing grant), with nothing sent; paired allowed calls.
- Attestation (item 4): a FAIL/PASS of the trusted spec becomes `specialist_verifier` under
  both `admit` and `review_only`; the same tool untrusted earns nothing.

Expected values come from the RFC tables and fixed fixtures below, not from the implementation.
HTTP stays inside httpx.MockTransport; the stores, executor, guard and loop are real.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
import shutil
import sqlite3
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest

import tests.test_auth_ensure as ensure_module
from base_harness.auth_contract import AuthContextError
from base_harness.config import Approval, LoopLimits
from base_harness.contracts import ContractRule, ContractSample, _passive_grade
from base_harness.engine.run_state import _RunAccumulator
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.supersession import links_for_records
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.common.auth_handoff import XSS_GET_SCOPE_BLOCK
from base_harness.tools.builtin.passive import PassiveReason
from base_harness.tools.builtin.passive import verify as verify_module
from base_harness.tools.builtin.passive.checks import (
    TRACE_INPUT_MARKERS,
    TRACE_PATTERN,
    RunInputs,
    grade,
)
from base_harness.tools.builtin.passive.verify import (
    ACCOUNT_CONTEXT_INVALID,
    ARGUMENTS_INVALID,
    MANIFEST_SCHEMA,
    SOURCE_NOT_A_READ,
    SOURCE_UNKNOWN,
    URL_INVALID,
)
from base_harness.traffic.store import TrafficStore
from base_harness.types import (
    FindingAssessment,
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolContext,
    ToolStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
    WorkerExecutionArtifact,
)
from base_harness.verdict_tiers import (
    VERIFIER_ATTESTED,
    VERIFIER_OUTCOME_UNATTESTED,
    families_of,
    owned_http_anchor,
    policy_from_requirements,
)
from base_harness.worker_profiles import (
    PASSIVE_HTTP_CHECKS,
    PASSIVE_HTTP_VERIFY_TOOL,
    VerifierRequirements,
)
from tests.test_auth_ensure import ORIGIN, RUN, Kit

R = PassiveReason
TOOL = PASSIVE_HTTP_VERIFY_TOOL
WORKER = "passive-worker"
WRITER = "writer-worker"
PAGE = ORIGIN + "/page"
PIN = "4761"
PASSWORD = "Synth-Pass-7731"
CONTEXT = "operator-ctx"
OPERATOR_TOKEN = "OPERATOR-TOKEN-2c9d"
PY_TRACE = 'Traceback (most recent call last):\n  File "/srv/app/views.py", line 42, in handler'
JAVA_TRACE = "at com.bank.web.Api.handle(Api.java:88)"
BCRYPT = "$2b$12$" + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0"
PROBE = "https://pv-0123456789ab.invalid"
DATE = "Wed, 09 Dec 2026 10:00:00 GMT"


# --------------------------------------------------------------------------- record fixtures


def _headers(pairs: Any) -> list[dict[str, str]]:
    items = pairs.items() if isinstance(pairs, dict) else pairs
    return [{"name": name, "value": value} for name, value in items]


def record(
    status: int | None = 200, headers: Any = (), body: str = "", *, url: str = PAGE,
    truncated: bool = False, request_headers: Any = (), error: str | None = None,
) -> dict[str, Any]:
    """A raw stored GET as `send_recorded` writes it (common/http.py)."""
    return {
        "transaction_id": "t-1",
        "run_id": WORKER,
        "request": {
            "method": "GET", "url": url, "headers": _headers(request_headers),
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": None if status is None else {
            "status": status,
            "headers": _headers(headers),
            "body": {"state": "captured", "text": body, "truncated": truncated},
        },
        "execution": {"error": error, "timeout": False, "redirects": []},
    }


HTML = {"Content-Type": "text/html; charset=utf-8"}
JSON = {"Content-Type": "application/json"}


def outcome(check: str, rec: dict[str, Any], **options: Any) -> tuple[Verdict, str]:
    graded = grade(check, rec, url=rec["request"]["url"], **options)
    return graded.verdict, graded.reason.value


# --------------------------------------------------------------------------- header rows


@pytest.mark.parametrize(("rec", "expected"), [
    (record(200), (Verdict.FAIL, R.HSTS_MISSING)),
    (record(302), (Verdict.FAIL, R.HSTS_MISSING)),
    (record(200, {"Strict-Transport-Security": "max-age=0"}), (Verdict.FAIL, R.HSTS_MAX_AGE_ZERO)),
    (record(200, {"Strict-Transport-Security": "max-age=31536000; includeSubDomains"}),
     (Verdict.PASS, R.HSTS_PRESENT)),
    (record(200, [("Strict-Transport-Security", "max-age=1"),
                  ("Strict-Transport-Security", "max-age=2")]),
     (Verdict.REVIEW, R.DUPLICATE_HEADER)),
    (record(200, url="http://bank.test/page"), (Verdict.REVIEW, R.NOT_APPLICABLE)),
    (record(404), (Verdict.REVIEW, R.STATUS_NOT_APPLICABLE)),
    (record(200, {"Strict-Transport-Security": "[masked]"}), (Verdict.REVIEW, R.MASKED_VALUE)),
    (record(200, {"Strict-Transport-Security": "includeSubDomains"}),
     (Verdict.REVIEW, R.RESPONSE_UNCLASSIFIED)),
    (record(None, error="ConnectError"), (Verdict.REVIEW, R.RESPONSE_UNCLASSIFIED)),
])
def test_missing_hsts(rec, expected):
    assert outcome("missing_hsts", rec) == expected


@pytest.mark.parametrize(("rec", "expected"), [
    (record(200, HTML, "<html><body>hi</body></html>"), (Verdict.FAIL, R.CSP_MISSING)),
    (record(200, {**HTML, "Content-Security-Policy": "default-src 'self'"}, "<html></html>"),
     (Verdict.PASS, R.CSP_ENFORCED)),
    (record(200, {**HTML, "Content-Security-Policy-Report-Only": "default-src 'self'"},
            "<html></html>"), (Verdict.REVIEW, R.CSP_REPORT_ONLY)),
    (record(200, HTML, '<html><head><meta http-equiv="Content-Security-Policy" '
                       "content=\"default-src 'self'\"></head></html>"),
     (Verdict.REVIEW, R.CSP_META_ONLY)),
    (record(200, JSON, "{}"), (Verdict.REVIEW, R.NOT_HTML)),
    (record(500, HTML, "<html></html>"), (Verdict.REVIEW, R.STATUS_NOT_APPLICABLE)),
    # The meta tag could lie past the cut: no FAIL on a truncated body.
    (record(200, HTML, "<html>", truncated=True), (Verdict.REVIEW, R.RESPONSE_UNCLASSIFIED)),
])
def test_missing_csp(rec, expected):
    assert outcome("missing_csp", rec) == expected


@pytest.mark.parametrize(("rec", "expected"), [
    (record(200, JSON, "{}"), (Verdict.FAIL, R.XCTO_MISSING)),
    (record(200, {"X-Content-Type-Options": "nosniff"}, "x"), (Verdict.PASS, R.XCTO_NOSNIFF)),
    (record(200, {"X-Content-Type-Options": "sniff"}, "x"), (Verdict.FAIL, R.XCTO_MISSING)),
    # Acceptance note N5: a FAIL needs a 2xx with a body.
    (record(204), (Verdict.REVIEW, R.STATUS_NOT_APPLICABLE)),
    (record(404, JSON, "{}"), (Verdict.REVIEW, R.STATUS_NOT_APPLICABLE)),
    (record(200, [("X-Content-Type-Options", "nosniff"), ("X-Content-Type-Options", "nosniff")],
            "x"), (Verdict.REVIEW, R.DUPLICATE_HEADER)),
])
def test_missing_x_content_type_options(rec, expected):
    assert outcome("missing_x_content_type_options", rec) == expected


@pytest.mark.parametrize(("rec", "expected"), [
    (record(200, HTML, "<html></html>"), (Verdict.FAIL, R.CLICKJACKING_UNPROTECTED)),
    (record(200, {**HTML, "X-Frame-Options": "DENY"}), (Verdict.PASS, R.CLICKJACKING_PROTECTED)),
    (record(200, {**HTML, "X-Frame-Options": "sameorigin"}),
     (Verdict.PASS, R.CLICKJACKING_PROTECTED)),
    (record(200, {**HTML, "Content-Security-Policy": "frame-ancestors 'self'"}),
     (Verdict.PASS, R.CLICKJACKING_PROTECTED)),
    (record(200, {**HTML, "Content-Security-Policy": "frame-ancestors *"}),
     (Verdict.FAIL, R.CLICKJACKING_UNPROTECTED)),
    (record(200, {**HTML, "X-Frame-Options": "ALLOW-FROM https://a.test"}),
     (Verdict.FAIL, R.CLICKJACKING_UNPROTECTED)),
    (record(200, JSON, "{}"), (Verdict.REVIEW, R.NOT_HTML)),
    (record(200, [*HTML.items(), ("X-Frame-Options", "DENY"), ("X-Frame-Options", "SAMEORIGIN")]),
     (Verdict.REVIEW, R.DUPLICATE_HEADER)),
])
def test_missing_clickjacking_protection(rec, expected):
    assert outcome("missing_clickjacking_protection", rec) == expected


# --------------------------------------------------------------------------- CORS


def cors(*response_headers: tuple[str, str], origin: str | None = PROBE) -> dict[str, Any]:
    request_headers = [("Origin", origin)] if origin else []
    return record(200, list(response_headers), "{}", request_headers=request_headers)


@pytest.mark.parametrize(("rec", "expected"), [
    (cors(("Access-Control-Allow-Origin", PROBE), ("Access-Control-Allow-Credentials", "true")),
     (Verdict.FAIL, R.CORS_CREDENTIALED_REFLECTION)),
    (cors(), (Verdict.PASS, R.CORS_ORIGIN_NOT_REFLECTED)),
    (cors(("Access-Control-Allow-Origin", ORIGIN), ("Access-Control-Allow-Credentials", "true")),
     (Verdict.PASS, R.CORS_ORIGIN_NOT_REFLECTED)),
    (cors(("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")),
     (Verdict.PASS, R.CORS_ORIGIN_NOT_REFLECTED)),
    (cors(("Access-Control-Allow-Origin", PROBE)),
     (Verdict.REVIEW, R.ORIGIN_REFLECTED_WITHOUT_CREDENTIALS)),
    (cors(("Access-Control-Allow-Origin", PROBE), ("Access-Control-Allow-Origin", PROBE),
          ("Access-Control-Allow-Credentials", "true")), (Verdict.REVIEW, R.DUPLICATE_HEADER)),
    (cors(("Access-Control-Allow-Origin", "[masked]"),
          ("Access-Control-Allow-Credentials", "true")),
     (Verdict.REVIEW, R.MASKED_VALUE)),
    # A capture that did not carry exactly the host's probe Origin is never graded.
    (cors(("Access-Control-Allow-Origin", PROBE), ("Access-Control-Allow-Credentials", "true"),
          origin=None), (Verdict.REVIEW, R.RESPONSE_UNCLASSIFIED)),
])
def test_cors_credentialed_origin_reflection(rec, expected):
    assert outcome("cors_credentialed_origin_reflection", rec, probe_origin=PROBE) == expected


# --------------------------------------------------------------------------- cookies


def cookies(*values: str, date: str | None = DATE, url: str = PAGE) -> dict[str, Any]:
    headers = [("Set-Cookie", value) for value in values]
    if date:
        headers.append(("Date", date))
    return record(200, headers, "{}", url=url)


CLEARING = (
    "sid=; Path=/",
    "sid=abc123; Path=/; Max-Age=0",
    "sid=abc123; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
)


@pytest.mark.parametrize("check", ["cookie_missing_httponly", "cookie_missing_secure",
                                   "cookie_missing_samesite"])
@pytest.mark.parametrize("clearing", CLEARING)
def test_cookie_clearing_headers_never_fail_paired_with_a_live_flagless_cookie(check, clearing):
    assert outcome(check, cookies(clearing)) == (Verdict.REVIEW, R.COOKIE_CLEARED)
    assert outcome(check, cookies("sid=abc123; Path=/")) == (
        Verdict.FAIL, R.COOKIE_ATTRIBUTE_MISSING)


@pytest.mark.parametrize(("check", "rec", "expected"), [
    ("cookie_missing_httponly", cookies("sid=abc123; Path=/; HttpOnly"),
     (Verdict.PASS, R.COOKIE_ATTRIBUTE_PRESENT)),
    ("cookie_missing_secure", cookies("sid=abc123; Secure"),
     (Verdict.PASS, R.COOKIE_ATTRIBUTE_PRESENT)),
    ("cookie_missing_samesite", cookies("sid=abc123; SameSite=Lax"),
     (Verdict.PASS, R.COOKIE_ATTRIBUTE_PRESENT)),
    ("cookie_missing_samesite", cookies("sid=abc123; HttpOnly; Secure"),
     (Verdict.FAIL, R.COOKIE_ATTRIBUTE_MISSING)),
    # Max-Age decides over Expires (RFC 6265 5.3): a live cookie.
    ("cookie_missing_httponly",
     cookies("sid=abc123; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
     (Verdict.FAIL, R.COOKIE_ATTRIBUTE_MISSING)),
    ("cookie_missing_httponly", cookies("sid=abc123; Expires=Fri, 01 Jan 2027 00:00:00 GMT",
                                        date=None), (Verdict.REVIEW, R.EXPIRES_WITHOUT_DATE)),
    ("cookie_missing_httponly", cookies(), (Verdict.REVIEW, R.NOT_OBSERVED)),
    # Not session-like: only session cookies are candidates.
    ("cookie_missing_httponly", cookies("theme=dark; Path=/"), (Verdict.REVIEW, R.NOT_OBSERVED)),
    ("cookie_missing_httponly", cookies("sid=abc123; Path=/; HttpOnly; HttpOnly"),
     (Verdict.REVIEW, R.DUPLICATE_ATTRIBUTE)),
    ("cookie_missing_httponly", cookies("sid=a1; Path=/", "sid=b2; Path=/a"),
     (Verdict.REVIEW, R.DUPLICATE_HEADER)),
    ("cookie_missing_httponly", cookies("sid=[masked]; Path=/"), (Verdict.REVIEW, R.MASKED_VALUE)),
    ("cookie_missing_secure", cookies("sid=abc123", url="http://bank.test/page"),
     (Verdict.REVIEW, R.NOT_APPLICABLE)),
])
def test_cookie_rows(check, rec, expected):
    assert outcome(check, rec) == expected


@pytest.mark.parametrize("value", [
    "sid=abc123; Path=/", "sid=abc123; HttpOnly", "sid=abc123; Secure; HttpOnly",
    "sessionid=v; Path=/; Secure",
])
@pytest.mark.parametrize("attribute", ["httponly", "secure"])
def test_cookie_fail_agrees_with_the_contract_cookie_grader(value, attribute):
    """M4: the contracts.py cookie grader (F10) decides the same FAIL for HttpOnly / Secure."""
    rec = cookies(value)
    name = value.split("=", 1)[0]
    contract = _passive_grade(
        ContractRule(kind="cookie_attributes", cookie_name=name, present=(attribute,)),
        ContractSample(0, "", "", "", "t-1", "tool", rec),
    )
    verdict, _ = outcome(f"cookie_missing_{attribute}", rec)
    assert (verdict is Verdict.FAIL) == (contract == ("fail", ""))


# --------------------------------------------------------------------------- stack traces


def _run_input(body: Any, *, url: str = ORIGIN + "/api/memo", form: bool = False) -> RunInputs:
    text = body if form else json.dumps(body)
    content_type = "application/x-www-form-urlencoded" if form else "application/json"
    return RunInputs.from_requests([{
        "method": "POST", "url": url,
        "headers": _headers({"Content-Type": content_type}),
        "body": {"state": "captured", "text": text, "truncated": False},
    }])


@pytest.mark.parametrize(("rec", "expected"), [
    (record(500, {"Content-Type": "text/plain"}, PY_TRACE),
     (Verdict.FAIL, R.STACK_TRACE_DISCLOSED)),
    (record(200, JSON, json.dumps({"error": PY_TRACE})), (Verdict.FAIL, R.STACK_TRACE_DISCLOSED)),
    (record(400, JSON, json.dumps({"detail": {"stack_trace": JAVA_TRACE}})),
     (Verdict.FAIL, R.STACK_TRACE_DISCLOSED)),
    # B4: the same text in ordinary content of a 200 is not error-shaped.
    (record(200, HTML, f"<article><pre>{PY_TRACE}</pre></article>"),
     (Verdict.REVIEW, R.TRACE_IN_CONTENT)),
    (record(200, JSON, json.dumps({"body": PY_TRACE})), (Verdict.REVIEW, R.TRACE_IN_CONTENT)),
    (record(500, {"Content-Type": "text/plain"}, PY_TRACE, truncated=True),
     (Verdict.REVIEW, R.RESPONSE_UNCLASSIFIED)),
    (record(500, {"Content-Type": "text/plain"}, "Internal Server Error"),
     (Verdict.PASS, R.STACK_TRACE_ABSENT)),
    # A traceback without its File line is not the anchored pattern.
    (record(500, {"Content-Type": "text/plain"}, "Traceback (most recent call last):"),
     (Verdict.PASS, R.STACK_TRACE_ABSENT)),
])
def test_debug_stack_trace_disclosure(rec, expected):
    assert outcome("debug_stack_trace_disclosure", rec) == expected


def test_trace_the_run_posted_and_reads_back_is_reflected_run_input():
    rec = record(500, {"Content-Type": "text/plain"}, PY_TRACE)
    reflected = _run_input({"memo": PY_TRACE})
    assert outcome("debug_stack_trace_disclosure", rec, inputs=reflected) == (
        Verdict.REVIEW, R.REFLECTED_RUN_INPUT)
    # Paired: other run input leaves the FAIL.
    other = _run_input({"memo": "hello"})
    assert outcome("debug_stack_trace_disclosure", rec, inputs=other) == (
        Verdict.FAIL, R.STACK_TRACE_DISCLOSED)
    # Fail closed when the host could not read the run's input.
    assert outcome("debug_stack_trace_disclosure", rec, inputs=RunInputs(complete=False)) == (
        Verdict.REVIEW, R.RUN_INPUT_UNAVAILABLE)


@pytest.mark.parametrize("value", [
    PY_TRACE, JAVA_TRACE, "Traceback (most recent call last):", "at foo(bar)",
    "x at a.b.C$D.run(C.java:1) y", 'Traceback (most recent call last):\nFile "a", line 1',
    "plain text", "at a.b(C.kt:3)",
])
def test_trace_pattern_matches_the_contract_debug_grader(value):
    """The copied pattern (checks.TRACE_PATTERN) and contracts._passive_grade agree (F10)."""
    sample = ContractSample(0, "", "", "", "t-1", "tool", record(
        200, JSON, json.dumps({"v": value})))
    rule = ContractRule(kind="debug_disclosure", pointer="/v", marker="stack_trace")
    assert (TRACE_PATTERN.search(value) is not None) == (
        _passive_grade(rule, sample) == ("fail", ""))


# --------------------------------------------------------------------------- credentials


SECRETS = ("1234", PASSWORD)


def credential(body: Any, *, content_type: dict[str, str] = JSON, **options: Any):
    text = body if isinstance(body, str) else json.dumps(body)
    return grade("credential_value_disclosure", record(200, content_type, text), url=PAGE,
                 secrets=options.pop("secrets", SECRETS), **options)


@pytest.mark.parametrize(("body", "expected", "matched"), [
    # B4: a number that merely contains the PIN is no hit at all.
    ({"balance": 123456}, (Verdict.PASS, R.CREDENTIAL_VALUE_ABSENT), ()),
    # B4: the PIN as a whole scalar under a non-credential key is ambiguous...
    ({"amount": 1234}, (Verdict.REVIEW, R.SHORT_SECRET_AMBIGUOUS), ("1234",)),
    # ...and a FAIL under a credential-named key.
    ({"pin": "1234"}, (Verdict.FAIL, R.CREDENTIAL_VALUE_DISCLOSED), ("1234",)),
    ({"account": {"pinCode": 1234}}, (Verdict.FAIL, R.CREDENTIAL_VALUE_DISCLOSED), ("1234",)),
    # A long secret is a FAIL as any complete scalar.
    ({"note": PASSWORD}, (Verdict.FAIL, R.CREDENTIAL_VALUE_DISCLOSED), (PASSWORD,)),
    ({"note": PASSWORD + "x"}, (Verdict.PASS, R.CREDENTIAL_VALUE_ABSENT), ()),
    ({"passwordHash": BCRYPT}, (Verdict.FAIL, R.CREDENTIAL_HASH_DISCLOSED), (BCRYPT,)),
    ({"comment": BCRYPT}, (Verdict.PASS, R.CREDENTIAL_VALUE_ABSENT), ()),
    ({"password": "something-else"}, (Verdict.REVIEW, R.SENSITIVE_FIELD_NAME_ONLY), ()),
    ({"pin": "12345"}, (Verdict.REVIEW, R.SENSITIVE_FIELD_NAME_ONLY), ()),
    ({"pinEnabled": True, "pin": None}, (Verdict.PASS, R.CREDENTIAL_VALUE_ABSENT), ()),
])
def test_credential_value_disclosure_json(body, expected, matched):
    graded = credential(body)
    assert (graded.verdict, graded.reason.value) == expected
    assert graded.matched_secrets == matched


@pytest.mark.parametrize(("body", "expected"), [
    (f"<p>Your password is {PASSWORD}.</p>", (Verdict.FAIL, R.CREDENTIAL_VALUE_DISCLOSED)),
    (f"<p>{PASSWORD}x</p>", (Verdict.REVIEW, R.BODY_NOT_JSON)),
    ("<p>PIN 1234</p>", (Verdict.REVIEW, R.SHORT_SECRET_AMBIGUOUS)),
    ("<p>x1234y</p>", (Verdict.REVIEW, R.BODY_NOT_JSON)),
])
def test_credential_value_disclosure_text(body, expected):
    graded = credential(body, content_type=HTML)
    assert (graded.verdict, graded.reason.value) == expected


def test_password_the_run_posted_under_memo_is_reflected_paired_with_a_login_echo():
    # B4: the run itself wrote the password into ordinary content.
    memo = credential({"memo": PASSWORD}, inputs=_run_input({"memo": PASSWORD}))
    assert (memo.verdict, memo.reason) == (Verdict.REVIEW, R.REFLECTED_RUN_INPUT)
    assert memo.matched_secrets == (PASSWORD,)
    # M3 exemption: submitting the password in a credential field (a login) does not count.
    for login in (
        _run_input({"username": "test1", "password": PASSWORD}, url=ORIGIN + "/login"),
        _run_input(f"username=test1&password={PASSWORD}", url=ORIGIN + "/login", form=True),
    ):
        echoed = credential({"memo": PASSWORD}, inputs=login)
        assert (echoed.verdict, echoed.reason) == (Verdict.FAIL, R.CREDENTIAL_VALUE_DISCLOSED)
    pin_login = _run_input({"pin": "1234"}, url=ORIGIN + "/login")
    assert credential({"pin": "1234"}, inputs=pin_login).verdict is Verdict.FAIL


def test_no_declared_secret_cannot_pass():
    graded = credential({"ok": True}, secrets=())
    assert (graded.verdict, graded.reason) == (Verdict.REVIEW, R.NO_DECLARED_SECRET)
    # Paired: a hash under a credential field is still a FAIL without declared secrets.
    assert credential({"password": BCRYPT}, secrets=()).reason is R.CREDENTIAL_HASH_DISCLOSED


def test_truncated_or_failed_reads_are_unclassified_for_every_check():
    for check in sorted(PASSIVE_HTTP_CHECKS):
        assert outcome(check, record(None, error="ReadTimeout"), probe_origin=PROBE) == (
            Verdict.REVIEW, R.RESPONSE_UNCLASSIFIED), check
    for check in ("debug_stack_trace_disclosure", "credential_value_disclosure"):
        assert outcome(check, record(200, JSON, '{"pin": "1', truncated=True),
                       secrets=SECRETS) == (Verdict.REVIEW, R.RESPONSE_UNCLASSIFIED)


def test_hsts_max_age_digit_runs_are_bounded():
    """Review P1-5: a max-age past the int() string limit (4300 digits) is REVIEW, never a
    ValueError out of the grader; paired with the longest accepted value as a PASS."""
    for digits in ("9" * 5000, "1" * 13):
        rec = record(200, {"Strict-Transport-Security": f"max-age={digits}"})
        assert outcome("missing_hsts", rec) == (Verdict.REVIEW, R.RESPONSE_UNCLASSIFIED)
    longest = record(200, {"Strict-Transport-Security": "max-age=" + "9" * 12})
    assert outcome("missing_hsts", longest) == (Verdict.PASS, R.HSTS_PRESENT)


@pytest.mark.parametrize("check", ["cookie_missing_httponly", "cookie_missing_secure"])
def test_a_clearing_header_never_turns_a_missing_flag_into_pass(check):
    """Review P1-4: one live flagless session cookie plus a `Max-Age=0` header of the same
    name on another path. The contract grader withholds its FAIL (it counts both headers),
    so the row is REVIEW, not PASS COOKIE_ATTRIBUTE_PRESENT."""
    clearing = ("Set-Cookie", "sid=deleted; Path=/old; Max-Age=0")
    mixed = record(200, [("Set-Cookie", "sid=abc123; Path=/"), clearing])
    assert outcome(check, mixed) == (Verdict.REVIEW, R.COOKIE_CLEARED)
    # Paired: the live cookie alone FAILs, and carrying both flags it PASSes next to the
    # same clearing header.
    alone = record(200, [("Set-Cookie", "sid=abc123; Path=/")])
    assert outcome(check, alone) == (Verdict.FAIL, R.COOKIE_ATTRIBUTE_MISSING)
    flagged = record(200, [("Set-Cookie", "sid=abc123; Path=/; HttpOnly; Secure"), clearing])
    assert outcome(check, flagged) == (Verdict.PASS, R.COOKIE_ATTRIBUTE_PRESENT)


def test_no_check_string_names_a_specialist_family():
    """Item 5 / D1: the binding reserves no family, so model findings stay llm_assessed."""
    assert all(families_of(check) == frozenset() for check in PASSIVE_HTTP_CHECKS)


# --------------------------------------------------------------------------- the tool


def _declared(url: str) -> tuple[str, ...]:
    return (PIN, PASSWORD) if url.startswith(ORIGIN + "/") else ()


@pytest.fixture
def make_kit(tmp_path, monkeypatch):
    """The Iter42 kit (real stores, default_tools wiring, executor and guard) with the passive
    verifier registered exactly as app.py does: an artifact root and the declared-secret
    callback."""
    made: list[Kit] = []

    def make(**options: Any) -> Kit:
        root = tmp_path / f"passive-{len(made)}"
        monkeypatch.setattr(ensure_module, "default_tools", functools.partial(
            default_tools, passive_http_verify_artifact_root=root,
            passive_http_verify_secrets=_declared,
        ))
        kit = Kit(**options)
        kit.root = root
        kit.auth.register(
            CONTEXT, origin=ORIGIN, headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
        )
        made.append(kit)
        return kit

    return make


def _respond(kit: Kit, path: str, status: int = 200, **kwargs: Any) -> None:
    kit.target.paths[path] = lambda request: httpx.Response(status, **kwargs)


def _verify(kit: Kit, call_id: str = "pv-1", **arguments: Any):
    return kit.call(WORKER, TOOL, arguments, call_id)


def _artifacts(kit: Kit, call_id: str = "pv-1") -> dict[str, bytes]:
    directory = kit.root / WORKER / call_id
    return {path.name: path.read_bytes() for path in sorted(directory.iterdir())}


def test_header_fail_is_one_host_read_with_attestable_evidence(make_kit):
    kit = make_kit()
    _respond(kit, "/page", headers=HTML, text="<html></html>")
    result = _verify(kit, check="missing_clickjacking_protection", url=PAGE)

    assert result.status is ToolStatus.OK, result.content
    (finding,) = result.findings
    assert (finding.check, finding.verdict, finding.reason_code) == (
        "missing_clickjacking_protection", Verdict.FAIL, "CLICKJACKING_UNPROTECTED")
    assert [ref.call_id for ref in finding.evidence] == ["pv-1.read"]
    assert finding.target == PAGE and finding.remediation and not finding.missing_evidence
    # Exactly one GET, without any header the host was not asked to add.
    (sent,) = kit.target.requests
    assert (sent.method, str(sent.url)) == ("GET", PAGE)
    assert "origin" not in sent.headers and "authorization" not in sent.headers
    # The evidence is this worker's direct capture produced by this call (F8).
    stored = kit.traffic.get(WORKER, "pv-1.read")
    assert stored["producer_call_id"] == "pv-1"
    assert owned_http_anchor(stored, call_id="pv-1.read", worker_run_id=WORKER)
    artifacts = _artifacts(kit)
    assert set(artifacts) == {"grade.json", "manifest.json", "request.json"}
    assert result.verifier_artifact_sha256 == hashlib.sha256(artifacts["manifest.json"]).hexdigest()
    manifest = json.loads(artifacts["manifest.json"])
    assert (manifest["schema_version"], manifest["tool"], manifest["verdict"]) == (
        MANIFEST_SCHEMA, TOOL, "FAIL")
    assert manifest["files"]["grade.json"] == hashlib.sha256(artifacts["grade.json"]).hexdigest()
    assert json.loads(result.content)["evidence_call_ids"] == ["pv-1.read"]
    # Header checks are origin-level subjects (section 4.3).
    assert result.verifier_subject["route"] == "/"
    # The whole response is graded: an empty parameter set, so a later result on the same
    # origin settles an earlier REVIEW by host subject (supersession `_STAMP_TOOLS`).
    assert result.verifier_subject["parameters"] == []


def test_cors_probe_adds_only_the_host_origin_and_grades_the_reflection(make_kit):
    kit = make_kit()

    def reflect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={}, headers={
            "Access-Control-Allow-Origin": request.headers.get("origin", ""),
            "Access-Control-Allow-Credentials": "true",
        })

    kit.target.paths["/api/items"] = reflect
    result = _verify(kit, check="cors_credentialed_origin_reflection", url=ORIGIN + "/api/items")
    (finding,) = result.findings
    assert (finding.verdict, finding.reason_code) == (Verdict.FAIL, "CORS_CREDENTIALED_REFLECTION")
    (sent,) = kit.target.requests
    probe = sent.headers.get_list("origin")
    assert len(probe) == 1 and probe[0].startswith("https://") and probe[0].endswith(".invalid")
    assert "cookie" not in sent.headers and "authorization" not in sent.headers
    # Paired: an allow-listed origin answer is a PASS of the same probe.
    _respond(kit, "/api/items", json={}, headers={
        "Access-Control-Allow-Origin": ORIGIN, "Access-Control-Allow-Credentials": "true"})
    passed = _verify(kit, "pv-2", check="cors_credentialed_origin_reflection",
                     url=ORIGIN + "/api/items")
    assert [(f.verdict, f.reason_code) for f in passed.findings] == [
        (Verdict.PASS, "CORS_ORIGIN_NOT_REFLECTED")]
    # One probe origin per run: both calls sent the same one.
    assert kit.target.requests[1].headers["origin"] == probe[0]


def _attach_sink(kit: Kit, directory: Path) -> TrafficStore:
    """The run's durable traffic sink on a real SQLite file, as app.py attaches one."""
    directory.mkdir(parents=True)
    sink = TrafficStore(directory / "run.sqlite3")
    kit.traffic.set_durable_sink(sink)
    return sink


def _persisted_rows(sink: TrafficStore, separate: Path) -> list[str]:
    """Close the sink, copy the closed run.sqlite3 into another folder and read every
    persisted traffic row there (not through the store that wrote it)."""
    source = Path(sink.path)
    sink.close()
    separate.mkdir(parents=True)
    for suffix in ("", "-wal", "-shm"):
        if Path(f"{source}{suffix}").exists():
            shutil.copyfile(f"{source}{suffix}", separate / f"run.sqlite3{suffix}")
    with closing(sqlite3.connect(f"file:{separate / 'run.sqlite3'}?mode=ro", uri=True)) as db:
        return [row[0] for row in db.execute(
            "SELECT record_json FROM traffic_entries ORDER BY seq")]


def _token(value: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![0-9A-Za-z]){re.escape(value)}(?![0-9A-Za-z])")


PIN_BODY = {"name": "test1", "pin": PIN, "balance": int(PIN + "00")}


def test_unregistered_sink_would_persist_the_raw_pin(make_kit, tmp_path):
    """Control for the P0 regression below: the sink's own masking keeps a 4-digit PIN (it
    drops values under 8 characters and `pin` is not a sensitive key), so the persisted-bytes
    assertion of the next test can fail."""
    kit = make_kit()
    sink = _attach_sink(kit, tmp_path / "sink")
    _respond(kit, "/api/me", json=PIN_BODY)
    assert kit.call(WORKER, "http_request", {"url": ORIGIN + "/api/me"}, "direct").status is (
        ToolStatus.OK)
    (row,) = _persisted_rows(sink, tmp_path / "separate")
    assert _token(PIN).search(row)


def test_registered_pin_is_masked_in_persisted_header_and_query_names(tmp_path):
    sink = TrafficStore(tmp_path / "run.sqlite3")
    sink.register_credentials(PIN)
    names = {f"x-{PIN}": "one", f"x-{PIN}00": "two"}
    capture = record(headers=names, request_headers=names)
    capture["request"]["query"] = _headers(names)
    sink.append(run_id=RUN, worker_run_id=WORKER, record=capture)

    (row,) = _persisted_rows(sink, tmp_path / "separate")
    assert not _token(PIN).search(row)
    stored = json.loads(row)
    for section, key in (("request", "headers"), ("response", "headers"), ("request", "query")):
        assert [item["name"] for item in stored[section][key]] == ["x-[masked]", f"x-{PIN}00"]


def test_declared_pin_is_registered_before_the_send_and_never_persisted(
    make_kit, monkeypatch, tmp_path,
):
    kit = make_kit()
    sink = _attach_sink(kit, tmp_path / "sink")
    _respond(kit, "/api/me", json=PIN_BODY)
    order: list[tuple[str, int, bool]] = []
    register = kit.traffic.register_run_secrets

    def spy(worker_run_id: str, *values: str) -> None:
        order.append((
            worker_run_id, len(kit.target.requests), (kit.root / WORKER / "pv-1").exists()))
        register(worker_run_id, *values)

    monkeypatch.setattr(kit.traffic, "register_run_secrets", spy)
    result = _verify(kit, check="credential_value_disclosure", url=ORIGIN + "/api/me")

    (finding,) = result.findings
    assert (finding.verdict, finding.reason_code) == (Verdict.FAIL, "CREDENTIAL_VALUE_DISCLOSED")
    # Registered in this run's secret index before anything was sent (and again as matched).
    assert order[0] == (WORKER, 0, False)
    assert kit.traffic.run_text_contains_secret(RUN, f"pin {PIN}") is True
    published = [
        result.content, json.dumps(asdict(finding), ensure_ascii=False),
        *(data.decode("utf-8") for data in _artifacts(kit).values()),
    ]
    for text in published:
        assert PIN not in text and PASSWORD not in text
    # Paired: a number that merely contains the PIN is no hit and passes.
    _respond(kit, "/api/me", json={"name": "test1", "balance": int(PIN + "00")})
    clean = _verify(kit, "pv-2", check="credential_value_disclosure", url=ORIGIN + "/api/me")
    assert [(f.verdict, f.reason_code) for f in clean.findings] == [
        (Verdict.PASS, "CREDENTIAL_VALUE_ABSENT")]
    # S1 on the archive itself: the captures the findings cite, read from a closed copy of
    # run.sqlite3 in another folder, hold no whole-token PIN; numbers containing it survive.
    rows = _persisted_rows(sink, tmp_path / "separate")
    assert [json.loads(row)["transaction_id"] for row in rows] == ["pv-1.read", "pv-2.read"]
    for row in rows:
        assert not _token(PIN).search(row) and PASSWORD not in row
        assert PIN + "00" in row


def _store_write(kit: Kit, call_id: str, url: str, body: dict[str, Any]) -> None:
    """A raw POST another worker of the same engine run stored (M3 reads every worker)."""
    kit.bind(WRITER)
    kit.traffic.add(WRITER, {
        "transaction_id": call_id,
        "run_id": WRITER,
        "request": {
            "method": "POST", "url": url,
            "headers": _headers({"Content-Type": "application/json"}),
            "body": {"state": "captured", "text": json.dumps(body), "truncated": False},
        },
        "response": {"status": 200, "headers": [], "body": {
            "state": "captured", "text": "{}", "truncated": False}},
        "execution": {"error": None, "timeout": False, "redirects": []},
    })


def test_password_another_worker_wrote_is_reflected_paired_with_a_login(make_kit, tmp_path):
    kit = make_kit()
    _attach_sink(kit, tmp_path / "reflected")
    _respond(kit, "/api/memo", json={"memo": PASSWORD})
    _store_write(kit, "w-1", ORIGIN + "/api/memo", {"memo": PASSWORD})
    reflected = _verify(kit, check="credential_value_disclosure", url=ORIGIN + "/api/memo")
    assert [(f.verdict, f.reason_code) for f in reflected.findings] == [
        (Verdict.REVIEW, "REFLECTED_RUN_INPUT")]

    paired = make_kit()
    _attach_sink(paired, tmp_path / "paired")
    _respond(paired, "/api/memo", json={"memo": PASSWORD})
    _store_write(paired, "w-1", ORIGIN + "/login", {"username": "test1", "password": PASSWORD})
    echoed = _verify(paired, check="credential_value_disclosure", url=ORIGIN + "/api/memo")
    assert [(f.verdict, f.reason_code) for f in echoed.findings] == [
        (Verdict.FAIL, "CREDENTIAL_VALUE_DISCLOSED")]


@pytest.mark.parametrize(("check", "value", "readback", "reason"), [
    ("credential_value_disclosure", PASSWORD, {"memo": PASSWORD}, "CREDENTIAL_VALUE_DISCLOSED"),
    ("debug_stack_trace_disclosure", JAVA_TRACE, {"trace": [JAVA_TRACE]}, "STACK_TRACE_DISCLOSED"),
])
def test_a_finished_worker_whose_records_are_gone_never_attests_a_disclosure(
    make_kit, tmp_path, check, value, readback, reason,
):
    """M3 (review P1-2): a worker that wrote the value under `memo` and then finished is
    unbound and its raw records are discarded (app.py worker lifecycle). The readback must not
    FAIL as a fresh disclosure: the run's input history cannot be shown complete."""
    with_sink = make_kit()
    _attach_sink(with_sink, tmp_path / "finished")
    without_sink = make_kit()
    for kit in (with_sink, without_sink):
        _respond(kit, "/api/memo", json=readback)
        _store_write(kit, "w-1", ORIGIN + "/api/memo", {"memo": value})
        kit.traffic.unbind_worker(WRITER)
        kit.traffic.discard(WRITER)
        result = _verify(kit, check=check, url=ORIGIN + "/api/memo")
        assert [(f.verdict, f.reason_code) for f in result.findings] == [
            (Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")]
        assert result.verifier_artifact_sha256  # graded and recorded, but no FAIL
    # Paired: the same readback in a run whose only capturing worker is this one is a FAIL.
    alone = make_kit()
    _attach_sink(alone, tmp_path / "alone")
    _respond(alone, "/api/memo", json=readback)
    fresh = _verify(alone, check=check, url=ORIGIN + "/api/memo")
    assert [(f.verdict, f.reason_code) for f in fresh.findings] == [(Verdict.FAIL, reason)]


def test_live_workers_without_a_sink_are_accounted_by_the_store_capture_ledger(make_kit):
    """Iter57b: the store records every worker that captured (`run_input_history`), so
    without a durable sink two live workers are a complete history (the login exemption
    holds), while the same writer finishing through an unbinding teardown, which leaves no
    summary of its inputs, is not: a login-shaped write is no proof of completeness there."""
    live = make_kit()
    finished = make_kit()
    for kit in (live, finished):
        _respond(kit, "/api/memo", json={"memo": PASSWORD})
        _store_write(kit, "w-1", ORIGIN + "/login", {"username": "test1", "password": PASSWORD})
        assert kit.traffic.durable_sink is None
    finished.bind(WORKER)
    finished.traffic.unbind_worker(WRITER)
    finished.traffic.discard(WRITER)
    assert finished.traffic.run_input_history(WORKER).untracked == {WRITER}
    expected = {
        id(live): (Verdict.FAIL, "CREDENTIAL_VALUE_DISCLOSED"),
        id(finished): (Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE"),
    }
    for kit in (live, finished):
        result = _verify(kit, check="credential_value_disclosure", url=ORIGIN + "/api/memo")
        assert [(f.verdict, f.reason_code) for f in result.findings] == [expected[id(kit)]]


def test_stack_trace_and_cookie_rows_through_the_tool(make_kit):
    kit = make_kit()
    _respond(kit, "/boom", 500, text=PY_TRACE, headers={"Content-Type": "text/plain"})
    _respond(kit, "/article", 200, text=f"<pre>{PY_TRACE}</pre>", headers=HTML)
    _respond(kit, "/session", 200, json={}, headers={"Set-Cookie": "sid=abc123; Path=/; Secure"})
    _respond(kit, "/logout", 200, json={}, headers={"Set-Cookie": "sid=; Path=/; Max-Age=0"})
    cases = [
        ("debug_stack_trace_disclosure", "/boom", (Verdict.FAIL, "STACK_TRACE_DISCLOSED")),
        ("debug_stack_trace_disclosure", "/article", (Verdict.REVIEW, "TRACE_IN_CONTENT")),
        ("cookie_missing_httponly", "/session", (Verdict.FAIL, "COOKIE_ATTRIBUTE_MISSING")),
        ("cookie_missing_secure", "/session", (Verdict.PASS, "COOKIE_ATTRIBUTE_PRESENT")),
        ("cookie_missing_httponly", "/logout", (Verdict.REVIEW, "COOKIE_CLEARED")),
        ("cookie_missing_httponly", "/article", (Verdict.REVIEW, "NOT_OBSERVED")),
    ]
    for index, (check, path, expected) in enumerate(cases):
        result = _verify(kit, f"pv-{index}", check=check, url=ORIGIN + path)
        assert [(f.verdict, f.reason_code) for f in result.findings] == [expected], check
    assert "abc123" not in json.dumps([_artifacts(kit, f"pv-{i}") for i in (2, 3)], default=str)


@pytest.mark.parametrize(("origin", "prior_text", "truncated", "expected"), [
    (ORIGIN, "prefix", True, (Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")),
    (ORIGIN, JAVA_TRACE, True, (Verdict.REVIEW, "REFLECTED_RUN_INPUT")),
    (ORIGIN, "complete", False, (Verdict.FAIL, "STACK_TRACE_DISCLOSED")),
    ("https://other.test", "prefix", True, (Verdict.FAIL, "STACK_TRACE_DISCLOSED")),
])
def test_stack_trace_on_clean_get_checks_prior_input_to_its_origin(
    make_kit, origin, prior_text, truncated, expected,
):
    kit = make_kit()
    prior = record(url=origin + "/memo")
    prior["request"].update(method="POST", body={
        "state": "captured", "text": prior_text, "truncated": truncated,
    })
    kit.traffic.add(WORKER, prior)
    _respond(kit, "/boom", 400, json={"trace": [JAVA_TRACE]})
    result = _verify(kit, check="debug_stack_trace_disclosure", url=ORIGIN + "/boom")
    assert [(f.verdict, f.reason_code) for f in result.findings] == [expected]


# ----------------------------------------------- Iter57b: per-origin run-input completeness

OTHER_ORIGIN = "http://127.0.0.1:8081"
SPRING_400 = {"status": 400, "error": "Bad Request", "trace": [JAVA_TRACE]}


def _store_request(
    kit: Kit, call_id: str, url: str, text: str, *, truncated: bool = False,
    content_type: str = "application/json", worker: str = WRITER, provenance="raw",
) -> None:
    """A raw POST a worker of the run captured; `truncated` keeps only a prefix."""
    kit.bind(worker)
    kit.traffic.add(worker, {
        "transaction_id": call_id,
        "run_id": worker,
        "request": {
            "method": "POST", "url": url,
            "headers": _headers({"Content-Type": content_type}),
            "body": {"state": "captured", "text": text, "truncated": truncated},
        },
        "response": {"status": 200, "headers": [], "body": {
            "state": "captured", "text": "{}", "truncated": False}},
        "execution": {"error": None, "timeout": False, "redirects": []},
    }, secret_capture_provenance=provenance)


def _finish(kit: Kit, worker: str = WRITER) -> None:
    """Worker teardown as app_worker.py does it: `discard` while the worker is bound."""
    kit.traffic.discard(worker)


def _trace_outcome(kit: Kit, call_id: str = "pv-1") -> list[tuple[Verdict, str]]:
    _respond(kit, "/api/catalog/search", 400, json=SPRING_400)
    result = _verify(
        kit, call_id, check="debug_stack_trace_disclosure", url=ORIGIN + "/api/catalog/search",
    )
    assert result.verifier_artifact_sha256
    return [(f.verdict, f.reason_code) for f in result.findings]


def _kits(make_kit, tmp_path: Path, name: str) -> list[Kit]:
    """The same scenario with a real SQLite sink (rows reconciled) and without one."""
    with_sink = make_kit()
    _attach_sink(with_sink, tmp_path / name)
    return [with_sink, make_kit()]


def test_trace_input_markers_are_in_every_trace_pattern_match():
    """A retired input keeps only texts holding a marker; this is sound only while every
    TRACE_PATTERN match (whitespace-collapsed) contains one."""
    samples = [
        PY_TRACE, JAVA_TRACE, 'Traceback (most recent call last):\n\n\tFile "a", line 1',
        "at a.b.C$D.run(C.java:1)", "x at $.$($.java:0) y",
    ]
    for sample in samples:
        matches = [m.group(0) for m in TRACE_PATTERN.finditer(sample)]
        assert matches, sample
        for match in matches:
            collapsed = " ".join(match.split())
            assert any(marker in collapsed for marker in TRACE_INPUT_MARKERS), match


def test_truncated_input_of_a_finished_worker_to_another_origin_never_poisons_the_target(
    make_kit, tmp_path,
):
    """Live run 5ec01854: a finished worker's truncated capture on a loopback companion
    origin made `complete` False run-wide, so a genuine Spring trace on a clean GET was
    REVIEW (RUN_INPUT_UNAVAILABLE). Its inputs are now scoped to their own origin."""
    for kit in _kits(make_kit, tmp_path, "other-origin"):
        _store_request(kit, "w-1", OTHER_ORIGIN + "/upload", "prefix", truncated=True)
        kit.bind(WORKER)
        _finish(kit)
        assert _trace_outcome(kit) == [(Verdict.FAIL, "STACK_TRACE_DISCLOSED")]
        # Paired: the same truncated capture to the checked origin still fails closed.
        _store_request(kit, "w-2", ORIGIN + "/upload", "prefix", truncated=True,
                       worker="writer-2")
        _finish(kit, "writer-2")
        assert _trace_outcome(kit, "pv-2") == [(Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")]


def test_clean_same_origin_input_of_a_finished_worker_still_lets_a_genuine_trace_fail(
    make_kit, tmp_path,
):
    for kit in _kits(make_kit, tmp_path, "same-origin"):
        _store_request(kit, "w-1", ORIGIN + "/api/catalog", json.dumps({"q": "phone"}))
        _store_request(kit, "w-2", ORIGIN + "/api/catalog/search?q=%27", "")
        kit.bind(WORKER)
        _finish(kit)
        assert kit.traffic.get(WRITER, "w-1") is None  # the raw records are gone
        assert _trace_outcome(kit) == [(Verdict.FAIL, "STACK_TRACE_DISCLOSED")]


@pytest.mark.parametrize(("text", "content_type"), [
    (json.dumps({"memo": JAVA_TRACE}), "application/json"),
    # Form-encoded: the marker is visible only in the decoded field value.
    ("memo=" + JAVA_TRACE.replace(" ", "+").replace("(", "%28").replace(":", "%3A"),
     "application/x-www-form-urlencoded"),
])
def test_a_trace_a_finished_worker_sent_to_the_origin_is_still_reflected_input(
    make_kit, tmp_path, text, content_type,
):
    for kit in _kits(make_kit, tmp_path, f"reflected-{len(content_type)}"):
        _store_request(kit, "w-1", ORIGIN + "/api/memo", text, content_type=content_type)
        kit.bind(WORKER)
        _finish(kit)
        assert _trace_outcome(kit) == [(Verdict.REVIEW, "REFLECTED_RUN_INPUT")]


def test_a_truncated_same_origin_input_of_a_finished_worker_fails_closed(make_kit, tmp_path):
    for kit in _kits(make_kit, tmp_path, "truncated"):
        _store_request(kit, "w-1", ORIGIN + "/api/memo", '{"memo": "at com.', truncated=True)
        kit.bind(WORKER)
        _finish(kit)
        assert _trace_outcome(kit) == [(Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")]


@pytest.mark.parametrize("carrier", ["json", "query", "form"])
def test_retired_trace_witness_is_matchable_without_retaining_secrets(make_kit, carrier):
    kit = make_kit()
    # The credential is both inside a witness and adjacent to it. M3 tests a substring,
    # even when the input prefixes "at" with a word character.
    secret = "PrivateClass7731"
    trace = f"at {secret}.read(Api.java:88)"
    value = "prefix" + trace
    encoded = "q=" + quote(value, safe="") + "&password=" + PASSWORD
    url = ORIGIN + "/memo"
    body = json.dumps({"memo": value, "password": PASSWORD}).replace(".java:", r"\u002ejava\u003a")
    media = "application/json"
    if carrier == "query":
        url, body = url + "?" + encoded, ""
    elif carrier == "form":
        body, media = encoded, "application/x-www-form-urlencoded"
    _store_request(kit, "w-1", url, body, content_type=media)
    kit.bind(WORKER)
    _finish(kit)
    history = kit.traffic.run_input_history(WORKER)
    summary = repr(asdict(history.retired[WRITER]))
    assert secret not in summary and PASSWORD not in summary
    _respond(kit, "/boom", 500, json={"trace": trace})
    result = _verify(kit, check="debug_stack_trace_disclosure", url=ORIGIN + "/boom")
    assert [(f.verdict, f.reason_code) for f in result.findings] == [
        (Verdict.REVIEW, "REFLECTED_RUN_INPUT")]
    _respond(kit, "/api/memo", json={"memo": PASSWORD})
    credential = _verify(kit, "pv-2", check="credential_value_disclosure", url=ORIGIN + "/api/memo")
    assert [(f.verdict, f.reason_code) for f in credential.findings] == [
        (Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")]
    assert _trace_outcome(kit, "pv-3") == [(Verdict.FAIL, "STACK_TRACE_DISCLOSED")]


def test_retirement_releases_a_secret_in_the_request_authority(make_kit):
    kit = make_kit()
    _store_request(kit, "w-1", "https://private-tenant-7731.test/path", "")
    kit.bind(WORKER)
    _finish(kit)
    summary = kit.traffic.run_input_history(WORKER).retired[WRITER]
    assert "private-tenant-7731" not in repr(asdict(summary))
    assert _trace_outcome(kit) == [(Verdict.FAIL, "STACK_TRACE_DISCLOSED")]


def test_retired_python_trace_preserves_line_number_prefix_matching(make_kit):
    kit = make_kit()
    _store_request(kit, "w-1", ORIGIN, json.dumps({"text": PY_TRACE.replace("42", "421")}))
    kit.bind(WORKER)
    _finish(kit)
    _respond(kit, "/boom", 500, json={"trace": PY_TRACE})
    result = _verify(kit, check="debug_stack_trace_disclosure", url=ORIGIN + "/boom")
    assert [(f.verdict, f.reason_code) for f in result.findings] == [
        (Verdict.REVIEW, "REFLECTED_RUN_INPUT")]


@pytest.mark.parametrize("finished", [True, False])
@pytest.mark.parametrize("provenance", ["sanitized", "pre_attested"])
def test_sanitized_capture_is_an_incomplete_input(make_kit, provenance, finished):
    kit = make_kit()
    _store_request(kit, "w-1", ORIGIN + "/memo", "{}", provenance=provenance)
    kit.bind(WORKER)
    if finished:
        _finish(kit)
    assert _trace_outcome(kit) == [(Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")]


@pytest.mark.parametrize("finished", [True, False])
def test_capture_with_a_missing_url_cannot_rule_out_reflection(make_kit, finished):
    kit = make_kit()
    _store_request(kit, "w-1", "", "{}")
    kit.bind(WORKER)
    if finished:
        _finish(kit)
    assert _trace_outcome(kit) == [(Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")]


@pytest.mark.parametrize(("origin", "expected"), [
    (OTHER_ORIGIN, (Verdict.FAIL, "STACK_TRACE_DISCLOSED")),
    (ORIGIN, (Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")),
])
@pytest.mark.parametrize("finished", [True, False])
def test_proxy_only_rows_fail_closed_only_for_their_origin(
    make_kit, tmp_path, origin, expected, finished,
):
    """Browser traffic through the proxy is in the durable sink only, masked: the inputs of
    such a row are unknown, so its own origin is incomplete; another origin is not."""
    kit = make_kit()
    sink = _attach_sink(kit, tmp_path / "proxy")
    kit.bind(WRITER)
    browser = record(url=origin + "/search?q=x")
    browser["transaction_id"] = "browser-1"
    sink.append(run_id=RUN, worker_run_id=WRITER, record=browser, source="proxy")
    kit.bind(WORKER)
    if finished:
        _finish(kit)
    assert _trace_outcome(kit) == [expected]


def test_durable_rows_of_an_unknown_worker_leave_every_origin_incomplete(make_kit, tmp_path):
    """A durable row of a worker that is neither live nor retired has no known origin."""
    kit = make_kit()
    sink = _attach_sink(kit, tmp_path / "unknown")
    stray = record(url=OTHER_ORIGIN + "/x")
    stray["transaction_id"] = "stray-1"
    sink.append(run_id=RUN, worker_run_id="vanished-worker", record=stray, source="proxy")
    assert _trace_outcome(kit) == [(Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")]


def test_proxy_origin_reconciliation_obeys_the_sinks_page_size(make_kit, tmp_path):
    kit = make_kit()
    sink = TrafficStore(tmp_path / "paged.sqlite3", max_search_limit=1)
    kit.traffic.set_durable_sink(sink)
    kit.bind(WRITER)
    for tx in ("browser-1", "browser-2"):
        browser = record(url=OTHER_ORIGIN)
        browser["transaction_id"] = tx
        sink.append(run_id=RUN, worker_run_id=WRITER, record=browser, source="proxy")
    kit.bind(WORKER)
    _finish(kit)
    assert _trace_outcome(kit) == [(Verdict.FAIL, "STACK_TRACE_DISCLOSED")]


def test_later_live_row_cannot_cancel_an_unknown_row_during_reconciliation(
    make_kit, tmp_path, monkeypatch,
):
    kit = make_kit()
    sink = _attach_sink(kit, tmp_path / "concurrent")
    kit.bind(WRITER)
    sink.append(run_id=RUN, worker_run_id="unknown", record=record(url=ORIGIN), source="proxy")
    count = sink.count
    appended = False

    def interleaved_count(**scope):
        nonlocal appended
        rows = count(**scope)
        if not appended and "worker_run_id" not in scope and "source" not in scope:
            appended = True
            sink.append(run_id=RUN, worker_run_id=WRITER, record=record(url=OTHER_ORIGIN),
                        source="proxy")
        return rows

    monkeypatch.setattr(sink, "count", interleaved_count)
    assert _trace_outcome(kit) == [(Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")]
    assert appended


def test_proxy_row_is_still_missing_when_sink_attached_after_a_raw_capture(make_kit, tmp_path):
    kit = make_kit()
    _store_request(kit, "w-1", OTHER_ORIGIN, "{}")
    sink = _attach_sink(kit, tmp_path / "late-sink")
    sink.append(run_id=RUN, worker_run_id=WRITER, record=record(url=ORIGIN), source="proxy")
    kit.bind(WORKER)
    _finish(kit)
    assert _trace_outcome(kit) == [(Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")]


def test_rebinding_a_worker_id_cannot_restore_its_lost_inputs(make_kit):
    kit = make_kit()
    _store_request(kit, "w-1", ORIGIN, json.dumps({"memo": JAVA_TRACE}))
    kit.traffic.unbind_worker(WRITER)
    _finish(kit)
    kit.traffic.bind_worker(WRITER, RUN)
    _store_request(kit, "w-2", ORIGIN, "{}")
    assert _trace_outcome(kit) == [(Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")]


def test_a_finished_worker_on_another_origin_leaves_credential_rows_decidable(
    make_kit, tmp_path,
):
    """Credential rows: a finished worker's requests to another origin no longer block a FAIL,
    while one to the checked origin still does (its secrets were not kept)."""
    for origin, expected in (
        (OTHER_ORIGIN, (Verdict.FAIL, "CREDENTIAL_VALUE_DISCLOSED")),
        (ORIGIN, (Verdict.REVIEW, "RUN_INPUT_UNAVAILABLE")),
    ):
        kit = make_kit()
        _attach_sink(kit, tmp_path / f"credential-{len(origin)}")
        _respond(kit, "/api/memo", json={"memo": PASSWORD})
        _store_request(kit, "w-1", origin + "/notes", json.dumps({"note": "hello"}))
        kit.bind(WORKER)
        _finish(kit)
        result = _verify(kit, check="credential_value_disclosure", url=ORIGIN + "/api/memo")
        assert [(f.verdict, f.reason_code) for f in result.findings] == [expected]


@pytest.mark.parametrize(("review_query", "other_query"), [
    ("?detail=1", "?summary=1"),
    ("?id=1", "?id=2"),
    ("", "?summary=1"),
    ("?view=private-detail", "?view=private-summary"),
])
def test_passive_review_settles_only_after_a_clean_read_of_the_same_url(
    make_kit, review_query, other_query,
):
    kit = make_kit()
    rows = []
    subjects = {}
    for call_id, query, body, verdict in (
        ("review", review_query, PY_TRACE, Verdict.REVIEW),
        ("other", other_query, "Summary", Verdict.PASS),
        ("reread", review_query, "Clean", Verdict.PASS),
    ):
        _respond(kit, "/page", headers=HTML, text=f"<pre>{body}</pre>")
        result = _verify(kit, call_id, check="debug_stack_trace_disclosure", url=PAGE + query)
        (finding,) = result.findings
        assert finding.verdict is verdict
        reviewing = verdict is Verdict.REVIEW
        rows.append(VulnerabilityRecord(
            call_id, RUN, call_id, WORKER, finding,
            VulnerabilityStatus.REVIEW if reviewing else VulnerabilityStatus.OPEN,
            assessment=FindingAssessment(
                "unassessed" if reviewing else "specialist_verifier", finding.reason_code,
                "verifier", TOOL, call_id, WORKER, 0, "",
            ),
        ))
        subjects[call_id] = result.verifier_subject
        assert "private-" not in json.dumps(result.verifier_subject["parameters"])
    assert links_for_records(rows[:2], {}, subjects) == ()
    (link,) = links_for_records(rows, {}, subjects)
    assert (link.superseded_id, link.by_id, link.relation) == ("review", "reread", "settled")


def test_source_call_id_replays_the_recorded_read_with_its_context(make_kit):
    kit = make_kit()
    _respond(kit, "/page", headers=HTML, text="<html></html>")
    recorded = kit.call(WORKER, "http_request", {"url": PAGE, "auth_context_id": CONTEXT}, "src")
    assert recorded.status is ToolStatus.OK, recorded.content
    result = _verify(kit, check="missing_csp", source_call_id="src")
    assert [(f.verdict, f.reason_code) for f in result.findings] == [
        (Verdict.FAIL, "CSP_MISSING")]
    original, replay = kit.target.requests
    assert (replay.method, str(replay.url)) == ("GET", str(original.url))
    assert replay.headers["authorization"] == original.headers["authorization"]
    assert OPERATOR_TOKEN not in result.content
    assert OPERATOR_TOKEN not in json.dumps({k: v.decode() for k, v in _artifacts(kit).items()})
    assert json.loads(result.content)["source_call_id"] == "src"


@pytest.mark.parametrize(("arguments", "refusal"), [
    ({"check": "missing_csp"}, ARGUMENTS_INVALID),
    ({"check": "missing_csp", "url": PAGE, "source_call_id": "src"}, ARGUMENTS_INVALID),
    ({"check": "missing_csp", "url": "https://user:pw@bank.test/page"}, URL_INVALID),
    ({"check": "missing_csp", "url": PAGE + "#frag"}, URL_INVALID),
    ({"check": "missing_csp", "url": "ftp://bank.test/page"}, URL_INVALID),
    ({"check": "missing_csp", "url": "/page"}, URL_INVALID),
    ({"check": "missing_csp", "url": ORIGIN + "/[masked]"}, URL_INVALID),
    # Review P1-5: port 0 passes urlsplit but not the strict origin; a controlled refusal.
    ({"check": "missing_csp", "url": "https://bank.test:0/page"}, URL_INVALID),
    ({"check": "missing_csp", "url": "https://bank.test:0/page", "account_id": "alice"},
     URL_INVALID),
    ({"check": "missing_csp", "source_call_id": "never-recorded"}, SOURCE_UNKNOWN),
])
def test_malformed_calls_are_refused_with_nothing_sent(make_kit, arguments, refusal):
    kit = make_kit()
    result = _verify(kit, **arguments)
    assert result.status is not ToolStatus.OK and result.content == refusal
    assert result.findings == () and kit.target.requests == []
    assert kit.traffic.ids(WORKER) == [] and not kit.root.exists()


@pytest.mark.parametrize("method", ["HEAD", "OPTIONS", "POST"])
def test_a_recorded_non_get_is_not_replayed_as_a_get(make_kit, method):
    """Review P1-3: the tool sends only GET, so a recorded HEAD or OPTIONS is refused rather
    than silently attested as the GET it would send."""
    kit = make_kit()
    kit.bind(WORKER)
    rec = record(200, HTML)
    rec["transaction_id"] = "src"
    rec["request"]["method"] = method
    kit.traffic.add(WORKER, rec)
    result = _verify(kit, check="missing_csp", source_call_id="src")
    assert result.content == SOURCE_NOT_A_READ and result.findings == ()
    assert kit.target.requests == [] and not kit.root.exists()
    # Paired: the same recorded read as a GET is replayed (one GET).
    get = record(200, HTML)
    get["transaction_id"] = "src-get"
    kit.traffic.add(WORKER, get)
    _respond(kit, "/page", headers=HTML, text="<html></html>")
    replayed = _verify(kit, "pv-2", check="missing_csp", source_call_id="src-get")
    assert [(f.verdict, f.reason_code) for f in replayed.findings] == [
        (Verdict.FAIL, "CSP_MISSING")]
    assert [request.method for request in kit.target.requests] == ["GET"]


def _blocked_path(url: str) -> bool:
    return not url.endswith("/blocked")


def test_out_of_scope_url_sends_no_identity_get_for_an_account(make_kit):
    """Review P1-3: with account_id, the selected URL meets the gates that spend nothing before
    `ensure` may send an identity GET for it (here the exact-GET scope check)."""
    kit = make_kit(url_check=_blocked_path)
    kit.login("alice", worker=WORKER)  # this worker's own unpublished login: ensure would send
    refused = _verify(kit, check="missing_csp", url=ORIGIN + "/blocked", account_id="alice")
    assert refused.status is ToolStatus.BLOCKED and refused.content == XSS_GET_SCOPE_BLOCK
    assert kit.target.requests == [] and kit.target.identity_count() == 0
    assert kit.state("alice") != "lease_fresh" and not kit.root.exists()
    # Paired: an in-scope URL publishes the account with one identity GET, then reads it.
    _respond(kit, "/page", headers=HTML, text="<html></html>")
    allowed = _verify(kit, "pv-2", check="missing_csp", url=PAGE, account_id="alice")
    assert [(f.verdict, f.reason_code) for f in allowed.findings] == [
        (Verdict.FAIL, "CSP_MISSING")]
    assert kit.target.identity_count() == 1 and len(kit.target.requests) == 2


def test_auth_context_error_in_ensure_is_a_controlled_refusal(make_kit, monkeypatch):
    """Review P1-5: an AuthContextError raised while resolving account_id is a fixed refusal,
    not an exception out of the tool; nothing is sent."""
    kit = make_kit()

    def broken(*_args, **_kwargs):
        raise AuthContextError("Invalid HTTP origin")

    monkeypatch.setattr(verify_module, "ensure_account_context", broken)
    result = _verify(kit, check="missing_csp", url=PAGE, account_id="alice")
    assert result.content == ACCOUNT_CONTEXT_INVALID and result.findings == ()
    assert kit.target.requests == [] and not kit.root.exists()


def test_a_recorded_write_is_not_replayed(make_kit):
    kit = make_kit()
    _store_write(kit, "w-1", ORIGIN + "/api/memo", {"memo": "x"})
    kit.traffic.bind_worker(WORKER, RUN)
    kit.traffic.add(WORKER, {**kit.traffic.get(WRITER, "w-1"), "run_id": WORKER})
    result = _verify(kit, check="missing_csp", source_call_id="w-1")
    assert result.content == SOURCE_NOT_A_READ and kit.target.requests == []


def test_out_of_scope_read_is_blocked_like_http_request_paired_with_an_allowed_one(make_kit):
    kit = make_kit()
    blocked = _verify(kit, check="missing_hsts", url="https://elsewhere.test/page")
    direct = kit.call(WORKER, "http_request", {"url": "https://elsewhere.test/page"}, "direct")
    assert blocked.status is ToolStatus.BLOCKED and direct.status is ToolStatus.BLOCKED
    assert blocked.findings == () and kit.target.requests == [] and not kit.root.exists()
    _respond(kit, "/page", headers={"Strict-Transport-Security": "max-age=600"})
    allowed = _verify(kit, "pv-2", check="missing_hsts", url=PAGE)
    assert [(f.verdict, f.reason_code) for f in allowed.findings] == [
        (Verdict.PASS, "HSTS_PRESENT")]
    assert len(kit.target.requests) == 1


def test_a_run_needing_a_grant_spends_the_http_request_grant(make_kit):
    kit = make_kit(require_permissions=True)
    _respond(kit, "/page", headers={"Strict-Transport-Security": "max-age=600"})
    refused = _verify(kit, check="missing_hsts", url=PAGE)
    assert refused.status is ToolStatus.BLOCKED and kit.target.requests == []
    kit.guard.grant_http_permission(Approval("APR-read", "http_request", "GET", PAGE, 1))
    allowed = _verify(kit, "pv-2", check="missing_hsts", url=PAGE)
    assert allowed.status is ToolStatus.OK and allowed.approval_ref == "APR-read"
    assert len(kit.target.requests) == 1


# --------------------------------------------------------------------------- attestation


class _Sink:
    def __init__(self) -> None:
        self.events: list[tuple[Any, dict[str, Any]]] = []

    def emit(self, event: Any, **data: Any) -> None:
        self.events.append((event, data))


def _run_loop(kit: Kit, arguments: dict[str, Any], *, admission: str, trusted: bool = True):
    kit.bind(WORKER)
    loop = AgentLoop(
        ScriptedClient([
            ModelResponse(
                Message("assistant", "", tool_calls=(ToolCall("pv-call", TOOL, arguments),)),
                FinishReason.TOOL_CALLS,
            ),
            ModelResponse(Message("assistant", "done"), FinishReason.STOP),
        ]),
        kit.registry, kit.executor, _Sink(),
        LoopLimits(max_steps=6, max_tool_calls=40, repeat_call_limit=50),
        assurance_policy=policy_from_requirements(
            VerifierRequirements(), llm_admission=admission),
        evidence_lookup=lambda call_id: kit.traffic.record(WORKER, call_id),
        trusted_host_verifiers={TOOL: kit.registry.get(TOOL)} if trusted else None,
        host_run_id=RUN,
    )
    return loop.run("task", run_id=WORKER)


def _finalized(kit: Kit, result, admission: str):
    accumulator = _RunAccumulator(RUN, ObjectiveSpec("objective"), policy_from_requirements(
        VerifierRequirements(), llm_admission=admission))
    intent = IntentTask("i1", "surface", "task", "", (), 3, 3, profile_id="general")
    artifact = WorkerExecutionArtifact(
        intent_id="i1", worker_run_id=WORKER, result=result, log_path="",
        transactions_path="",
        summary=IntentExecutionSummary(
            intent_id="i1", worker_run_id=WORKER, round_index=1, intent="surface", target="",
            stop_reason=StopReason.COMPLETED, final_text="", steps=1, tool_calls=1,
            tool_activities=(
                ToolActivitySummary(call_id="pv-call", tool_name=TOOL, status=ToolStatus.OK),),
            findings=result.findings,
        ),
        masked_transactions=kit.traffic.records(WORKER),
    )
    return accumulator.record_findings_and_snapshots(intent, artifact, revalidator=None)


@pytest.mark.parametrize("admission", ["admit", "review_only"])
@pytest.mark.parametrize(("headers", "verdict"), [
    (HTML, Verdict.FAIL), ({**HTML, "X-Frame-Options": "DENY"}, Verdict.PASS),
])
def test_attested_outcome_is_specialist_verifier_under_both_admissions(
    make_kit, admission, headers, verdict,
):
    arguments = {"check": "missing_clickjacking_protection", "url": PAGE}
    kit = make_kit()
    _respond(kit, "/page", headers=headers, text="<html></html>")
    result = _run_loop(kit, arguments, admission=admission)
    (proof,) = result.host_attestations
    assert (proof.producer_tool, proof.run_id, proof.worker_run_id, proof.verifier_call_id) == (
        TOOL, RUN, WORKER, "pv-call")
    assert (proof.check, proof.verdict, proof.evidence_call_ids) == (
        "missing_clickjacking_protection", verdict, ("pv-call.read",))
    (row,) = _finalized(kit, result, admission)
    assert (row.finding.verdict, row.assessment.assurance_tier, row.assessment.reason_code) == (
        verdict, "specialist_verifier", VERIFIER_ATTESTED)

    # Paired: the same tool not handed to the loop as trusted earns nothing.
    untrusted = make_kit()
    _respond(untrusted, "/page", headers=headers, text="<html></html>")
    plain = _run_loop(untrusted, arguments, admission=admission, trusted=False)
    assert plain.host_attestations == ()
    (unattested,) = _finalized(untrusted, plain, admission)
    assert (unattested.finding.verdict, unattested.assessment.reason_code) == (
        Verdict.REVIEW, VERIFIER_OUTCOME_UNATTESTED)


def test_review_outcome_is_never_attested(make_kit):
    kit = make_kit()
    _respond(kit, "/page", json={})
    result = _run_loop(kit, {"check": "cookie_missing_httponly", "url": PAGE}, admission="admit")
    assert [f.reason_code for f in result.findings] == ["NOT_OBSERVED"]
    assert result.host_attestations == ()


def test_artifact_root_is_per_call_and_a_reused_call_id_sends_nothing(make_kit):
    kit = make_kit()
    _respond(kit, "/page", headers=HTML, text="<html></html>")
    first = _verify(kit, check="missing_csp", url=PAGE)
    assert first.status is ToolStatus.OK
    again = kit.executor.execute(
        ToolCall("pv-1", TOOL, {"check": "missing_csp", "url": PAGE}),
        ToolContext(WORKER, "pv-1"),
    )
    assert again.status is not ToolStatus.OK and len(kit.target.requests) == 1


def test_published_finding_text_is_fixed_and_scoped(make_kit):
    """The tool writes the title and reason; PASS is scoped to this response (section 4.2)."""
    kit = make_kit()
    _respond(kit, "/page", headers={**HTML, "X-Frame-Options": "DENY"}, text="<html></html>")
    (finding,) = _verify(kit, check="missing_clickjacking_protection", url=PAGE).findings
    assert finding.verdict is Verdict.PASS and not finding.remediation
    assert any("이 요청에 대한 이 응답" in line for line in finding.limitations)
    assert Path(kit.root).is_dir()
