"""Report-only rules for chronological finding occurrences (Iter42 RFC §1)."""

import json
from dataclasses import replace

import pytest

from base_harness.supersession import (
    REJECTED_SUBJECT,
    Occurrence,
    SubjectKey,
    SupersessionLink,
    build_links,
    occurrence,
    record_secrets,
    reproducible_from_public_rows,
    settled_superseded_ids,
    subject_key,
    verifier_subject,
)
from base_harness.types import (
    Finding,
    FindingAssessment,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)

SUBJECT = SubjectKey("headers", "https://example.test", "/profile", frozenset({"tab"}), None)
REVIEW = Occurrence(
    0,
    "v1",
    "i1",
    "worker",
    "REVIEW",
    "unassessed",
    "model",
    None,
    False,
    SUBJECT,
    ("https://example.test/profile?tab=1", "headers"),
    (),
)
PASS = replace(
    REVIEW,
    index=1,
    vulnerability_id="v2",
    intent_id="i2",
    verdict="PASS",
    assurance_tier="specialist_verifier",
    producer_kind="verifier",
)


@pytest.mark.parametrize(
    ("changes", "linked"),
    [
        ({}, True),
        ({"disputed": True}, False),
        ({"assurance_tier": "llm_assessed"}, False),
        ({"verdict": "FAIL", "assurance_tier": "llm_assessed"}, True),
        ({"index": 0}, False),
        ({"subject": replace(SUBJECT, authenticated=False)}, False),
        ({"subject": replace(SUBJECT, parameters=frozenset({"other"}))}, False),
        ({"subject": replace(SUBJECT, family="cors")}, False),
    ],
)
def test_settled_review(changes, linked):
    expected = (SupersessionLink("v1", "v2", "settled", "host_subject"),) if linked else ()
    assert build_links((REVIEW, replace(PASS, **changes))) == expected


def test_demoted_failure_requires_a_later_failure_and_keeps_first_link():
    first = replace(REVIEW, proposed_verdict="FAIL")
    failure = replace(PASS, index=2, vulnerability_id="v3", verdict="FAIL")
    expected = (SupersessionLink("v1", "v3", "settled", "host_subject"),)
    assert build_links((first, PASS)) == ()
    assert build_links((first, PASS, failure)) == expected
    assert (
        build_links((first, PASS, failure, replace(failure, index=3, vulnerability_id="v4")))
        == expected
    )


def test_unknown_parameters_need_an_answered_retry_or_exact_claim():
    source = replace(REVIEW, subject=replace(SUBJECT, parameters=None))
    later = replace(PASS, claim_key=None)
    assert build_links((source, later)) == ()
    assert build_links((source, replace(later, retry_chain=("i1",)))) == (
        SupersessionLink("v1", "v2", "settled", "answered_retry"),
    )
    assert build_links((source, PASS)) == (SupersessionLink("v1", "v2", "settled", "exact_claim"),)


def test_open_restatements_point_to_newest_and_do_not_preempt_a_later_settlement():
    second = replace(REVIEW, index=1, vulnerability_id="v2")
    third = replace(REVIEW, index=2, vulnerability_id="v3")
    assert build_links((REVIEW, second, third)) == (
        SupersessionLink("v1", "v3", "restated", "host_subject"),
        SupersessionLink("v2", "v3", "restated", "host_subject"),
    )
    settled = replace(PASS, index=2, vulnerability_id="v3")
    assert build_links((REVIEW, second, settled)) == (
        SupersessionLink("v1", "v3", "settled", "host_subject"),
        SupersessionLink("v2", "v3", "settled", "host_subject"),
    )


def _record(target, *, check="sqli", producer="model", tool="report_finding", collection=None):
    finding = Finding(check, Verdict.REVIEW, "", target, "", collection=collection)
    assessment = FindingAssessment("unassessed", "R", producer, tool, "call", "worker", 0, "")
    return VulnerabilityRecord(
        "v", "run", "i", "worker", finding, VulnerabilityStatus.REVIEW, assessment=assessment
    )


def test_stamp_requires_both_host_producer_fields_and_a_well_formed_subject():
    stamp = {
        "origin": "https://EXAMPLE.test",
        "route": "/account/",
        "parameters": [],
        "authenticated": True,
    }
    row = _record("https://other.test/log?x=", producer="verifier", tool="pentest_oracle")
    assert subject_key(row, host_family="sqli", stamp=stamp) == SubjectKey(
        "sqli", "https://example.test", "/account", frozenset(), True
    )
    fallback = SubjectKey("sqli", "https://other.test", "/log", frozenset({"x"}), None)
    for fields in ({"producer_kind": "model"}, {"producer_tool": "report_finding"}):
        altered = replace(row, assessment=replace(row.assessment, **fields))
        assert subject_key(altered, host_family="sqli", stamp=stamp) == fallback
    assert subject_key(row, host_family="sqli") == fallback
    for change in (
        {"parameters": "x"},
        {"authenticated": 1},
        {"route": "//x?y"},
        {"origin": "https://example.test/route"},
    ):
        assert subject_key(row, host_family="sqli", stamp=stamp | change) is None


def test_a_subject_in_the_finding_collection_is_never_read():
    """BLOCK 1 (Astra 6.2 on cf97f27): the subject is host-private. A `collection.subject`
    (model-written, or left by an older build) neither narrows nor widens the key, also on a
    verifier row of a registered stamping tool."""
    planted = {"origin": "https://example.test", "route": "/account", "parameters": [],
               "authenticated": True}
    row = _record("https://other.test/log?x=", producer="verifier", tool="pentest_oracle",
                  collection={"subject": planted})
    assert subject_key(row, host_family="sqli") == SubjectKey(
        "sqli", "https://other.test", "/log", frozenset({"x"}), None
    )


@pytest.mark.parametrize(
    "target",
    [
        "BOLA case",
        "https://example.test/a extra",
        "/relative",
        "http://[",
        "https://a:bad/",
    ],
)
def test_unusable_targets_have_no_subject_or_exact_claim(target):
    item = occurrence(0, _record(target), host_family="", retry_chain=())
    assert item.subject is None and item.claim_key is None


def test_legacy_or_ambiguous_occurrence_and_later_doubt():
    row = _record("https://EXAMPLE.test/doc/")
    assert occurrence(0, replace(row, assessment=None), host_family="", retry_chain=()) is None
    assert subject_key(row, host_family="bola") is None
    assert build_links((PASS, replace(REVIEW, index=2))) == ()


def test_exact_claim_may_span_model_and_verifier_check_namespaces():
    source = replace(REVIEW, subject=replace(SUBJECT, family="check:headers"))
    assert build_links((source, PASS)) == (SupersessionLink("v1", "v2", "settled", "exact_claim"),)


# --------------------------------------------------------------------------- Iter42 slice 1 wiring
# Expected stamps are written from RFC §1.3 (origin, route, parameters, authenticated) and the
# verifier call inputs; links from the M1 subset rule of §1.4.


def test_verifier_subject_keeps_origin_route_and_named_parameters_only():
    stamp = verifier_subject(
        "https://Shop.Example:8443/api/search/?q=secret&page=2#frag", ["q"], authenticated=False,
    )
    assert stamp == {
        "origin": "https://shop.example:8443", "route": "/api/search",
        "parameters": ["q"], "authenticated": False,
    }
    assert verifier_subject("https://shop.example/", (), authenticated=True) == {
        "origin": "https://shop.example", "route": "/", "parameters": [], "authenticated": True,
    }
    unknown = verifier_subject("https://shop.example/a", None, authenticated=None)
    assert unknown["parameters"] is None and unknown["authenticated"] is None
    # Duplicates fold, order is canonical.
    assert verifier_subject("https://s.test/a", ["b", "a", "b"], authenticated=True)[
        "parameters"] == ["a", "b"]
    for url, names in (("BOLA case", ["q"]), ("/relative", ["q"]), ("https://s.test/a", [""]),
                       ("https://s.test/a", [1])):
        assert verifier_subject(url, names, authenticated=True) == REJECTED_SUBJECT


def test_a_stamp_survives_a_json_round_trip_and_reads_back_as_the_subject_key():
    stamp = json.loads(json.dumps(
        verifier_subject("https://shop.example/api/search?q=1", ["q"], authenticated=True)))
    row = _record("https://shop.example/elsewhere", producer="verifier",
                  tool="sqlmap_sqli_scan")
    assert subject_key(row, host_family="", stamp=stamp) == SubjectKey(
        "sqli", "https://shop.example", "/api/search", frozenset({"q"}), True)


def _settled(target, *, vid):
    finding = Finding("sqli", Verdict.FAIL, "", target, "")
    assessment = FindingAssessment(
        "specialist_verifier", "R", "verifier", "sqlmap_sqli_scan", "call", "worker", 0, "")
    return VulnerabilityRecord(
        vid, "run", "i2", "worker", finding, VulnerabilityStatus.OPEN, assessment=assessment)


@pytest.mark.parametrize(("stamped", "linked"), [
    (None, True),       # no stamp: the target URL's query names {q, id} stand in (over-wide)
    (["id"], False),    # the scan named only "id": the REVIEW about "q" stays open
    (["q"], True),      # the scan named "q": M1 host subject
])
def test_a_verifier_stamp_narrows_the_subject_to_the_tested_parameter(stamped, linked):
    review = replace(_record("https://shop.example/search?q=1"), vulnerability_id="v1")
    scan_url = "https://shop.example/search?q=1&id=2"
    stamp = None if stamped is None else verifier_subject(scan_url, stamped, authenticated=False)
    later = _settled(scan_url, vid="v2")
    occurrences = [occurrence(0, review, host_family="", retry_chain=()),
                   occurrence(1, later, host_family="", retry_chain=(), stamp=stamp)]
    expected = (SupersessionLink("v1", "v2", "settled", "host_subject"),) if linked else ()
    assert build_links(occurrences) == expected


def test_only_settled_links_count_as_superseded():
    links = (
        SupersessionLink("v1", "v3", "settled", "host_subject"),
        SupersessionLink("v2", "v3", "restated", "host_subject"),
    )
    assert settled_superseded_ids(links) == frozenset({"v1"})
    assert settled_superseded_ids(()) == frozenset()


# --------------------------------------------------------------------------- credential guard
# BLOCK 2 (Astra 6.2 on cf97f27): a subject never holds a credential. Each refused route is
# paired with the same shape without the credential, so an implementation that drops every
# subject fails too.

CREDENTIAL_ROUTES = [
    "/api/accounts/Bearer%20eyJhbGciOiJIUzI1NiJ9.e30.c2ln",   # auth scheme and token
    "/share/access_token=sk-live-0123456789abcdef",            # credential key and value
    "/cart;jsessionid=0123456789ABCDEF",                        # matrix session segment
    "/files/%5Bmasked%5D",                                       # an already-redacted segment
]


@pytest.mark.parametrize("route", CREDENTIAL_ROUTES)
def test_a_route_with_a_recognized_credential_gives_no_stamp_and_no_key(route):
    assert verifier_subject("https://bank.test" + route, (), authenticated=True) == REJECTED_SUBJECT
    stamp = {"origin": "https://bank.test", "route": route, "parameters": [],
             "authenticated": True}
    row = _record("BOLA case", check="bola", producer="verifier", tool="bola_verify_case")
    assert subject_key(row, host_family="bola", stamp=stamp) is None
    # The same credential in a model row's target URL: no subject either.
    assert subject_key(_record("https://bank.test" + route), host_family="sqli") is None


def test_the_credential_free_twin_keeps_its_stamp_and_key():
    stamp = verifier_subject("https://bank.test/api/accounts/A1", (), authenticated=True)
    assert stamp == {"origin": "https://bank.test", "route": "/api/accounts/A1",
                     "parameters": [], "authenticated": True}
    row = _record("BOLA case", check="bola", producer="verifier", tool="bola_verify_case")
    assert subject_key(row, host_family="bola", stamp=stamp) == SubjectKey(
        "bola", "https://bank.test", "/api/accounts/A1", frozenset(), True)
    assert subject_key(_record("https://bank.test/api/accounts/A1?q=1"), host_family="sqli") == (
        SubjectKey("sqli", "https://bank.test", "/api/accounts/A1", frozenset({"q"}), None))


def test_an_observed_credential_value_drops_the_stamp_only_when_the_caller_names_it():
    url = "https://bank.test/api/accounts/session-token-for-bob"
    assert verifier_subject(url, (), authenticated=True)["route"] == (
        "/api/accounts/session-token-for-bob")
    assert verifier_subject(url, (), authenticated=True,
                            secrets=("session-token-for-bob",)) == REJECTED_SUBJECT
    # Percent-encoding does not hide it.
    encoded = "https://bank.test/api/accounts/session%2Dtoken%2Dfor%2Dbob"
    assert verifier_subject(encoded, (), authenticated=True,
                            secrets=("session-token-for-bob",)) == REJECTED_SUBJECT


def test_a_parameter_name_carrying_a_credential_gives_no_stamp():
    assert verifier_subject(
        "https://s.test/a", ["token=abcdef0123"], authenticated=False) == REJECTED_SUBJECT
    assert verifier_subject("https://s.test/a", ["token"], authenticated=False)[
        "parameters"] == ["token"]


def test_only_runs_without_stamping_verifier_rows_recompute_from_public_rows():
    """run_db warns on a restore whose public rows recompute other links. A stamping verifier's
    subject is host-private, so such a run is not recomputable and must not warn; a model-only
    run still is (the twin keeps the warning reachable)."""
    model_row = _record("https://s.test/a")
    verifier_row = _record("https://s.test/a", producer="verifier", tool="sqlmap_sqli_scan")
    other_verifier = _record("https://s.test/a", producer="verifier", tool="sqli_verify")
    assert reproducible_from_public_rows([model_row, other_verifier])
    assert not reproducible_from_public_rows([model_row, verifier_row])
    assert reproducible_from_public_rows([replace(verifier_row, assessment=None)])


# --------------------------------------------------------------------------- rejection vs absence
# BLOCK (Astra 6.2 on d2db46b): a producer's refusal and "no subject" were both None, so
# `subject_key` rebuilt the refused route from `finding.target`; the host was lower-cased before
# the credential check, and observed credentials shorter than four characters were never
# harvested. Each refused case is paired with a credential-free twin that keeps its subject.


def test_a_rejected_stamp_never_falls_back_to_the_target_but_absence_does():
    row = _record("https://bank.test/share/opaque-share-key/view", check="xss",
                  producer="verifier", tool="xss_verify_reflected")
    fallback = SubjectKey("xss", "https://bank.test", "/share/opaque-share-key/view", None, None)
    assert subject_key(row, host_family="", stamp=None) == fallback          # absence
    assert subject_key(row, host_family="", stamp=REJECTED_SUBJECT) is None  # refusal
    assert occurrence(0, row, host_family="", retry_chain=(),
                      stamp=REJECTED_SUBJECT).subject is None


@pytest.mark.parametrize(("url", "secret"), [
    ("https://AbCdEf42.bank.test/a", "abcdef42"),     # observed lower, host written mixed
    ("https://abcdef42.bank.test/a", "AbCdEf42"),     # observed mixed, host lower-cased
    ("https://bank.test/api/k9/a", "k9"),             # short value as a whole path segment
    ("https://k9.bank.test/a", "K9"),                 # short value as a host label, any case
    ("https://bank.test/api/x", "x"),                 # one character
])
def test_a_mixed_case_or_short_observed_credential_rejects_the_subject(url, secret):
    assert verifier_subject(url, (), authenticated=True, secrets=(secret,)) == REJECTED_SUBJECT
    assert verifier_subject(url, (), authenticated=True, secrets=("unrelated-value",))[
        "route"] == url.split(".test", 1)[1]


def test_a_short_observed_credential_matches_only_as_a_whole_token():
    for url in ("https://bank.test/api/k99/a", "https://bank.test/api/ak9/a",
                "https://k9x.bank.test/a"):
        assert isinstance(verifier_subject(url, (), authenticated=True, secrets=("k9",)), dict)


def test_an_upper_case_redaction_marker_rejects_the_subject():
    assert verifier_subject("https://bank.test/files/%5BMASKED%5D", (),
                            authenticated=True) == REJECTED_SUBJECT
    assert verifier_subject("https://bank.test/files/masked", (), authenticated=True)[
        "route"] == "/files/masked"


def test_the_target_fallback_checks_the_raw_target_as_well_as_its_kept_parts():
    # The query value is not kept in the key, but the raw target names a credential.
    leaked = _record("https://bank.test/api/a?access_token=sk-live-0123456789abcdef")
    assert subject_key(leaked, host_family="sqli") is None
    twin = _record("https://bank.test/api/a?page=2")
    assert subject_key(twin, host_family="sqli") == SubjectKey(
        "sqli", "https://bank.test", "/api/a", frozenset({"page"}), None)
    stamp = {"origin": "https://bank.test", "route": "/files/[MASKED]", "parameters": [],
             "authenticated": True}
    verifier = _record("BOLA case", check="bola", producer="verifier", tool="bola_verify_case")
    assert subject_key(verifier, host_family="bola", stamp=stamp) is None
    assert subject_key(verifier, host_family="bola", stamp=stamp | {"route": "/files/a"}) == (
        SubjectKey("bola", "https://bank.test", "/files/a", frozenset(), True))


def test_record_secrets_keep_short_observed_values():
    record = {"request": {"url": "https://bank.test/a?api_key=z1", "headers": [
        {"name": "Cookie", "value": "sid=k9; theme=dark"},
        {"name": "X-Api-Key", "value": "Q"},
    ]}, "response": {"headers": [{"name": "Set-Cookie", "value": "t=ab; HttpOnly"}]}}
    secrets = record_secrets([record])
    assert {"k9", "dark", "Q", "ab", "z1"} <= set(secrets)


@pytest.mark.parametrize("header", [
    {"name": "Cookie", "value": 'theme=dark; session="quoted-cookie-value-42"'},
    {"name": "Set-Cookie", "value": 'session="quoted-cookie-value-42"; HttpOnly'},
])
def test_a_quoted_cookie_value_is_harvested_without_its_quotes(header):
    # Astra 6.2 on e1f57c8: the quoted value kept its quotes, so the bare value in a route
    # or a host went unmatched.
    section = "response" if header["name"] == "Set-Cookie" else "request"
    record = {section: {"headers": [header]}}
    secrets = record_secrets([record])
    assert "quoted-cookie-value-42" in secrets
    for url in ("https://bank.test/u/quoted-cookie-value-42/a",
                "https://QUOTED-COOKIE-VALUE-42.bank.test/a"):
        assert verifier_subject(url, (), authenticated=True, secrets=secrets) == REJECTED_SUBJECT
    assert verifier_subject("https://bank.test/u/11/a", (), authenticated=True,
                            secrets=secrets)["route"] == "/u/11/a"
