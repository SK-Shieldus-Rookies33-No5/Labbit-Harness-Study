"""Oracle catalog: pinned constants, recipes without target data, and the host re-check.

Contract owner: tools/builtin/oracle/catalog.py (design 5.4). If it breaks, a reviewer sees a
FAIL the recorded exchanges do not show, or the child process is told the real target.
Expected values are the constants of ptai 1.6.2 (engine/oracles.py, engine/http_identity.py)
and the design's catalog table, written out here and not read back from the module.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from oracle_records import PARAM, baseline, children, record, replay

from base_harness.tools.builtin.oracle import catalog
from base_harness.tools.builtin.oracle.catalog import (
    ORACLE_BUNDLES,
    ORACLE_KINDS,
    is_observed,
    kinds_for_bundles,
    param_value,
    replay_count,
    require_pinned_version,
    response_header,
)
from base_harness.worker_profiles import HOST_VERIFIER_TOOLS, PENTEST_ORACLE_TOOL

GATEWAY = "http://127.0.0.1:45123"
KINDS = sorted(ORACLE_KINDS)


def test_constants_are_those_of_the_pinned_ptai_version() -> None:
    assert catalog.PTAI_PINNED_VERSION == "1.6.2"
    assert catalog.SQLI_CONTEXTS == (
        ("ptaiZ%' OR '1'='1' -- ", "ptaiZ%' OR '1'='2' -- "),
        ("ptaiZ' OR '1'='1' -- ", "ptaiZ' OR '1'='2' -- "),
        ("ptaiZ') OR ('1'='1' -- ", "ptaiZ') OR ('1'='2' -- "),
    )
    assert catalog.REFLECT_TOKEN == "<ptaiRX9173>"
    assert catalog.CONTROL_VALUE == "ptaictlZ9173"
    assert catalog.PTAI_INSTALL_ID == "000000000000"
    assert catalog.REDIRECT_CANARY_VALUE == (
        "http://r.pentestai.xyz/static/7a3f9c21-4b08-4e11-9c02-000000000000.js/")
    assert catalog.REDIRECT_CANARY_MARK in catalog.REDIRECT_CANARY_VALUE
    assert dict(catalog.REPLAY_N) == {"safe": 2, "normal": 3}
    # The host-owned SSTI marker is the value of the expression and is not in the payload.
    assert catalog.SSTI_POLYGLOT == "${{104729*1299709}}"
    assert catalog.SSTI_MARKER == str(104729 * 1299709) == "136117223861"
    assert catalog.SSTI_MARKER not in catalog.SSTI_POLYGLOT


LOCATIONS, METHODS = ("query", "json_body", "form_body"), ("GET", "POST")


def test_catalog_table_matches_the_design() -> None:
    # One recorded method per location, and no other pairing.
    assert dict(catalog.LOCATION_METHODS) == {
        "query": "GET", "json_body": "POST", "form_body": "POST"}
    assert dict(catalog.BODY_MEDIA_TYPES) == {
        "json_body": "application/json", "form_body": "application/x-www-form-urlencoded"}
    table = {
        kind: (spec.bundle, spec.ptai_oracle, spec.receipt_kind, spec.check, spec.negative,
               spec.locations, spec.methods, spec.max_requests(2), spec.max_requests(3))
        for kind, spec in ORACLE_KINDS.items()
    }
    assert table == {
        "sqli": ("sqli", "sqli_boolean_blind", "idempotent_replay", "sqli", "review",
                 LOCATIONS, METHODS, 12, 18),
        "reflection": ("xss", "http_reflect", "unescaped_reflection", "unescaped_reflection",
                       "scoped_pass", LOCATIONS, METHODS, 2, 3),
        "open_redirect": ("redirect", "open_redirect", "idempotent_replay", "open_redirect",
                          "scoped_pass", LOCATIONS, METHODS, 2, 3),
        "ssti": ("injection", "ssti", "idempotent_replay", "ssti", "scoped_pass",
                 LOCATIONS, METHODS, 4, 6),
    }
    assert {name: kinds for name, kinds in ORACLE_BUNDLES.items()} == {
        "sqli": ("sqli",), "xss": ("reflection",), "redirect": ("open_redirect",),
        "injection": ("ssti",),
    }
    # Every bundle names catalog kinds, and every kind is in exactly its own bundle.
    for name, kinds in ORACLE_BUNDLES.items():
        assert all(ORACLE_KINDS[kind].bundle == name for kind in kinds)
    assert sorted(k for kinds in ORACLE_BUNDLES.values() for k in kinds) == KINDS
    # The loop may attest exactly the checks the catalog can emit.
    assert {spec.check for spec in ORACLE_KINDS.values()} == set(
        HOST_VERIFIER_TOOLS[PENTEST_ORACLE_TOOL].checks)
    # The reflection kind never decides the xss check.
    assert "xss" not in {spec.check for spec in ORACLE_KINDS.values()}


@pytest.mark.parametrize("kind", KINDS)
def test_limitation_and_impact_texts_are_scoped(kind: str) -> None:
    spec = ORACLE_KINDS[kind]
    text = spec.limitation_for("q", 3)
    assert "`q`" in text and "3회" in text and "한정됩니다" in text
    assert "{" not in text
    assert spec.confirmed_impact and spec.potential_impact and spec.remediation and spec.title
    assert spec.attack_requests_per_attempt >= 1
    assert len(spec.expected_values) * 3 == spec.max_requests(3)


def test_reflection_never_claims_script_execution() -> None:
    spec = ORACLE_KINDS["reflection"]
    assert "XSS" in spec.limitation and "증명되지 않습니다" in spec.limitation
    assert "reflected unescaped" in spec.confirmed_impact
    assert "script" not in spec.confirmed_impact.lower()
    assert "not observed" in spec.potential_impact


def test_recipes_hold_the_gateway_and_never_the_target() -> None:
    base = baseline()
    recipes = {kind: spec.build_recipe(base, GATEWAY, PARAM) for kind, spec in ORACLE_KINDS.items()}
    assert recipes == {
        "sqli": {"oracle": "sqli_boolean_blind", "url_template": f"{GATEWAY}/search?q={{payload}}"},
        "reflection": {"oracle": "http_reflect", "param": "q"},
        "open_redirect": {"oracle": "open_redirect", "param": "q"},
        "ssti": {"oracle": "ssti", "url": f"{GATEWAY}/search", "param": "q",
                 "polyglot": "${{104729*1299709}}", "marker": "136117223861"},
    }
    for kind, recipe in recipes.items():
        assert recipe["oracle"] == ORACLE_KINDS[kind].ptai_oracle
        text = repr(recipe)
        # Neither the real host nor the other query values reach the child.
        assert "shop.example" not in text and "page" not in text and "books" not in text
    # A parameter name is encoded where the recipe puts it into a URL.
    odd = ORACLE_KINDS["sqli"].build_recipe(base, GATEWAY + "/", "a b&c")
    assert odd["url_template"] == f"{GATEWAY}/search?a%20b%26c={{payload}}"


def test_record_readers_fail_closed() -> None:
    assert param_value(record("t", "v"), PARAM) == "v"
    assert param_value(record("t", None), PARAM) is None
    twice = [{"name": PARAM, "value": "a", "occurrence": 0},
             {"name": PARAM, "value": "b", "occurrence": 1}]
    assert param_value(record("t", query=twice), PARAM) is None
    assert param_value({"request": None}, PARAM) is None
    assert response_header(record("t", location="/x"), "LOCATION") == "/x"
    assert response_header(record("t", responded=False), "location") == ""
    assert is_observed(record("t"))
    for broken in (
        record("t", responded=False), record("t", truncated=True),
        record("t", error="ConnectError"), record("t", timeout=True), record("t", status=0),
        None, {},
    ):
        assert not is_observed(broken)


# --------------------------------------------------------------------------- witnesses


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("n", [2, 3])
def test_witness_confirms_the_signal_n_times_and_nothing_without_it(kind: str, n: int) -> None:
    spec = ORACLE_KINDS[kind]
    seen = spec.witness(children(spec, n, signal=True), replay(), PARAM, n)
    assert seen.confirmations == n
    per_attempt = spec.attack_requests_per_attempt + spec.control_requests_per_attempt
    assert len(seen.evidence_call_ids) == n * per_attempt
    assert len(set(seen.evidence_call_ids)) == len(seen.evidence_call_ids)

    clean = spec.witness(children(spec, n), replay(), PARAM, n)
    assert (clean.confirmations, clean.evidence_call_ids) == (0, ())
    assert spec.missing_values(children(spec, n), PARAM, n) == ()
    # No records at all: nothing is confirmed and every expected input is missing.
    assert spec.witness((), replay(), PARAM, n).confirmations == 0
    assert spec.missing_values((), PARAM, n) == spec.expected_values
    assert spec.missing_values(children(spec, n)[:-1], PARAM, n) != ()


@pytest.mark.parametrize("kind", KINDS)
def test_witness_reads_only_complete_exchanges_of_the_target_parameter(kind: str) -> None:
    spec = ORACLE_KINDS[kind]
    signal = children(spec, 3, signal=True)
    for change in ({"response": None}, {"execution": {"error": "ReadTimeout", "timeout": True}}):
        broken = tuple({**item, **change} for item in signal)
        assert spec.witness(broken, replay(), PARAM, 3).confirmations == 0
    cut = tuple(
        {**item, "response": {**item["response"],
                              "body": {**item["response"]["body"], "truncated": True}}}
        for item in signal
    )
    assert spec.witness(cut, replay(), PARAM, 3).confirmations == 0
    # The same responses to requests that carried the value in another parameter.
    assert spec.witness(signal, replay(), "page", 3).confirmations == 0


def test_sqli_witness_needs_a_longer_true_response_in_one_context() -> None:
    spec, n = ORACLE_KINDS["sqli"], 3
    (true_a, false_a), (true_b, false_b), _ = catalog.SQLI_CONTEXTS

    def pairs(true_value, false_value, true_body, false_body, *, status=200, count=n, start=0):
        out = []
        for index in range(count):
            out.append(record(f"t{start + index}", true_value, body=true_body, status=status))
            out.append(record(f"f{start + index}", false_value, body=false_body))
        return out

    assert spec.witness(pairs(true_a, false_a, "aaaa", "bb"), None, PARAM, n).confirmations == 3
    # Same length, shorter true response, equal bodies, or a non-200 status: no pair.
    for true_body, false_body, status in (
        ("ab", "cd", 200), ("a", "bbbb", 200), ("same", "same", 200), ("aaaa", "bb", 500),
    ):
        got = spec.witness(pairs(true_a, false_a, true_body, false_body, status=status),
                           None, PARAM, n)
        assert got.confirmations == 0
    # True of one context against false of another is not a pair.
    assert spec.witness(pairs(true_a, false_b, "aaaa", "bb"), None, PARAM, n).confirmations == 0
    # Two of three in one context and one in another is two, not three.
    mixed = pairs(true_a, false_a, "aaaa", "bb", count=2) + pairs(
        true_a, false_a, "same", "same", count=1, start=2) + pairs(
        true_b, false_b, "aaaa", "bb", count=1, start=3)
    got = spec.witness(mixed, None, PARAM, n)
    assert got.confirmations == 2 and got.evidence_call_ids == ("t0", "f0", "t1", "f1")


def test_reflection_witness_needs_the_raw_token_in_html_and_a_clean_baseline() -> None:
    spec, n, token = ORACLE_KINDS["reflection"], 2, catalog.REFLECT_TOKEN
    hit = [record(f"r{i}", token, body=f"<b>{token}</b>") for i in range(n)]
    assert spec.witness(hit, replay(), PARAM, n).confirmations == 2
    no_type = [record(f"r{i}", token, body=token, content_type="") for i in range(n)]
    assert spec.witness(no_type, replay(), PARAM, n).confirmations == 2
    for kwargs in (
        {"body": "<b>&lt;ptaiRX9173&gt;</b>"},  # escaped
        {"body": f"<b>{token}</b>", "content_type": "application/json"},
        {"body": f"<b>{token}</b>", "status": 404},
    ):
        records = [record(f"r{i}", token, **kwargs) for i in range(n)]
        assert spec.witness(records, replay(), PARAM, n).confirmations == 0
    # The baseline already holds the token, or was not observed: no control, no confirmation.
    assert spec.witness(hit, replay(body=f"<b>{token}</b>"), PARAM, n).confirmations == 0
    assert spec.witness(hit, None, PARAM, n).confirmations == 0
    assert spec.witness(hit, replay(truncated=True), PARAM, n).confirmations == 0


def test_open_redirect_witness_needs_the_canary_in_location_of_a_redirect() -> None:
    spec, n = ORACLE_KINDS["open_redirect"], 2
    value, mark = catalog.REDIRECT_CANARY_VALUE, catalog.REDIRECT_CANARY_MARK

    def records(**kwargs):
        return [record(f"r{i}", value, body="", **kwargs) for i in range(n)]

    for status in (301, 302, 303, 307, 308):
        got = spec.witness(records(status=status, location=f"http://{mark}/"), replay(), PARAM, n)
        assert got.confirmations == 2
    for kwargs in (
        {"status": 200, "location": f"http://{mark}/"},  # not a redirect
        {"status": 302, "location": "/login"},
        {"status": 302, "location": "http://r.pentestai.xyz/"},  # the host without the mark
        {"status": 302},
    ):
        assert spec.witness(records(**kwargs), replay(), PARAM, n).confirmations == 0
    redirecting = replay(status=302, location=f"http://{mark}/")
    hit = records(status=302, location=f"http://{mark}/")
    assert spec.witness(hit, redirecting, PARAM, n).confirmations == 0
    assert spec.witness(hit, None, PARAM, n).confirmations == 0


def test_ssti_witness_needs_the_marker_in_the_attack_response_only() -> None:
    spec, n = ORACLE_KINDS["ssti"], 2
    polyglot, control, marker = (
        catalog.SSTI_POLYGLOT, catalog.CONTROL_VALUE, catalog.SSTI_MARKER)

    def pairs(attack_body, control_body, **attack):
        out = []
        for index in range(n):
            out.append(record(f"a{index}", polyglot, body=attack_body, **attack))
            out.append(record(f"c{index}", control, body=control_body))
        return out

    assert spec.witness(pairs(f"$ {marker}", "hello"), replay(), PARAM, n).confirmations == 2
    # An error page that renders the marker is the signal of error-based injection.
    got = spec.witness(pairs(f"error near {marker}", "hello", status=500), replay(), PARAM, n)
    assert got.confirmations == 2 and got.evidence_call_ids == ("a0", "c0", "a1", "c1")
    # Echoed for the control too, or the payload echoed without evaluation.
    assert spec.witness(pairs(marker, marker), replay(), PARAM, n).confirmations == 0
    assert spec.witness(pairs(polyglot, "hello"), replay(), PARAM, n).confirmations == 0
    hit = pairs(marker, "hello")
    assert spec.witness(hit, replay(body=marker), PARAM, n).confirmations == 0
    assert spec.witness(hit, None, PARAM, n).confirmations == 0
    # Attack requests without their control requests are not pairs.
    assert spec.witness(hit[::2], replay(), PARAM, n).confirmations == 0


# --------------------------------------------------------------------------- selection


def test_bundles_select_kinds_and_reject_unknown_or_repeated_names() -> None:
    assert [spec.kind for spec in kinds_for_bundles(["xss"])] == ["reflection"]
    every = kinds_for_bundles(["injection", "redirect", "xss", "sqli"])
    assert [spec.kind for spec in every] == list(ORACLE_KINDS)  # catalog order
    for bad in ([], ["sqli", "sqli"], ["ssrf"], ["sqli", "access"]):
        with pytest.raises(ValueError, match="bundle"):
            kinds_for_bundles(bad)


def test_intensity_and_version_are_closed_sets() -> None:
    assert (replay_count("safe"), replay_count("normal")) == (2, 3)
    for bad in ("stealth", "aggressive", "", "NORMAL", None):
        with pytest.raises(ValueError, match="intensity"):
            replay_count(bad)
    require_pinned_version("1.6.2")
    for bad in ("1.6.3", "1.6", "", "dev"):
        with pytest.raises(ValueError, match="pinned"):
            require_pinned_version(bad)


@pytest.mark.parametrize("module", ["catalog", "verdict", "baseline"])
def test_pure_modules_import_no_network_process_or_file_api(module: str) -> None:
    source = Path(catalog.__file__).with_name(f"{module}.py").read_text(encoding="utf-8")
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "collections", "dataclasses", "json", "types", "typing",
                        "urllib", "base_harness"}


def test_param_value_of_a_request_with_a_body_is_read_from_that_body() -> None:
    """Contract: catalog.param_value, which every witness uses to tell an attack request from
    a control. If it breaks, a POST oracle run is judged from the wrong requests."""
    def post(content_type: str, text: str, **body) -> dict:
        return {"request": {
            "method": "POST", "query": [{"name": PARAM, "value": "from-query"}],
            "headers": [{"name": "content-type", "value": content_type}],
            "body": {"state": "captured", "text": text, "truncated": False, **body},
        }}

    assert param_value(post("application/json", '{"q": "<ptaiRX9173>", "page": 2}'), PARAM) == (
        "<ptaiRX9173>")
    assert param_value(post("application/json; charset=utf-8", '{"q": "v"}'), PARAM) == "v"
    form = "application/x-www-form-urlencoded"
    assert param_value(post(form, "page=2&q=a%20b%26c"), PARAM) == "a b&c"
    # Fail closed: never the query of a request that has a body, and never a guess.
    for unreadable in (
        post("application/json", '{"q": 5}'), post("application/json", '{"q": '),
        post("application/json", '["q"]'), post("application/json", '{"page": 2}'),
        post(form, "q=1&q=2"), post(form, "page=2"), post("text/plain", "q=1"),
        post("", '{"q": "v"}'), post("application/json", None),
    ):
        assert param_value(unreadable, PARAM) is None
    # A request without a body is read from its query as before.
    bodiless = post("application/json", "")
    bodiless["request"]["body"]["state"] = "not_applicable"
    assert param_value(bodiless, PARAM) == "from-query"
