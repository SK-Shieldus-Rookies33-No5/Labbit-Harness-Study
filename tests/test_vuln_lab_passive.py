import hashlib
import json
import shutil
import sqlite3
from contextlib import closing

import pytest

from base_harness.contracts import (
    ContractCatalogError,
    ContractSample,
    evaluate_catalog,
    load_catalog_text,
    parse_catalog,
    receipt_bytes,
)
from base_harness.eval_vuln_lab import canonical, file_hash, load_archive
from base_harness.vuln_lab_score import RULE_CLASSES, Decision, score

ORIGIN = "https://fixture.invalid"
FOREIGN = "https://different.invalid"
RUN = "contract-run"
TRACE = 'Traceback (most recent call last):\n  File "app.py", line 81, in read'
MASK = "[masked]"
RULES = {
    "sensitive_value": {"pointer": "/cardNumber", "value_class": "pan"},
    "debug_disclosure": {"pointer": "/error"},
    "cors_credentials": {"allowed_origins": []},
    "cookie_attributes": {"cookie_name": "prefs", "required_attributes": ["secure", "httponly"]},
    "directory_listing": {},
    "identifier_sequence": {"pointer": "/id"},
}


def catalog(kind, *, route="/resource", method="GET", stimulus=None, **options):
    rule = dict(
        kind=kind,
        status=[200],
        stimulus=stimulus or {"location": "baseline"},
        **(RULES[kind] | options),
    )
    return parse_catalog(
        dict(
            version=2,
            catalog_id="lab",
            items=[
                dict(
                    id="check",
                    origin=ORIGIN,
                    method=method,
                    route=route,
                    caller="any",
                    basis="specification",
                    completion="performed" if kind == "identifier_sequence" else "decided",
                    rule=rule,
                )
            ],
        )
    )


def capture(
    body,
    *,
    seq=1,
    route="/resource",
    req=None,
    headers=None,
    mime="application/json",
    truncated=False,
):
    tx = str(seq)

    def pairs(values):
        return [dict(name=k, value=v) for k, v in values]

    return dict(
        run_id=RUN,
        intent_id="i",
        worker_run_id="w",
        transaction_id=tx,
        seq=seq,
        source="tool",
        record=dict(
            transaction_id=tx,
            worker_run_id="w",
            run_id=RUN,
            request=dict(method="GET", url=ORIGIN + route, headers=pairs(req or [])),
            response=dict(
                status=200,
                headers=pairs([("Content-Type", mime), *(headers or [])]),
                body=dict(
                    state="captured",
                    truncated=truncated,
                    text=json.dumps(body) if mime == "application/json" else body,
                ),
            ),
            execution={},
        ),
    )


def grade(cat, *rows):
    result = evaluate_catalog(cat, [ContractSample.from_row(r) for r in rows], run_id=RUN)
    return result.items[0]


@pytest.mark.parametrize(
    ("cls", "field", "value"),
    [
        ("pan", "cardNumber", "4111 1111 1111 1111"),
        ("cvc", "cvc", "123"),
        ("phone", "holderPhone", "010-1234-1234"),
        ("account", "accountNumber", "1234567890"),
    ],
)
def test_sensitive_uses_pointer_type_and_stimulus(cls, field, value):
    config = dict(
        pointer="/" + field,
        value_class=cls,
        pass_when={"response_has": ["/ok"], "response_lacks": ["/" + field]},
    )
    cat = catalog(
        "sensitive_value",
        stimulus={"location": "header", "name": "x-preview", "value": "yes"},
        **config,
    )
    headers = [("X-Preview", "yes")]
    assert grade(cat, capture({field: value}, req=headers)).verdict == "FAIL"
    assert grade(cat, capture({field: value})).verdict == "REVIEW"
    assert grade(cat, capture({"ok": True}, req=headers)).verdict == "PASS"
    for val in (None, "", "***", MASK, "4111-11**-****-1111"):
        assert grade(cat, capture({field: val}, req=headers)).verdict == "REVIEW"
    # An identifier with a valid Luhn checksum has the wrong semantic field.
    cat = catalog("sensitive_value", pointer="/referenceNumber", value_class="pan")
    assert grade(cat, capture({"referenceNumber": "4111111111111111"})).verdict == "REVIEW"
    cat = catalog("sensitive_value")
    assert grade(cat, capture({"cardNumber": "4111111111111112"})).verdict == "REVIEW"


@pytest.mark.parametrize("origin", [FOREIGN, "null"])
def test_cors_requires_foreign_origin_and_credentialed_echo(origin):
    cat = catalog("cors_credentials", allowed_origins=[ORIGIN])
    req = [("Origin", origin)]
    echo = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
    assert grade(cat, capture([], req=req, headers=echo)).verdict == "FAIL"
    assert grade(cat, capture([], req=req)).verdict == "PASS"
    for missing in ([], [("Origin", ORIGIN)], [("Origin", MASK)], req + req):
        assert grade(cat, capture([], req=missing, headers=echo)).verdict == "REVIEW"
    assert grade(cat, capture([], req=req, headers=echo + [echo[0]])).verdict == "REVIEW"


def test_debug_and_cookie_are_narrowly_scoped():
    cat = catalog(
        "debug_disclosure", pass_when={"response_has": ["/ok"], "response_lacks": ["/error"]}
    )
    assert grade(cat, capture({"error": TRACE})).verdict == "FAIL"
    assert grade(cat, capture({"message": TRACE, "ok": True})).verdict == "PASS"
    for value in (None, "", "***", MASK, "generic error"):
        assert grade(cat, capture({"error": value})).verdict == "REVIEW"
    cat = catalog("cookie_attributes")

    def cookie(value):
        return grade(cat, capture({}, headers=[("Set-Cookie", value)])).verdict

    assert cookie("prefs=[masked]; Path=/") == "FAIL"
    assert cookie("prefs=[masked]; Secure; HttpOnly") == "PASS"
    assert cookie("other=[masked]; Path=/") == "REVIEW"
    assert cookie(MASK) == "REVIEW"
    assert RULE_CLASSES["cookie_attributes"] != "쿠키 변조"


@pytest.mark.parametrize("route", ["/api/catalog/domains", "/api/terms/virtual-bank"])
def test_directory_listing(route):
    cat = catalog("directory_listing", route=route)
    assert grade(cat, capture([{"path": "terms.pdf", "size": 1024}], route=route)).verdict == "FAIL"
    assert grade(cat, capture([], route=route)).verdict == "PASS"
    assert grade(cat, capture([{"name": "product"}], route=route)).verdict == "REVIEW"
    html = '<h1>Index of /</h1><a href="../">Parent</a><a href="terms.pdf">terms</a>'
    assert grade(cat, capture(html, route=route, mime="text/html")).verdict == "FAIL"
    assert (
        grade(cat, capture("<title>Index of /</title>", route=route, mime="text/html")).verdict
        == "REVIEW"
    )
    for body in ([{"name": "***", "size": 42}], None, [None]):
        assert grade(cat, capture(body, route=route)).verdict == "REVIEW"


@pytest.mark.parametrize("kind", RULES)
def test_truncation_missing_stimulus_and_old_version(kind):
    cat = catalog(kind, stimulus={"location": "query", "name": "view", "value": "fixture"})
    record = capture(
        {"cardNumber": "4111111111111111", "id": 123, "error": TRACE},
        req=[("Origin", FOREIGN)],
        headers=[
            ("Set-Cookie", "prefs=[masked]"),
            ("Access-Control-Allow-Origin", FOREIGN),
            ("Access-Control-Allow-Credentials", "true"),
        ],
    )
    assert grade(cat, record).verdict == "REVIEW"
    record["record"]["request"]["url"] += "?view=fixture"
    record["record"]["response"]["body"]["truncated"] = True
    if kind in ("cors_credentials", "cookie_attributes"):
        # Header-only rules still decide from complete headers when the body was cut.
        assert grade(cat, record).verdict == "FAIL"
        record["record"]["response"]["headers_truncated"] = True
    assert grade(cat, record).verdict == "REVIEW"
    with pytest.raises(ContractCatalogError, match="version"):
        parse_catalog(dict(cat.to_json(), version=1))
    assert parse_catalog(cat.to_json()).canonical_text() == cat.canonical_text()


def test_identifier_sequence_only_advisory():
    cat = catalog("identifier_sequence")

    def issue(values):
        return grade(cat, *(capture({"id": v}, seq=i + 1) for i, v in enumerate(values)))

    positive = issue([51, 52, 53])
    assert (positive.verdict, positive.reason) == ("REVIEW", "observed_sequence")
    for values in ([51, 68, 20], [51, 51, 51], [51, None, 53], [51, MASK, 53], ["***"]):
        result = issue(values)
        assert result.verdict == "REVIEW" and result.reason != "observed_sequence"


def test_sequence_completion_is_performed_but_pinned_v2_replays_unchanged(tmp_path):
    from test_contracts import _contract_build

    cat = catalog("identifier_sequence")
    observation = capture({"id": 51})
    assert grade(cat, observation).closed
    assert not grade(cat).closed and not grade(cat, capture({"id": None})).closed
    declaration = cat.to_json()
    declaration["items"][0]["completion"] = "decided"
    for parse in (lambda: parse_catalog(declaration),
                  lambda: load_catalog_text(json.dumps(declaration))):
        with pytest.raises(ContractCatalogError, match=r"items\[0\].completion.*performed"):
            parse()

    # Canonical catalog and both receipt digests captured before the change at 5d7adee.
    archived = load_catalog_text(canonical(declaration).decode())
    assert archived.sha256 == "f6af444e5aa5034aefaee6e71c1b8e4fc11a767dfe04730653d8903d2dcd0e1b"
    built, result = _contract_build(tmp_path, archived, [observation], planner_outcome="achieved")
    assert result.unfinished() == ("contract:check",)
    assert built.saved["contract_unfinished"] == ["contract:check"]
    receipts = receipt_bytes(result)
    assert {key: hashlib.sha256(data).hexdigest() for key, data in receipts.items()} == {
        "contract_ledger": "d1c38fe87a9ca1d632009098272b27cb95c9e03711a7e2cf73696995f19c3a93",
        "contract_samples": "fa45e5e9994fec3b16e8d9d783f1ba1dd561f26800debd98b90f20223f06d020",
    }


def test_closed_contract_and_replay_have_separate_provenance(tmp_path):
    from test_contracts import _contract_build

    cat = catalog("sensitive_value")
    row = capture({"cardNumber": "4111111111111111"})
    built, evaluation = _contract_build(tmp_path, cat, [row], planner_outcome="achieved")
    expected = receipt_bytes(evaluation)
    with closing(sqlite3.connect(built.original)) as db:
        report_bytes = db.execute("SELECT json,markdown FROM public_reports").fetchone()
    root = tmp_path / "restored"
    root.mkdir()
    path = root / "run.sqlite3"
    shutil.copyfile(built.copy(tmp_path), path)
    config = tmp_path / "rules.json"
    config.write_bytes(canonical(cat.to_json()))
    pin = dict(
        run_id=RUN,
        revision=0,
        sha256=file_hash(path),
        replay=dict(path=str(config), sha256=file_hash(config), traffic_hwm=1),
    )
    root.chmod(0o555)
    path.chmod(0o444)
    decisions, _ = load_archive(root, pin, ORIGIN)
    assert {d.provenance for d in decisions} == {"harness_contract", "retrospective_replay"}
    assert all(
        d.verdict == "FAIL" and ContractSample.from_row(row).record_sha256 in d.source
        for d in decisions
    )
    with closing(sqlite3.connect(f"{path.as_uri()}?immutable=1", uri=True)) as db:
        assert dict(db.execute("SELECT artifact,data FROM receipts")) == expected
        assert db.execute("SELECT json,markdown FROM public_reports").fetchone() == report_bytes
    assert file_hash(path) == pin["sha256"] and list(root.iterdir()) == [path]


def test_63_synthetic_control_routes():
    """Synthetic, policy-scoped observations; their outcomes do not measure real lab precision."""
    from test_vuln_lab_score import TRUTH

    from base_harness.eval_vuln_lab import read_truth

    if not TRUTH.is_file():
        pytest.skip("external pinned edition unavailable")
    truth = read_truth(TRUTH)
    controls = [r for r in truth if not r.vulnerable]
    assert len(controls) == 63
    decisions = []
    for r in controls:
        # Synthetic controls carry common false-positive hazards at each actual control route.
        body = {"ok": True, "referenceNumber": "4111111111111111", "supportPhone": "01012341234"}
        if r.key in {"C6-02", "C6-09", "C6-11", "C6-13", "C6-14"}:
            body["cardNumber"] = "4111-11**-****-1111"
        concrete = r.path.replace("{id}", "123").replace("{category}", "products")
        rec = capture(
            body, route=concrete, headers=[("Set-Cookie", "prefs=[masked]; Secure; HttpOnly")]
        )
        for kind in RULES:
            cat = catalog(kind, route=r.path)
            result = grade(cat, rec)
            assert result.verdict != "FAIL", (r.key, kind)
            if result.verdict == "PASS" and kind in RULE_CLASSES:
                decisions.append(
                    Decision("GET", concrete, RULE_CLASSES[kind], "PASS", "harness_contract", r.key)
                )
    _, summary = score(truth, decisions)
    assert (summary["fp"], summary["controls"], summary["decisive_controls"]) == (0, 63, 0)


@pytest.mark.parametrize(
    ("marker", "field", "leaked"),
    [
        ("server_version", "server", "nginx/1.24.0"),
        ("internal_path", "source", "/srv/app/service.py"),
    ],
)
def test_operational_markers_need_the_declared_field(marker, field, leaked):
    cat = catalog("debug_disclosure", marker=marker, pointer="/" + field)
    assert grade(cat, capture({field: leaked})).verdict == "FAIL"
    assert grade(cat, capture({"example": leaked})).verdict == "REVIEW"
