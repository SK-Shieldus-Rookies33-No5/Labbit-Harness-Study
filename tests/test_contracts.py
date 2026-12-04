"""Host contract checks (Phase 1): catalog schema, durable-record grading, settlement, admission.

Expected values come from the lock list (05-mythos-review-of-neon.md L1-L12) and from the frozen
consultation probe archive rows in tests/fixtures/contracts. Offline: no model, no network except
the loopback fixture server of the single end-to-end case.
"""

from __future__ import annotations

import copy
import csv
import hashlib
import io
import json
import shutil
import sqlite3
from contextlib import closing
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
from jsonschema import Draft202012Validator

from base_harness import contract_cli, contracts, run_worker
from base_harness.bola_post_gate import prepared_request_digest as reference_digest
from base_harness.contracts import (
    PRODUCER_NOT_ADMITTED,
    ContractCatalogError,
    ContractRunner,
    ContractSample,
    admit_worker_finding,
    evaluate_catalog,
    leaf_pointers,
    load_catalog_text,
    parse_catalog,
    receipt_bytes,
    route_matches,
    wire_exact,
)
from base_harness.redaction import MASK, is_sensitive_name, sanitize_output_text
from base_harness.run_db import NAME, RunDB
from base_harness.run_plan import ExperimentError, load_experiment, run_experiment
from base_harness.server.api import _HttpApiError, _parse_start_run
from base_harness.settlement import (
    CONTRACT_ARTIFACTS,
    CONTRACT_LEDGER_ARTIFACT,
    CONTRACT_LEDGER_COLUMNS,
    CONTRACT_SAMPLES_ARTIFACT,
    CONTRACT_SAMPLES_COLUMNS,
    Criteria,
    Rule,
    SettlementStore,
    canonical,
    contract_catalog_attempt,
    contract_rules,
)
from base_harness.tools.builtin.common import api_checks, api_lifecycle
from base_harness.types import (
    Finding,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    ToolCall,
    ToolResult,
    ToolStatus,
    Verdict,
)
from tests.support.contract_legacy_result import legacy_renderings

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures" / "contracts"
PROBE = json.loads((FIXTURES / "consultation_dc01_rows.json").read_text(encoding="utf-8"))
PROBE_RUN = PROBE["rows"][0]["run_id"]
ORIGIN = "https://bank.ctype.cloud"
ROUTE = "/api/document-center/consultations"

DC01 = {
    "id": "DC-01", "title": "Consultation topic is required", "origin": ORIGIN,
    "method": "POST", "route": ROUTE, "caller": "anonymous", "basis": "specification",
    "completion": "decided",
    "rule": {
        "kind": "key_omission_status", "omit": "/topic",
        "accepted": {"status": [200, 201]},
        "pass_when": {"status": [400, 422]},
        "fail_when": {"status": [200, 201]},
    },
}


def catalog(*items, claim=None, catalog_id="lab"):
    doc = {"version": 1, "catalog_id": catalog_id, "items": [copy.deepcopy(i) for i in items]}
    if claim is not None:
        doc["planner_claim"] = claim
    return doc


def probe_rows():
    rows = []
    for row in copy.deepcopy(PROBE["rows"]):
        row["record"] = json.loads(row.pop("record_json"))
        rows.append(row)
    return rows


def samples(rows):
    return [ContractSample.from_row(row) for row in rows]


def grade(items, rows, run=PROBE_RUN, claim=None):
    evaluation = evaluate_catalog(parse_catalog(catalog(*items, claim=claim)), samples(rows),
                                  run_id=run)
    return evaluation


def only(evaluation):
    (result,) = evaluation.items
    return result


def rewire(record):
    """Recompute the prepared-request digest with the independent bola_post_gate reference."""
    request = record["request"]
    body = request["body"]["text"].encode() if request["body"]["state"] == "captured" else b""
    record["execution"]["prepared_request_sha256"] = reference_digest(
        request["method"], request["url"],
        [(h["name"], h["value"]) for h in request["headers"]], body,
    )
    return record


def with_body(row, text, *, seq, tx):
    out = copy.deepcopy(row)
    out["seq"], out["transaction_id"] = seq, tx
    out["record"]["transaction_id"] = tx
    out["record"]["request"]["body"] = {
        "state": "captured", "text": text, "truncated": False, "bytes": len(text.encode()),
    }
    rewire(out["record"])
    return out


def respond(row, status, body='{"ok":true}'):
    row["record"]["response"]["status"] = status
    row["record"]["response"]["body"]["text"] = body
    return row


# --------------------------------------------------------------------------- DC-01 (probe)


def test_dc01_probe_archive_rows_are_wire_exact_anonymous_and_pass():
    rows = probe_rows()
    assert all(wire_exact(s) for s in samples(rows))
    assert {contracts.caller_class(s) for s in samples(rows)} == {"anonymous"}
    result = only(grade([DC01], rows))
    assert (result.verdict, result.reason, result.closed) == (
        "PASS", "altered_request_not_accepted", True,
    )
    assert (result.eligible, result.violating, result.excluded_total) == (1, 0, 0)
    roles = {row.role: row.sample.transaction_id for row in result.samples}
    assert roles == {"baseline": rows[0]["transaction_id"], "altered": rows[1]["transaction_id"]}


def test_dc01_altered_request_accepted_is_fail_and_dominates():
    rows = probe_rows()
    respond(rows[1], 200)
    result = only(grade([DC01], rows))
    assert (result.verdict, result.reason, result.violating, result.closed) == (
        "FAIL", "altered_request_accepted", 1, True,
    )
    # A blocking exclusion elsewhere never hides an observed violation.
    rows.append(with_body(rows[0], rows[0]["record"]["request"]["body"]["text"], seq=9, tx="t9"))
    rows[-1]["record"]["request"]["body"]["truncated"] = True
    assert only(grade([DC01], rows)).verdict == "FAIL"


@pytest.mark.parametrize("damage,reason", [
    ("masked_body", "request_not_wire_exact"),
    ("truncated_request", "request_not_wire_exact"),
    ("digest_missing", "request_not_wire_exact"),
    ("non_json_request", "request_body_unreadable"),
])
def test_dc01_ungradable_altered_request_is_blocking_review(damage, reason):
    rows = probe_rows()
    record = rows[1]["record"]
    if damage == "masked_body":
        record["request"]["body"]["text"] = record["request"]["body"]["text"].replace(
            "000-0000-0000", MASK
        )
    elif damage == "truncated_request":
        record["request"]["body"]["truncated"] = True
    elif damage == "digest_missing":
        del record["execution"]["prepared_request_sha256"]
    else:
        for header in record["request"]["headers"]:
            if header["name"] == "content-type":
                header["value"] = "text/plain"
        rewire(record)
    result = only(grade([DC01], rows))
    assert (result.verdict, result.reason, result.closed) == ("REVIEW", reason, False)
    assert result.excluded == {reason: 1, "unpaired_baseline": 1}


def test_dc01_masked_url_and_authenticated_requests_leave_the_population():
    rows = probe_rows()
    rows[1]["record"]["request"]["url"] += "?token=" + MASK
    result = only(grade([DC01], rows))
    assert (result.verdict, result.reason) == ("REVIEW", "no_altered_request")
    assert result.excluded == {"url_masked": 1, "unpaired_baseline": 1}

    rows = probe_rows()
    rows[1]["record"]["request"]["headers"].append({"name": "authorization", "value": MASK})
    rewire(rows[1]["record"])
    result = only(grade([DC01], rows))
    assert result.excluded["caller_mismatch"] == 1 and result.verdict == "REVIEW"


def test_dc01_unlisted_altered_status_is_ambiguous_review():
    rows = probe_rows()
    respond(rows[1], 500)
    result = only(grade([DC01], rows))
    assert (result.verdict, result.reason, result.closed) == ("REVIEW", "unmatched_response", False)


def test_dc01_incomplete_response_is_not_graded():
    rows = probe_rows()
    rows[1]["record"]["execution"]["timeout"] = True
    result = only(grade([DC01], rows))
    assert result.excluded["response_incomplete"] == 1 and result.verdict == "REVIEW"


def test_dc01_cross_worker_pair_is_never_formed():
    rows = probe_rows()
    rows[1]["worker_run_id"] = "another-worker"
    result = only(grade([DC01], rows))
    assert (result.verdict, result.reason) == ("REVIEW", "no_pair")
    assert result.excluded == {"cross_worker": 1, "unpaired_baseline": 1}


def test_dc01_boundary_probe_is_prefiltered_not_accepted_without_poisoning():
    rows = probe_rows()
    text = rows[0]["record"]["request"]["body"]["text"]
    empty = json.dumps({**json.loads(text), "topic": ""}, ensure_ascii=False,
                       separators=(",", ":"))
    probe = respond(with_body(rows[0], empty, seq=5, tx="call_boundary"), 400,
                    '{"code":"INVALID"}')
    result = only(grade([DC01], [*rows, probe]))
    assert (result.verdict, result.reason, result.eligible) == (
        "PASS", "altered_request_not_accepted", 1,
    )
    assert result.excluded == {"not_accepted": 1}


def test_marker_free_normalized_duplicate_key_request_is_not_wire_exact():
    """Astra's fixture: the wire carried a duplicate key and an unnormalized URL; the persisted
    text is a normalized re-serialization with no mask marker. Only the digest catches it."""
    rows = probe_rows()
    wire = '{"topic":"a","topic":"","ref":"HTTP://Example.com/x?"}'
    persisted = '{"topic":"","ref":"http://example.com/x"}'
    altered = with_body(rows[0], wire, seq=5, tx="call_dup")
    altered["record"]["request"]["body"]["text"] = persisted  # digest still of the wire bytes
    respond(altered, 200)
    assert MASK not in json.dumps(altered["record"])
    assert not wire_exact(ContractSample.from_row(altered))
    result = only(grade([DC01], [rows[0], altered]))
    assert (result.verdict, result.reason) == ("REVIEW", "request_not_wire_exact")
    # Persisted exactly as sent, the duplicate key is unreadable rather than silently merged.
    exact = respond(with_body(rows[0], wire, seq=6, tx="call_dup_exact"), 200)
    result = only(grade([DC01], [rows[0], exact]))
    assert (result.verdict, result.reason) == ("REVIEW", "request_body_unreadable")


def test_rows_of_other_runs_and_non_tool_sources_are_ignored():
    rows = probe_rows()
    assert only(grade([DC01], rows, run="another-run")).reason == "no_sample"
    rows[1]["source"] = "proxy"
    result = only(grade([DC01], rows))
    assert result.excluded["source_not_tool"] == 1 and result.verdict == "REVIEW"


# --------------------------------------------------------------------------- single-sample rules


def http_row(seq, url, *, status=200, body="{}", headers=None, req_headers=None, worker="w1",
             method="GET", truncated=False, context_ref=None, run="run"):
    request = {
        "method": method, "url": url, "headers": req_headers or [{"name": "accept",
                                                                   "value": "*/*"}],
        "query": [], "body": {"state": "not_applicable", "text": "", "truncated": False},
    }
    if context_ref is not None:
        request["context_ref"] = context_ref
    record = {
        "schema_version": "base-harness-tx-1", "transaction_id": f"t{seq}", "run_id": worker,
        "request": request,
        "response": {
            "status": status,
            "headers": headers if headers is not None else [
                {"name": "content-type", "value": "application/json"}
            ],
            "body": {"state": "captured", "text": body, "truncated": truncated},
        },
        "execution": {"redirects": [], "error": None, "timeout": False},
    }
    return {"seq": seq, "run_id": run, "intent_id": "i", "worker_run_id": worker,
            "transaction_id": f"t{seq}", "source": "tool", "record": rewire(record)}


API = "http://127.0.0.1:9"
FIELDS = {
    "id": "F-1", "origin": API, "method": "GET", "route": "/api/items/{id}", "caller": "any",
    "basis": "observed_baseline", "completion": "decided",
    "rule": {"kind": "response_fields", "status": [200],
             "allowed": ["/items/*/id", "/items/*/~2", "/items/*/~02", "/name", "/tags"]},
}


def test_response_fields_wildcards_and_literal_star_member():
    body = json.dumps({"items": [{"id": 1, "*": 2, "~2": 3}, {"id": 2}], "name": "x", "tags": []})
    ok = http_row(1, f"{API}/api/items/7", body=body)
    assert only(grade([FIELDS], [ok], run="run")).verdict == "PASS"
    leak = http_row(2, f"{API}/api/items/8", body=json.dumps({"name": "x", "ssn": "1"}))
    result = only(grade([FIELDS], [ok, leak], run="run"))
    assert (result.verdict, result.violating, result.eligible) == ("FAIL", 1, 2)
    other = http_row(3, f"{API}/api/items/9", status=404, body=json.dumps({"secret": 1}))
    result = only(grade([FIELDS], [ok, other], run="run"))
    assert (result.verdict, result.excluded) == ("PASS", {"unlisted_status": 1})


@pytest.mark.parametrize("damage,reason", [
    ({"truncated": True}, "body_truncated"),
    ({"body": "<html>", "headers": [{"name": "content-type", "value": "text/html"}]},
     "body_not_json"),
    ({"body": "<html>"}, "body_unreadable"),
    ({"body": '{"name":"�"}'}, "body_replacement_char"),
    ({"body": '{"name":1,"name":2}'}, "body_unreadable"),
])
def test_response_fields_unreadable_body_withholds_pass(damage, reason):
    rows = [http_row(1, f"{API}/api/items/1", body='{"name":"x"}'),
            http_row(2, f"{API}/api/items/2", **({"body": '{"name":"y"}'} | damage))]
    result = only(grade([FIELDS], rows, run="run"))
    assert (result.verdict, result.reason) == ("REVIEW", reason)


HEADERS = {
    "id": "H-1", "origin": API, "method": "GET", "route": "/", "caller": "anonymous",
    "basis": "specification", "completion": "decided",
    "rule": {"kind": "response_headers", "status": [200], "present": ["x-frame-options"],
             "equals": {"x-content-type-options": ["nosniff"]}},
}


@pytest.mark.parametrize("headers,verdict,reason", [
    ([("X-Frame-Options", "DENY"), ("x-content-type-options", " nosniff")], "PASS",
     "all_samples_pass"),
    ([("x-content-type-options", "nosniff")], "FAIL", "violating_sample"),
    ([("x-frame-options", "DENY"), ("x-content-type-options", "sniff")], "FAIL",
     "violating_sample"),
    ([("x-frame-options", "DENY"), ("x-content-type-options", MASK)], "REVIEW", "header_masked"),
])
def test_response_headers(headers, verdict, reason):
    row = http_row(1, f"{API}/", headers=[{"name": n, "value": v} for n, v in headers])
    result = only(grade([HEADERS], [row], run="run"))
    assert (result.verdict, result.reason) == (verdict, reason)


STATUS = {
    "id": "S-1", "origin": API, "method": "GET", "route": "/admin", "caller": "anonymous",
    "basis": "specification", "completion": "decided",
    "rule": {"kind": "status", "pass_when": {"status": [401, 403]},
             "fail_when": {"status": [200], "response_has": ["/users"]}},
}


def test_status_rule_with_caller_filter():
    denied = http_row(1, f"{API}/admin", status=401, body="")
    leaked = http_row(2, f"{API}/admin", body='{"users":[]}')
    authed = http_row(3, f"{API}/admin", body='{"users":[]}', context_ref="ctx-1")
    assert only(grade([STATUS], [denied], run="run")).verdict == "PASS"
    result = only(grade([STATUS], [denied, leaked], run="run"))
    assert (result.verdict, result.violating) == ("FAIL", 1)
    result = only(grade([STATUS], [denied, authed], run="run"))
    assert (result.verdict, result.excluded) == ("PASS", {"caller_mismatch": 1})
    other = http_row(4, f"{API}/admin", body='{"menu":[]}')
    assert only(grade([STATUS], [denied, other], run="run")).reason == "unmatched_response"


def test_manual_and_non_http_items_never_decide():
    manual = {**STATUS, "id": "M-1", "completion": "performed", "rule": {"kind": "manual"}}
    screen = {"id": "UI-1", "title": "화면", "transport": "none", "basis": "specification",
              "completion": "performed", "rule": {"kind": "manual"}}
    evaluation = grade([manual, screen], [http_row(1, f"{API}/admin")], run="run")
    first, second = evaluation.items
    assert (first.verdict, first.reason, first.closed) == ("REVIEW", "manual_review", True)
    assert (second.verdict, second.reason, second.closed) == ("REVIEW", "non_http_item", False)
    assert evaluation.unfinished() == ("contract:UI-1",)
    assert evaluation.summary() == {"total": 2, "pass": 0, "fail": 0, "review": 2,
                                    "performed": 1, "untested": 1, "closed": 1}
    unsampled = only(grade([manual], [], run="run"))
    assert (unsampled.reason, unsampled.closed) == ("no_sample", False)


def test_public_payload_cites_owner_metadata_and_claims_scope():
    evaluation = grade([DC01], probe_rows())
    public = evaluation.public()
    assert public["input_basis"] == "persisted_masked_v1"
    assert public["catalog_sha256"] == evaluation.catalog.sha256
    (item,) = public["items"]
    assert item["claim"].startswith("In the persisted (masked) traffic records of this run")
    assert {c["role"] for c in item["citations"]} == {"baseline", "altered"}
    for cite in item["citations"]:
        assert set(cite) == {"worker_run_id", "transaction_id", "record_sha256", "role"}
        assert len(cite["record_sha256"]) == 64


# --------------------------------------------------------------------------- catalog schema


@pytest.mark.parametrize("change,where", [
    (lambda c: c["items"][0].update(verdict="PASS"), "$.contract_checks.items[0]"),
    (lambda c: c["items"][0].update({"현재 상태": "양호"}), "$.contract_checks.items[0]"),
    (lambda c: c.update(results={}), "$.contract_checks"),
    (lambda c: c["items"].append(copy.deepcopy(c["items"][0])), "items[1].id"),
    (lambda c: c["items"][0]["rule"]["accepted"].update(body=1), "rule.accepted"),
    (lambda c: c["items"][0]["rule"]["fail_when"].update(status=[400]), "contradictory"),
    (lambda c: c["items"][0].update(completion="decided", rule={"kind": "manual"}), "manual"),
    (lambda c: c.update(version=2), "version"),
    (lambda c: c.update(planner_claim="maybe"), "planner_claim"),
    (lambda c: c["items"][0].update(origin="https://host/path"), "origin"),
    (lambda c: c["items"][0].update(route="/a?b=1"), "route"),
    (lambda c: c["items"][0]["rule"].update(omit="/*"), "omit"),
    (lambda c: c["items"][0]["rule"].update(omit="/a~2"), "omit"),
])
def test_catalog_rejections(change, where):
    doc = catalog(DC01)
    change(doc)
    with pytest.raises(ContractCatalogError, match=None) as error:
        parse_catalog(doc)
    assert where in str(error.value)


def test_header_and_pointer_rejections():
    bad_equals = copy.deepcopy(HEADERS)
    bad_equals["rule"]["equals"] = {"authorization": ["x"]}
    bad_star = copy.deepcopy(FIELDS)
    bad_star["rule"]["allowed"] = ["/items/a*"]
    bad_escape = copy.deepcopy(FIELDS)
    bad_escape["rule"]["allowed"] = ["/items/~3"]
    for item in (bad_equals, bad_star, bad_escape):
        with pytest.raises(ContractCatalogError):
            parse_catalog(catalog(item))
    with pytest.raises(ContractCatalogError):
        load_catalog_text('{"version":1,"version":1,"catalog_id":"x","items":[]}')


def test_catalog_digest_is_canonical_and_binds_the_receipt_attempt():
    one = parse_catalog(catalog(DC01))
    reordered = json.loads(json.dumps(catalog(DC01), sort_keys=True))
    assert parse_catalog(reordered).sha256 == one.sha256
    assert one.sha256 == hashlib.sha256(one.canonical_text().encode()).hexdigest()
    assert parse_catalog(catalog(DC01, claim="binding")).sha256 == one.sha256  # default explicit
    assert parse_catalog(catalog(DC01, claim="advisory")).sha256 != one.sha256
    assert one.attempt == contract_catalog_attempt(one.sha256) == f"catalog:{one.sha256}"
    assert tuple(r.artifact for r in one.settlement_rules()) == CONTRACT_ARTIFACTS


# --------------------------------------------------------------------------- settlement


RUN = "contract-run"


def contract_store(tmp_path, cat, rows, *, extra=(), write=True):
    store = SettlementStore(tmp_path / NAME)
    RunDB(store.path).initialize(RUN)
    criteria = Criteria((*cat.settlement_rules(), *extra))
    store.start(RUN, criteria)
    evaluation = evaluate_catalog(cat, samples(rows), run_id=RUN)
    if write:
        store.collect_outputs(RUN, criteria, {}, (), contract={
            artifact: (cat.sha256, data) for artifact, data in evaluation.receipts().items()
        })
    return store, evaluation


def settle(store, evaluation, status="completed", planner_outcome="incomplete", claim=None):
    return store.settle(
        RUN, status, {"completed": "planner_completed", "failed": "planner_error"}[status],
        planner_outcome=planner_outcome, contract_unfinished=evaluation.unfinished(),
        contract_planner_claim=claim or evaluation.catalog.planner_claim,
        contract_counts=evaluation.summary(),
    )


def run_rows():
    rows = probe_rows()
    for row in rows:
        row["run_id"] = RUN
    return rows


def test_binding_planner_incomplete_lowers_closed_contract_run(tmp_path):
    cat = parse_catalog(catalog(DC01))
    store, evaluation = contract_store(tmp_path, cat, run_rows())
    decision = settle(store, evaluation)
    assert (decision["assessment"], decision["reason"], decision["objective_outcome"]) == (
        "incomplete", "planner_reported_incomplete", "incomplete",
    )
    assert decision["contract"] == evaluation.summary()
    assert decision["contract_unfinished"] == []
    assert "planner_claim" not in decision
    assert {v for k, v in decision["validations"].items()} == {"valid"}


def test_advisory_planner_incomplete_is_recorded_not_applied(tmp_path):
    cat = parse_catalog(catalog(DC01, claim="advisory"))
    store, evaluation = contract_store(tmp_path, cat, run_rows())
    decision = settle(store, evaluation)
    assert (decision["assessment"], decision["objective_outcome"]) == ("complete", "achieved")
    assert decision["planner_claim"] == "incomplete_not_applied"


def test_advisory_open_item_settles_contract_unfinished(tmp_path):
    cat = parse_catalog(catalog(DC01, claim="advisory"))
    rows = run_rows()
    respond(rows[1], 500)  # unmatched: a decided item stays open
    store, evaluation = contract_store(tmp_path, cat, rows)
    decision = settle(store, evaluation, planner_outcome="achieved")
    assert (decision["reason"], decision["objective_outcome"]) == (
        "contract_unfinished", "incomplete",
    )
    assert decision["contract_unfinished"] == decision["unfinished"] == ["contract:DC-01"]
    assert "planner_claim" not in decision


def test_open_ledger_items_do_not_hide_a_missing_samples_receipt(tmp_path):
    cat = parse_catalog(catalog(DC01, claim="advisory"))
    rows = run_rows()
    respond(rows[1], 500)
    store, evaluation = contract_store(tmp_path, cat, rows, write=False)
    ledger = receipt_bytes(evaluation)[CONTRACT_LEDGER_ARTIFACT]
    store.receive(RUN, CONTRACT_LEDGER_ARTIFACT, origin=RUN, attempt=cat.attempt,
                  sha256=hashlib.sha256(ledger).hexdigest(), completed=True, data=ledger)
    decision = settle(store, evaluation, planner_outcome=None)
    assert decision["contract_unfinished"] == [
        "contract:DC-01", f"contract:{CONTRACT_SAMPLES_ARTIFACT}:unverified",
    ]


def test_advisory_never_rescues_a_failed_run(tmp_path):
    cat = parse_catalog(catalog(DC01, claim="advisory"))
    store, evaluation = contract_store(tmp_path, cat, run_rows())
    decision = settle(store, evaluation, status="failed")
    assert decision["objective_outcome"] == "failed"
    assert "planner_claim" not in decision


def test_missing_receipts_mark_contract_rules_unverified(tmp_path):
    cat = parse_catalog(catalog(DC01, claim="advisory"))
    store, evaluation = contract_store(tmp_path, cat, run_rows(), write=False)
    decision = settle(store, evaluation, planner_outcome=None)
    assert decision["objective_outcome"] == "incomplete"
    assert f"contract:{CONTRACT_LEDGER_ARTIFACT}:unverified" in decision["unfinished"]


def test_contract_arguments_require_contract_rules(tmp_path):
    store = SettlementStore(tmp_path / NAME)
    RunDB(store.path).initialize(RUN)
    store.start(RUN, Criteria((Rule("t", "csv", allow_empty=True, columns=("a",)),)))
    with pytest.raises(ValueError):
        store.settle(RUN, "completed", "planner_completed", contract_unfinished=("contract:x",))
    with pytest.raises(ValueError):
        store.settle(RUN, "completed", "planner_completed", contract_planner_claim="advisory")


def test_receipt_with_another_catalog_digest_is_not_selected(tmp_path):
    cat = parse_catalog(catalog(DC01))
    store, evaluation = contract_store(tmp_path, cat, run_rows(), write=False)
    data = receipt_bytes(evaluation)
    for artifact in CONTRACT_ARTIFACTS:
        store.receive(RUN, artifact, origin=RUN, attempt=contract_catalog_attempt("0" * 64),
                      sha256=hashlib.sha256(data[artifact]).hexdigest(), completed=True,
                      data=data[artifact])
    decision = settle(store, evaluation, planner_outcome=None)
    assert decision["objective_outcome"] == "incomplete"
    assert decision["validations"][CONTRACT_LEDGER_ARTIFACT] != "valid"


def test_receipts_survive_output_sanitizing_and_carry_no_sensitive_columns():
    evaluation = grade([DC01, FIELDS], probe_rows())
    for artifact, data in receipt_bytes(evaluation).items():
        text = data.decode()
        assert sanitize_output_text(text) == text, artifact
        header = next(csv.reader(io.StringIO(text)))
        assert tuple(header) in (CONTRACT_LEDGER_COLUMNS, CONTRACT_SAMPLES_COLUMNS)
        assert not any(is_sensitive_name(name) for name in header)
        assert ORIGIN not in text and ROUTE not in text  # never a URL or title in receipts


def test_contract_rules_bind_both_receipts_to_one_digest():
    ledger, sample = contract_rules("a" * 64)
    assert ledger.attempts == sample.attempts == (contract_catalog_attempt("a" * 64),)
    with pytest.raises(ValueError):
        ObjectiveSpec("x", criteria=Criteria((ledger,)))
    other = replace(sample, attempts=(contract_catalog_attempt("b" * 64),))
    with pytest.raises(ValueError):
        ObjectiveSpec("x", criteria=Criteria((ledger, other)))


# --------------------------------------------------------------------------- legacy bytes


def test_legacy_settlement_and_report_bytes_are_unchanged():
    """Golden bytes were rendered at main@96e9064 by tests/support/contract_legacy_result.py."""
    current = legacy_renderings()
    for name, text in current.items():
        assert text == (FIXTURES / "legacy" / name).read_text(encoding="utf-8"), name
    assert "contract" not in json.loads(current["decision.json"])
    assert '"contract"' not in current["export.json"]
    assert '"contract"' not in current["revision.json"]


# --------------------------------------------------------------------------- producer admission


def finding(verdict, reason=""):
    return Finding("api", verdict, "t", "http://x", "r", reason_code=reason)


@pytest.mark.parametrize("tool", ["report_finding", "api_verify_response_fields",
                                  "api_verify_lifecycle"])
@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.FAIL])
def test_worker_authored_pass_fail_is_not_admitted(tool, verdict):
    admitted = admit_worker_finding(tool, finding(verdict, "X"))
    assert (admitted.verdict, admitted.reason_code) == (Verdict.REVIEW, PRODUCER_NOT_ADMITTED)
    assert verdict.value in admitted.limitations[-1]


def test_admission_keeps_review_and_other_producers():
    review = finding(Verdict.REVIEW, "R")
    assert admit_worker_finding("report_finding", review) is review
    fail = finding(Verdict.FAIL, "F")
    assert admit_worker_finding("sqli_verify", fail) is fail


@pytest.mark.parametrize("contract_mode", [False, True])
def test_agent_loop_admission_only_in_contract_mode(contract_mode):
    from test_loop import Catalog, Executor, Guard, ScriptedModel, Sink, response

    from base_harness.config import LoopLimits
    from base_harness.loop import AgentLoop

    reported = finding(Verdict.FAIL, "WORKER")
    model = ScriptedModel([
        response(ToolCall("c1", "report_finding", {})), response(text="done"),
    ])
    executor = Executor([ToolResult("c1", "report_finding", ToolStatus.OK, "recorded",
                                    findings=(reported,))])
    loop = AgentLoop(model, Catalog(), executor, Sink(), LoopLimits(), output_guard=Guard(),
                     contract_admission=contract_mode)
    (got,) = loop.run("task").findings
    if contract_mode:
        assert (got.verdict, got.reason_code) == (Verdict.REVIEW, PRODUCER_NOT_ADMITTED)
    else:
        assert got == reported
    # The offered tool schemas are identical in both modes.
    assert model.tools[0] == Catalog().schemas()


def test_admitted_review_finding_still_matches_report_v2_schema():
    from test_report import result as worker_result

    from base_harness.report import JsonReporter

    run = worker_result()
    run = replace(run, findings=tuple(admit_worker_finding("report_finding", f)
                                      for f in run.findings))
    data = json.loads(JsonReporter().render(run))
    schema = json.loads((ROOT / "schemas" / "report-v2.schema.json").read_text("utf-8"))
    Draft202012Validator(schema).validate(data)
    assert data["summary"]["PASS"] == data["summary"]["FAIL"] == 0


# --------------------------------------------------------------------------- entry points


BASE = {
    "schema_version": "experiment-1", "name": "c1", "objective": "Audit {base_url}/",
    "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1:9"]},
    "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
    "provider_file": "prov/p.json", "output": {"dir": "out"},
}
API_ITEM = {**STATUS, "id": "API-1"}


def write_experiment(tmp_path, **changes):
    path = tmp_path / "exp.json"
    path.write_text(json.dumps({**copy.deepcopy(BASE), **changes}), encoding="utf-8")
    return path


def test_experiment_loads_catalog_and_adds_bound_rules_without_metadata(tmp_path):
    cfg = load_experiment(write_experiment(tmp_path, contract_checks=catalog(API_ITEM)))
    assert cfg.contract_checks.sha256 == parse_catalog(catalog(API_ITEM)).sha256
    from base_harness.run_plan import apply_contract_checks

    applied = apply_contract_checks(cfg)
    rules = [r for r in applied.criteria.rules if r.producer == "contract_ledger"]
    assert {r.attempts for r in rules} == {(cfg.contract_checks.attempt,)}
    assert apply_contract_checks(applied) == applied  # idempotent: rules are not doubled


@pytest.mark.parametrize("changes,match", [
    ({"coverage_checks": {"bola": {"methods": ["GET"]}}}, "advisory"),
    ({"worker_profiles": ["general", "bola_idor"]}, "advisory"),
    ({}, "advisory"),  # omitted worker_profiles may select bola_idor
])
def test_advisory_requires_a_run_without_harness_written_incomplete(tmp_path, changes, match):
    path = write_experiment(tmp_path, contract_checks=catalog(API_ITEM, claim="advisory"),
                            **changes)
    with pytest.raises(ExperimentError, match=match):
        load_experiment(path)
    ok = write_experiment(tmp_path, contract_checks=catalog(API_ITEM, claim="advisory"),
                          worker_profiles=["general"])
    assert load_experiment(ok).contract_checks.planner_claim == "advisory"


def test_raw_contract_criteria_and_invalid_catalogs_are_refused(tmp_path):
    ledger, sample = contract_rules("a" * 64)
    raw = {"rules": [
        {"artifact": r.artifact, "kind": "csv", "columns": list(r.columns),
         "producer": "contract_ledger", "attempts": list(r.attempts),
         "allow_empty": r.allow_empty}
        for r in (ledger, sample)
    ]}
    with pytest.raises(ExperimentError, match="contract"):
        load_experiment(write_experiment(tmp_path, criteria=raw))
    bad = catalog(API_ITEM)
    bad["items"][0]["verdict"] = "PASS"
    with pytest.raises(ExperimentError, match=r"contract_checks\.items\[0\]"):
        load_experiment(write_experiment(tmp_path, contract_checks=bad))
    with pytest.raises(ExperimentError, match="auto_criteria"):
        load_experiment(write_experiment(tmp_path, contract_checks=catalog(API_ITEM),
                                         auto_criteria=True))


def test_http_run_start_refuses_contract_receipts():
    ledger, sample = contract_rules("a" * 64)
    criteria = {"rules": [
        {"artifact": r.artifact, "kind": "csv", "columns": list(r.columns),
         "producer": "contract_ledger", "attempts": list(r.attempts),
         "allow_empty": r.allow_empty}
        for r in (ledger, sample)
    ]}
    with pytest.raises(_HttpApiError) as error:
        _parse_start_run({"objective": "check", "criteria": criteria})
    assert "contract" in str(error.value.args) or "contract" in repr(error.value.__dict__)
    _parse_start_run({"objective": "check"})  # the paired allowed case


def test_run_worker_plan_refuses_contract_checks(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(run_worker.HarnessConfig, "from_env",
                        classmethod(lambda cls, **_: object()))
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"requests": [], "contract_checks": catalog(API_ITEM)}))
    assert run_worker.main(["--plan", str(plan)]) == run_worker.EXIT_USAGE
    assert "contract_checks is not supported" in capsys.readouterr().err


# --------------------------------------------------------------------------- ui jobs


def test_ui_put_preserves_catalog_bytes_rejects_edits_and_refuses_start(tmp_path):
    from test_ui_existing_jobs import _http_json
    from test_ui_job_scope_preservation import _create, _path, _put, _server, _stored

    from base_harness.ui_jobs import UiJobApiError

    with _server(tmp_path) as (svc, srv):
        _create(srv, "j")
        stored = _stored(tmp_path, "j")
        stored["contract_checks"] = catalog(API_ITEM)
        _path(tmp_path, "j").write_text(json.dumps(stored), encoding="utf-8")
        before = canonical(_stored(tmp_path, "j")["contract_checks"])

        status, out = _put(srv, "j", objective="Changed {base_url}/")
        assert status == 200, out
        after = _stored(tmp_path, "j")
        assert after["objective"] == "Changed {base_url}/"
        assert canonical(after["contract_checks"]) == before
        assert load_experiment(_path(tmp_path, "j")).contract_checks.sha256 == (
            parse_catalog(catalog(API_ITEM)).sha256
        )

        edited = catalog(API_ITEM, catalog_id="edited")
        status, _ = _put(srv, "j", contract_checks=edited)
        assert status == 400
        assert canonical(_stored(tmp_path, "j")["contract_checks"]) == before

        status, job = _http_json(f"{srv.url}/jobs/j")
        assert status == 200
        summary = json.dumps(job)
        assert '"read_only": true' in summary and parse_catalog(
            catalog(API_ITEM)).sha256 in summary

        with pytest.raises(UiJobApiError) as error:
            svc.start_job("local", "j", "req-contract-0001")
        assert error.value.code == "contract_checks_unsupported"


# --------------------------------------------------------------------------- checklist importer


HEADER = ["번호", "구분", "기능명", "호출화면/메뉴경로", "method", "경로", "접근 권한",
          "평가기준 번호", "취약점 유형", "세부 유형", "현재 상태", "조치/비고"]


def checklist(*rows, header=HEADER):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(header)
    writer.writerows(rows)
    return "﻿" + out.getvalue()


ROWS = [
    ["DC-01", "API", "상담 신청", "메뉴", "POST", "/api/consultations", "공개", "1", "x", "y",
     "", ""],
    ["DC-02", "API", "내 정보", "메뉴", "GET", "/api/me/{id}", "인증: 고객", "2", "x", "y",
     "", ""],
    ["UI-01", "화면", "메인", "메뉴", "화면", "/", "공개", "3", "x", "y", "", ""],
]


def test_checklist_import_reads_only_allowlisted_columns():
    cat, report = contract_cli.checklist_to_catalog(
        checklist(*ROWS), origin="https://host.test", catalog_id="lab",
    )
    parsed = parse_catalog(cat)
    assert parsed.planner_claim == "advisory"
    assert [i.id for i in parsed.items] == ["DC-01", "DC-02", "UI-01"]
    assert [i.caller for i in parsed.items[:2]] == ["any", "authenticated"]
    assert parsed.items[2].transport == "none"
    assert {i.rule.kind for i in parsed.items} == {"manual"}
    assert report == {"rows": 3, "http_items": 2, "non_http_rows": ["UI-01"],
                      "non_http_included": True, "skipped": [], "verdict_cells_stripped": 0}
    text = json.dumps(cat, ensure_ascii=False)
    for ignored in ("메뉴", '"x"', "평가기준"):
        assert ignored not in text
    skipped, report = contract_cli.checklist_to_catalog(
        checklist(*ROWS), origin="https://host.test", catalog_id="lab", skip_non_http=True,
    )
    assert len(skipped["items"]) == 2 and report["skipped"] == ["UI-01"]


def test_checklist_import_refuses_filled_verdicts_unless_stripped():
    filled = copy.deepcopy(ROWS)
    filled[0][10], filled[1][11] = "양호", "조치 완료"
    with pytest.raises(contract_cli.ImportError_, match="2 result/note"):
        contract_cli.checklist_to_catalog(checklist(*filled), origin="https://h.test",
                                          catalog_id="lab")
    cat, report = contract_cli.checklist_to_catalog(
        checklist(*filled), origin="https://h.test", catalog_id="lab", strip_verdicts=True,
    )
    assert report["verdict_cells_stripped"] == 2
    assert "양호" not in json.dumps(cat, ensure_ascii=False)


@pytest.mark.parametrize("mutate,match", [
    (lambda h, r: (h + ["extra"], [x + [""] for x in r]), "unknown column"),
    (lambda h, r: ([c for c in h if c != "경로"], [x[:5] + x[6:] for x in r]), "missing"),
    (lambda h, r: (h, r + [r[0]]), "duplicate row id"),
    (lambda h, r: (h, [r[0][:4] + ["FETCH"] + r[0][5:]]), "not an HTTP method"),
    (lambda h, r: (h, [r[0][:6] + ["관리자"] + r[0][7:]]), "접근 권한"),
])
def test_checklist_import_rejections(mutate, match):
    header, rows = mutate(list(HEADER), copy.deepcopy(ROWS))
    with pytest.raises(contract_cli.ImportError_, match=match):
        contract_cli.checklist_to_catalog(checklist(*rows, header=header),
                                          origin="https://h.test", catalog_id="lab")


def test_cli_init_check_and_retrospective_evaluate(tmp_path, capsys):
    source = tmp_path / "list.csv"
    source.write_text(checklist(*ROWS), encoding="utf-8")
    out = tmp_path / "catalog.json"
    assert contract_cli.main(["init", "--csv", str(source), "--origin", "https://host.test",
                              "--catalog-id", "lab", "-o", str(out)]) == 0
    capsys.readouterr()
    assert contract_cli.main(["check", str(out)]) == 0
    checked = json.loads(capsys.readouterr().out)
    assert checked["sha256"] == load_catalog_text(out.read_text("utf-8")).sha256
    assert contract_cli.main(["check", str(tmp_path / "missing.json")]) == 2

    db = tmp_path / "run.sqlite3"
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("CREATE TABLE traffic_entries(seq INTEGER PRIMARY KEY, run_id, intent_id,"
                     " worker_run_id, transaction_id, source, record_json)")
        for row in PROBE["rows"]:
            conn.execute("INSERT INTO traffic_entries VALUES(?,?,?,?,?,?,?)", (
                row["seq"], row["run_id"], row["intent_id"], row["worker_run_id"],
                row["transaction_id"], row["source"], row["record_json"],
            ))
    probe_catalog = tmp_path / "dc01.json"
    probe_catalog.write_text(json.dumps(catalog(DC01)), encoding="utf-8")
    before = db.read_bytes()
    assert contract_cli.main(["evaluate", "--run-db", str(db), "--run-id", PROBE_RUN,
                              "--catalog", str(probe_catalog)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["retrospective"] is True
    assert report["summary"]["pass"] == 1
    assert db.read_bytes() == before


# --------------------------------------------------------------------------- parity


@pytest.mark.parametrize("method,url,headers,body", [
    ("post", "https://h.test/a?b=1", [("Host", "h"), ("X-A", "1"), ("content-length", "2")],
     b"{}"),
    ("GET", "http://h.test/", [("x-harness-run-id", "r"), ("X-Base-Harness-Tag", "t")], b""),
    ("PUT", "http://h.test/한글", [("B", "2"), ("a", "1"), ("A", "0")], "본문".encode()),
])
def test_prepared_request_digest_parity(method, url, headers, body):
    assert contracts.prepared_request_digest(method, url, headers, body) == reference_digest(
        method, url, headers, body
    )


@pytest.mark.parametrize("template,actual", [
    ("/api/items/{id}", "/api/items/7"), ("/api/items/{id}", "/api/items/7/x"),
    ("/api/items", "/api/items/"), ("/a/{x}/c", "/a/b/d"), ("/", "/"), ("/{x}", "/"),
])
def test_route_matching_parity(template, actual):
    assert route_matches(template, actual) is api_lifecycle._matches_route(template, actual)


@pytest.mark.parametrize("value", [
    {"a": {"b": [1, {"c": 2}]}, "d/e": {}, "f~g": []},
    [], {}, 3, [[{"x": None}]],
])
def test_leaf_pointer_parity_except_literal_star(value):
    assert leaf_pointers(value) == api_checks._leaf_pointers(value)
    star = {"*": 1, "items": [{"*": 2}]}
    assert leaf_pointers(star) == {"/~2", "/items/*/~2"}
    assert api_checks._leaf_pointers(star) == {"/*", "/items/*/*"}  # the tool's ambiguous form


@pytest.mark.parametrize("execution,status", [
    ({}, 200), ({"error": "x"}, 200), ({"timeout": True}, 200), ({"redirects": [1]}, 200),
    ({}, None), ({}, "200"),
])
def test_response_completeness_parity(execution, status):
    record = {"response": {"status": status}, "execution": execution}
    try:
        api_checks._status(record)
        expected = True
    except ValueError:
        expected = False
    sample = ContractSample.from_row({"record": record})
    assert contracts.response_complete(sample) is expected


# --------------------------------------------------------------------------- end to end


class _Api(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"name": "fixture", "ssn": "000000-0000000"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class _Model:
    """Planner: one probe intent, then complete. Worker: one GET, then a final text."""

    def __init__(self, base, proposed):
        self.base, self.proposed, self.sent = base, proposed, False

    def complete(self, messages, tools):
        try:
            state = json.loads(messages[-1].content)
        except ValueError:
            state = None
        if isinstance(state, dict) and state.get("mode") == "finalize":
            return ModelResponse(Message("assistant", json.dumps(
                {"summary": "done", "objective_outcome": "achieved"})), FinishReason.STOP)
        if isinstance(state, dict) and "round_index" in state:
            if state["round_index"] == 1:
                decision = {"action": "continue", "summary": "probe", "intents": [{
                    "id": "probe", "profile_id": "general", "intent": "probe",
                    "target": f"{self.base}/", "task": "look", "instructions": "GET the profile",
                    "max_steps": 3, "max_tool_calls": 1,
                }]}
            else:
                decision = {"action": "complete", "proposed_outcome": self.proposed,
                            "summary": "done", "intents": []}
            return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)
        if tools and not self.sent:
            self.sent = True
            return ModelResponse(Message("assistant", tool_calls=(ToolCall(
                "get-profile", "http_request", {"url": f"{self.base}/api/profile/7"}),
            )), FinishReason.TOOL_CALLS)
        return ModelResponse(Message("assistant", "profile read"), FinishReason.STOP)


def test_run_plan_grades_contract_from_durable_rows_and_publishes_it(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Api)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        item = {"id": "P-1", "title": "Profile fields", "origin": base, "method": "GET",
                "route": "/api/profile/{id}", "caller": "anonymous",
                "basis": "specification", "completion": "decided",
                "rule": {"kind": "response_fields", "status": [200], "allowed": ["/name"]}}
        screen = {"id": "UI-1", "transport": "none", "basis": "specification",
                  "completion": "performed", "rule": {"kind": "manual"}}
        cfg = load_experiment(write_experiment(
            tmp_path, contract_checks=catalog(item, screen, claim="advisory"),
            worker_profiles=["general"],
            target={"base_url": base + "/", "allowed_hosts": [f"127.0.0.1:{server.server_port}"]},
        ))
        result = run_experiment(cfg, capture_model_exchanges=False,
                                model=_Model(base, "incomplete"), out_dir=tmp_path / "out")
    finally:
        server.shutdown()
        thread.join()
        server.server_close()

    settlement = result.settlement
    assert settlement["contract"] == {"total": 2, "pass": 0, "fail": 1, "review": 1,
                                      "performed": 1, "untested": 1, "closed": 1}
    assert list(settlement["contract_unfinished"]) == ["contract:UI-1"]
    assert (settlement["reason"], result.objective_outcome.value) == (
        "contract_unfinished", "incomplete",
    )
    frozen = json.loads((result.run_dir / "contract_catalog.json").read_text("utf-8"))
    assert parse_catalog(frozen).sha256 == cfg.contract_checks.sha256

    # Everything below is read back from a closed copy of the archive in another folder.
    copy_dir = tmp_path / "copy"
    copy_dir.mkdir()
    archive = copy_dir / "run.sqlite3"
    with closing(sqlite3.connect(result.events_path)) as db:
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    shutil.copyfile(result.events_path, archive)
    with closing(sqlite3.connect(archive)) as db:
        stored = dict(db.execute("SELECT artifact,data FROM receipts").fetchall())
        raw, markdown = db.execute(
            "SELECT json,markdown FROM public_reports WHERE revision=0"
        ).fetchone()
    report = json.loads(raw)
    markdown = markdown.decode() if isinstance(markdown, bytes) else markdown
    assert report["contract"]["items"][0]["verdict"] == "FAIL"
    assert report["contract"]["summary"]["fail"] == 1
    assert all(v["finding"]["check"] != "contract" for v in report.get("vulnerabilities", []))
    # The catalog is never objective metadata (planner/worker inputs are unchanged by it).
    assert "contract" not in json.dumps(report["objective"].get("metadata", {}))
    ledger = stored[CONTRACT_LEDGER_ARTIFACT].decode()
    assert ledger.splitlines()[1].startswith("P-1,FAIL,violating_sample,1,1,1,0,")
    # read_assessment_source is not exercised here: any archive with a tool traffic row is
    # refused by it at main@96e9064 as well (record.run_id is the worker run id); see the
    # synthetic archive cases below for the contract decision shape.


def test_contract_runner_reads_only_through_the_injected_reader():
    calls = []
    runner = ContractRunner(parse_catalog(catalog(DC01)),
                            lambda run: calls.append(run) or probe_rows())
    evaluation = runner.evaluate(PROBE_RUN)
    assert calls == [PROBE_RUN] and evaluation.summary()["pass"] == 1


# --------------------------------------------------------------------------- assessment source


def _source_case(tmp_path, items, claim, planner_outcome, mutate=None):
    from test_assessment_source_coverage import RUN as SOURCE_RUN
    from test_assessment_source_coverage import build

    cat = parse_catalog(catalog(*items, claim=claim))
    rows = probe_rows()
    if mutate:
        mutate(rows)
    for row in rows:
        row["run_id"] = SOURCE_RUN
    evaluation = evaluate_catalog(cat, samples(rows), run_id=SOURCE_RUN)
    receipts = [(artifact, data, cat.attempt)
                for artifact, data in receipt_bytes(evaluation).items()]
    built = build(
        tmp_path, receipts, cat.settlement_rules(), planner_outcome=planner_outcome,
        contract_unfinished=evaluation.unfinished(), contract_planner_claim=claim,
        contract_counts=evaluation.summary(),
    )
    return SOURCE_RUN, built, evaluation


def test_assessment_source_reads_open_contract_items_from_a_closed_copy(tmp_path):
    from test_assessment_source import _read

    screen = {"id": "UI-1", "transport": "none", "basis": "specification",
              "completion": "performed", "rule": {"kind": "manual"}}
    run, built, _ = _source_case(tmp_path, [DC01, screen], "advisory", "achieved")
    assert built.saved["reason"] == "contract_unfinished"
    source = _read(built.copy(tmp_path), run, 0)
    assert source.contract_unfinished == ("contract:UI-1",)
    assert source.unfinished == () and source.objective_outcome == "incomplete"


def test_assessment_source_accepts_unapplied_advisory_claim_only_when_complete(tmp_path):
    from test_assessment_source import _read

    run, built, _ = _source_case(tmp_path, [DC01], "advisory", "incomplete")
    assert built.saved["planner_claim"] == "incomplete_not_applied"
    source = _read(built.copy(tmp_path), run, 0)
    assert (source.objective_outcome, source.contract_unfinished) == ("achieved", ())


@pytest.mark.parametrize("damage", ["drop_item", "claim_on_incomplete", "foreign_item"])
def test_assessment_source_refuses_inconsistent_contract_decisions(tmp_path, damage):
    from test_assessment_source import _assert_invalid
    from test_assessment_source_coverage import rewrite

    screen = {"id": "UI-1", "transport": "none", "basis": "specification",
              "completion": "performed", "rule": {"kind": "manual"}}
    run, built, _ = _source_case(tmp_path, [DC01, screen], "advisory", "achieved")

    def change(body):
        if damage == "drop_item":
            body["contract_unfinished"] = []
        elif damage == "claim_on_incomplete":
            body["planner_claim"] = "incomplete_not_applied"
        else:
            body["contract_unfinished"] = ["contract:UI-1", "contract:ZZ-9"]

    rewrite(built.original, built.saved["id"], change)
    _assert_invalid(built.copy(tmp_path), run, 0)
