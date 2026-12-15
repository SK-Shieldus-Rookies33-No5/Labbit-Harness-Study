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
    ContractTraffic,
    admit_worker_finding,
    evaluate_catalog,
    leaf_pointers,
    load_catalog_text,
    load_json_exact,
    parse_catalog,
    receipt_bytes,
    replay_receipts,
    route_matches,
    typed_equal,
    wire_exact,
)
from base_harness.redaction import (
    MASK,
    is_sensitive_name,
    public_transaction,
    sanitize_output_text,
)
from base_harness.run_db import NAME, RunDB
from base_harness.run_plan import ExperimentError, load_experiment, run_experiment
from base_harness.server.api import _HttpApiError, _parse_start_run
from base_harness.settlement import (
    CONTRACT_ARTIFACTS,
    CONTRACT_LEDGER_ARTIFACT,
    CONTRACT_LEDGER_COLUMNS,
    CONTRACT_SAMPLES_ARTIFACT,
    CONTRACT_SAMPLES_COLUMNS,
    CONTRACT_SAMPLES_MAX_BYTES,
    Criteria,
    Rule,
    SettlementStore,
    canonical,
    contract_catalog_attempt,
    contract_facts,
    contract_rules,
    contract_traffic_rows,
    digest,
)
from base_harness.tools.builtin.common import api_checks, api_lifecycle
from base_harness.traffic.store import prepare_traffic_schema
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

SCREEN = {"id": "UI-1", "transport": "none", "basis": "specification",
          "completion": "performed", "rule": {"kind": "manual"}}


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
    # A same-scope attempt that cannot be read is unresolved: it blocks PASS.
    assert (result.verdict, result.reason) == ("REVIEW", "url_masked")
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
    assert (result.verdict, result.reason) == ("REVIEW", "cross_worker")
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
                                    "sampled": 1, "untested": 1, "closed": 1}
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
    assert (item["pairs"], item["altered_after_baseline"]) == (1, True)
    assert ("Send order (recorded execution.sent_at): every graded altered request was sent "
            "after at least one of its paired baselines") in item["claim"]
    for cite in item["citations"]:
        assert set(cite) == {"worker_run_id", "transaction_id", "record_sha256", "role",
                             "outcome"}
        assert len(cite["record_sha256"]) == 64


HEADER_ORDER = {
    "id": "H-2", "origin": API, "method": "GET", "route": "/", "caller": "anonymous",
    "basis": "specification", "completion": "decided",
    # Declared masked-first: x-z is masked in the record, x-a is observed and violating.
    "rule": {"kind": "response_headers", "status": [200], "present": ["x-frame-options"],
             "equals": {"x-z": ["1"], "x-a": ["ok"]}},
}


def test_evaluation_owns_nested_records_rules_and_exclusions_across_replay(tmp_path):
    declaration = catalog(HEADER_ORDER)
    cat = parse_catalog(declaration)
    row = http_row(1, f"{API}/", headers=[{"name": "x-frame-options", "value": "DENY"},
                                         {"name": "x-z", "value": "1"},
                                         {"name": "x-a", "value": "bad"}])
    row["run_id"] = RUN
    record_hash = hashlib.sha256(json.dumps(row["record"], sort_keys=True).encode()).hexdigest()
    built, evaluation = _contract_build(tmp_path, cat, [row], planner_outcome="achieved")
    result = only(evaluation)
    assert result.verdict == "FAIL"
    expected = receipt_bytes(evaluation)
    public = canonical(evaluation.public())
    catalog_hash = cat.sha256
    assert evaluation.public()["items"][0]["citations"][0]["record_sha256"] == record_hash
    with closing(sqlite3.connect(built.original)) as db:
        report = db.execute("SELECT json,markdown FROM public_reports WHERE revision=0").fetchone()
    path = built.copy(tmp_path)
    shutil.rmtree(built.original.parent)
    declaration["items"][0]["rule"]["equals"]["x-a"].append("bad")
    row["record"]["response"]["status"] = 500
    sample = result.samples[0].sample
    with pytest.raises(TypeError):
        result.item.rule.equals["x-a"] = ("bad",)
    with pytest.raises(TypeError):
        sample.response["headers"][0]["value"] = "changed"
    with pytest.raises(TypeError):
        sample.response["status"] = 500
    with pytest.raises(TypeError):
        result.excluded["caller_mismatch"] = 8
    assert (cat.sha256, sample.record_sha256) == (catalog_hash, record_hash)
    assert canonical(evaluation.public()) == public and receipt_bytes(evaluation) == expected
    with closing(sqlite3.connect(f"{path.as_uri()}?immutable=1", uri=True)) as db:
        restored_report = db.execute("SELECT json,markdown FROM public_reports WHERE revision=0")
        assert restored_report.fetchone() == report
        assert dict(db.execute("SELECT artifact,data FROM receipts")) == expected
        (text,) = db.execute("SELECT catalog FROM contract_catalogs").fetchone()
        pinned = load_catalog_text(text)
        restored, receipts = replay_receipts(
            pinned, contract_traffic_rows(db, RUN, 1), run_id=RUN, high_water=1,
        )
    assert receipts == expected and canonical(restored.public()) == public


def test_header_violation_beats_mask_and_receipts_survive_canonical_reload():
    row = http_row(1, f"{API}/", headers=[{"name": "x-frame-options", "value": "DENY"},
                                          {"name": "x-z", "value": MASK},
                                          {"name": "x-a", "value": "bad"}])
    declared = parse_catalog(catalog(HEADER_ORDER))
    reloaded = load_catalog_text(declared.canonical_text())
    before = receipt_bytes(evaluate_catalog(declared, samples([row]), run_id="run"))
    after = receipt_bytes(evaluate_catalog(reloaded, samples([row]), run_id="run"))
    assert before == after
    assert before[CONTRACT_LEDGER_ARTIFACT].decode().splitlines()[1] == (
        "H-2,FAIL,violating_sample,1,1,0,1,0,,,1,persisted_masked_v1"
    )
    assert before[CONTRACT_SAMPLES_ARTIFACT].decode().splitlines()[1].startswith(
        "H-2,sample,w1,t1,200,"
    )
    # The paired case: with no observed violation the mask decides REVIEW.
    ok = http_row(2, f"{API}/", headers=[{"name": "x-frame-options", "value": "DENY"},
                                         {"name": "x-z", "value": MASK},
                                         {"name": "x-a", "value": "ok"}])
    assert only(evaluate_catalog(reloaded, samples([ok]), run_id="run")).reason == "header_masked"


def test_exact_json_numbers_keep_types_and_digits():
    one, two = load_json_exact("1.00000000000000001"), load_json_exact("1.00000000000000002")
    assert not typed_equal(one, two)
    assert typed_equal(one, load_json_exact("1.00000000000000001"))
    assert not typed_equal(load_json_exact("1e400"), load_json_exact("2e400"))
    assert typed_equal(load_json_exact("1e400"), load_json_exact("1e400"))
    assert not typed_equal(load_json_exact("1"), load_json_exact("1.0"))
    assert not typed_equal(load_json_exact("true"), load_json_exact("1"))
    assert not typed_equal(load_json_exact("1.0"), load_json_exact("1.00"))
    for bad in ("NaN", "Infinity", "-Infinity", "1e9999999", "[1e-9999999]"):
        with pytest.raises(ValueError):
            load_json_exact(bad)


@pytest.mark.parametrize("base,alt,verdict,reason", [
    ("1.00000000000000001", "1.00000000000000002", "REVIEW", "unpaired_altered"),
    ("1.00000000000000001", "1.00000000000000001", "PASS", "altered_request_not_accepted"),
    ("1e400", "2e400", "REVIEW", "unpaired_altered"),
    ("1e400", "1e400", "PASS", "altered_request_not_accepted"),
    ("1", "true", "REVIEW", "unpaired_altered"),
    ("1e9999999", "1e9999999", "REVIEW", "request_body_unreadable"),
])
def test_dc01_pairs_only_exactly_equal_numbers(base, alt, verdict, reason):
    rows = probe_rows()
    fields = json.loads(rows[0]["record"]["request"]["body"]["text"])
    text = json.dumps(fields, ensure_ascii=False, separators=(",", ":"))[:-1]
    without = json.dumps({k: v for k, v in fields.items() if k != "topic"},
                         ensure_ascii=False, separators=(",", ":"))[:-1]
    baseline = with_body(rows[0], f'{text},"n":{base}}}', seq=3, tx="b")
    altered = with_body(rows[1], f'{without},"n":{alt}}}', seq=4, tx="a")
    result = only(grade([DC01], [baseline, altered]))
    assert (result.verdict, result.reason) == (verdict, reason)


def test_status_rules_need_pass_when_and_an_unlisted_status_is_review():
    fail_only = {**STATUS, "rule": {"kind": "status", "fail_when": {"status": [200]}}}
    with pytest.raises(ContractCatalogError, match="pass_when"):
        parse_catalog(catalog(fail_only))
    denied = http_row(1, f"{API}/admin", status=401, body="")
    unavailable = http_row(2, f"{API}/admin", status=503, body="")
    result = only(grade([STATUS], [denied, unavailable], run="run"))
    assert (result.verdict, result.reason, result.closed) == (
        "REVIEW", "unmatched_response", False,
    )


def test_omission_overlap_is_checked_on_status_and_markers():
    overlapping = copy.deepcopy(DC01)
    overlapping["rule"].update(accepted={"status": [200]},
                               pass_when={"status": [200], "response_lacks": ["/id"]},
                               fail_when={"status": [200], "response_has": ["/id"]})
    with pytest.raises(ContractCatalogError, match="pass_when"):
        parse_catalog(catalog(overlapping))
    separated = copy.deepcopy(overlapping)
    separated["rule"]["accepted"] = {"status": [200], "response_has": ["/id"]}
    assert parse_catalog(catalog(separated)).items[0].rule.kind == "key_omission_status"


LACKS = {
    "id": "L-1", "origin": API, "method": "GET", "route": "/admin", "caller": "anonymous",
    "basis": "specification", "completion": "decided",
    "rule": {"kind": "status", "pass_when": {"status": [200], "response_lacks": ["/users"]},
             "fail_when": {"status": [200], "response_has": ["/users"]}},
}


@pytest.mark.parametrize("body,verdict,reason", [
    ('{"menu":[]}', "PASS", "all_samples_pass"),
    ("", "PASS", "all_samples_pass"),  # an empty complete response lacks every pointer
    ('[{"menu":[]}]', "REVIEW", "response_not_object"),
    ('{"users":[]}', "FAIL", "violating_sample"),
])
def test_response_lacks_needs_an_object_root(body, verdict, reason):
    result = only(grade([LACKS], [http_row(1, f"{API}/admin", body=body)], run="run"))
    assert (result.verdict, result.reason) == (verdict, reason)


def test_unresolved_same_scope_attempts_block_pass():
    rows = probe_rows()
    fields = json.loads(rows[1]["record"]["request"]["body"]["text"])
    lone = with_body(rows[1], json.dumps({**fields, "name": "다른 이름"}, ensure_ascii=False,
                                         separators=(",", ":")), seq=5, tx="lone")
    result = only(grade([DC01], [*rows, lone]))
    assert (result.verdict, result.reason) == ("REVIEW", "unpaired_altered")
    assert (result.eligible, result.pairs) == (1, 1)
    proxy = copy.deepcopy(rows[1])
    proxy.update(seq=6, transaction_id="proxy", source="proxy")
    result = only(grade([DC01], [*rows, proxy]))
    assert (result.verdict, result.reason) == ("REVIEW", "source_not_tool")
    assert only(grade([DC01], rows)).verdict == "PASS"  # the paired allowed case


def _sent(row, value):
    row["record"]["execution"]["sent_at"] = value
    return row


def test_send_order_comes_from_recorded_sent_at_not_append_order():
    # The probe's recorded send times: baseline 02:59:23.593125, altered 02:59:25.521773.
    rows = probe_rows()
    rows[0]["seq"], rows[1]["seq"] = rows[1]["seq"], rows[0]["seq"]  # append order reversed
    assert only(grade([DC01], rows)).chronology == "1"
    rows = probe_rows()
    _sent(rows[0], "2026-12-04T02:59:26+00:00")  # the baseline was really sent later
    result = only(grade([DC01], rows))
    assert (result.verdict, result.chronology) == ("PASS", "0")
    assert ("at least one graded altered request was sent before all of its paired baselines"
            in result.claim())
    assert grade([DC01], rows).public()["items"][0]["altered_after_baseline"] is False


def test_send_order_quantifier_with_baselines_on_both_sides_and_unknown_times():
    rows = probe_rows()
    later = _sent(with_body(rows[0], rows[0]["record"]["request"]["body"]["text"], seq=5,
                            tx="b2"), "2026-12-04T03:00:00+00:00")
    result = only(grade([DC01], [*rows, later]))
    assert (result.pairs, result.eligible, result.chronology) == (2, 1, "1")
    assert "was sent after at least one of its paired baselines" in result.claim()
    # The witness baseline is the one sent before the altered request.
    cited = [c["transaction_id"] for c in grade([DC01], [*rows, later]).public()["items"][0][
        "citations"] if c["role"] == "baseline"]
    assert cited[0] == rows[0]["transaction_id"]
    unknown = probe_rows()
    del unknown[0]["record"]["execution"]["sent_at"]
    result = only(grade([DC01], unknown))
    assert result.chronology == "u"
    assert "unknown for at least one pair" in result.claim()
    item = grade([DC01], unknown).public()["items"][0]
    assert item["altered_after_baseline"] == "unknown"
    ledger = receipt_bytes(grade([DC01], unknown))[CONTRACT_LEDGER_ARTIFACT].decode()
    assert ",u," in ledger.splitlines()[1]


def test_high_water_mark_pins_the_traffic_snapshot():
    cat = parse_catalog(catalog(DC01))
    rows = probe_rows()
    early = evaluate_catalog(cat, samples(rows), run_id=PROBE_RUN, high_water=rows[0]["seq"])
    assert (only(early).reason, early.high_water) == ("no_altered_request", rows[0]["seq"])
    assert early.ledger_rows()[0][CONTRACT_LEDGER_COLUMNS.index("traffic_hwm")] == "3"
    runner = ContractRunner(cat, lambda run: ContractTraffic(rows, rows[0]["seq"]))
    assert receipt_bytes(runner.evaluate(PROBE_RUN)) == receipt_bytes(early)
    evaluation, data = replay_receipts(cat, rows, run_id=PROBE_RUN, high_water=4)
    assert only(evaluation).verdict == "PASS" and data == receipt_bytes(grade([DC01], rows))


def test_deciding_witness_is_listed_before_the_cap():
    ok = [http_row(i, f"{API}/api/items/{i}", body='{"name":"x"}') for i in range(1, 40)]
    leak = http_row(40, f"{API}/api/items/40", body='{"name":"x","ssn":"1"}')
    result = only(grade([FIELDS], [*ok, leak], run="run"))
    assert (result.verdict, result.eligible, result.violating) == ("FAIL", 40, 1)
    evaluation = grade([FIELDS], [*ok, leak], run="run")
    listed = evaluation.sample_rows()
    assert len(listed) == contracts.MAX_LISTED_SAMPLES
    assert (listed[0][3], listed[0][6]) == ("t40", "fail")
    (item,) = evaluation.public()["items"]
    assert item["citations"][0]["transaction_id"] == "t40"


def test_samples_receipt_stays_under_budget_at_512_items():
    items = [{**FIELDS, "id": f"F-{i:03d}"} for i in range(512)]
    worker = "w" * 100
    rows = [http_row(i, f"{API}/api/items/{i}", body='{"name":"x"}', worker=worker)
            for i in range(1, 40)]
    rows.append(http_row(40, f"{API}/api/items/40", body='{"ssn":"1"}', worker=worker))
    evaluation = grade(items, rows, run="run")
    data = receipt_bytes(evaluation)
    assert len(data[CONTRACT_SAMPLES_ARTIFACT]) <= CONTRACT_SAMPLES_MAX_BYTES < 1 << 20
    listed = list(csv.reader(io.StringIO(data[CONTRACT_SAMPLES_ARTIFACT].decode())))[1:]
    first = {}
    for row in listed:
        first.setdefault(row[0], row)
    assert len(first) == 512 and {(r[3], r[6]) for r in first.values()} == {("t40", "fail")}
    assert {row[4] for row in evaluation.ledger_rows()} == {"40"}  # counts cover everything
    assert len(listed) < 512 * contracts.MAX_LISTED_SAMPLES


def test_literal_star_member_pointer_escaping_round_trips():
    assert leaf_pointers({"a*b": 1, "*": 2, "a~b": 3}) == {"/a~2b", "/~2", "/a~0b"}
    assert tuple(contracts._plain_tokens("/a~2b/~01", "x")) == ("a*b", "~1")
    with pytest.raises(ContractCatalogError):
        contracts._plain_tokens("/a*b", "x")
    item = copy.deepcopy(FIELDS)
    item["rule"]["allowed"] = ["/a~2b"]
    row = http_row(1, f"{API}/api/items/1", body='{"a*b":1}')
    assert only(grade([item], [row], run="run")).verdict == "PASS"
    omit = copy.deepcopy(DC01)
    omit["rule"]["omit"] = "/a~2b"
    assert parse_catalog(catalog(omit)).items[0].rule.omit == "/a~2b"


@pytest.mark.parametrize("wire,reason", [
    # Kept byte-exact by the writer: the duplicate key itself makes the body unreadable.
    ('{"name":"a","contact":"b","topic":"x","topic":""}', "request_body_unreadable"),
    # Re-serialized by the writer (duplicate merged, a value masked): no longer the wire bytes.
    ('{"name":"a","password":"hunter2-secret","topic":"x","topic":"", "ref" : 1.0}',
     "request_not_wire_exact"),
])
def test_duplicate_key_request_through_the_redaction_writer_is_never_graded(wire, reason):
    rows = probe_rows()
    record = copy.deepcopy(rows[1]["record"])
    record["request"]["body"] = {"state": "captured", "text": wire, "truncated": False,
                                 "bytes": len(wire.encode())}
    rewire(record)
    record["response"]["status"] = 200  # accepted: grading it would be a FAIL
    record["response"]["body"]["text"] = '{"applicationNo":"APP-9"}'
    written = public_transaction(record, rows[1]["worker_run_id"])
    altered = {**rows[1], "seq": 5, "transaction_id": "dup", "record": written}
    altered["record"]["transaction_id"] = "dup"
    result = only(grade([DC01], [rows[0], altered]))
    assert (result.verdict, result.reason, result.violating) == ("REVIEW", reason, 0)


DC01_MARKERS = {
    **DC01, "id": "DC-01M",
    "rule": {
        "kind": "key_omission_status", "omit": "/topic",
        "accepted": {"status": [200, 201], "response_has": ["/applicationNo"]},
        "pass_when": {"status": [400, 422], "response_has": ["/code"],
                      "response_lacks": ["/applicationNo"]},
        "fail_when": {"status": [200, 201], "response_has": ["/applicationNo"]},
    },
}


@pytest.mark.parametrize("change,verdict,reason", [
    (None, "PASS", "altered_request_not_accepted"),
    (lambda rows: respond(rows[1], 400, "{}"), "REVIEW", "unmatched_response"),
    (lambda rows: respond(rows[1], 200, '{"applicationNo":"APP-2"}'), "FAIL",
     "altered_request_accepted"),
    (lambda rows: respond(rows[0], 200, '{"error":"x"}'), "REVIEW", "unpaired_altered"),
    # A rejection that still carries the acceptance marker is not "not accepted".
    (lambda rows: respond(rows[1], 400, '{"code":"X","applicationNo":"APP-3"}'), "REVIEW",
     "unmatched_response"),
])
def test_dc01_with_response_markers(change, verdict, reason):
    rows = probe_rows()
    if change:
        change(rows)
    result = only(grade([DC01_MARKERS], rows))
    assert (result.verdict, result.reason) == (verdict, reason)


def _contract_result(payload):
    from base_harness.report.reporter import ReportHistory
    from tests.support.contract_legacy_result import legacy_result

    result = replace(legacy_result(), contract=payload)
    kwargs = dict(
        result=result, revision=1, created_at="2026-12-01T00:02:00+00:00", note="contract",
        binding_outcomes=(), vulnerability_outcomes=(), revalidation_entries=(),
        history=ReportHistory(run_id=result.run_id), issues=(), original_evidence={"ids": []},
    )
    return result, kwargs


def test_detailed_revision_keeps_the_contract_tally_and_section():
    from base_harness.report.exporter import render_report_json, render_report_markdown
    from base_harness.report.reporter import _render_revision_json, _render_revision_markdown

    payload = grade([DC01, SCREEN], probe_rows()).public()
    result, kwargs = _contract_result(payload)
    revision = json.loads(_render_revision_json(**kwargs))
    export = json.loads(render_report_json(result))
    assert revision["summary"]["contract"] == export["summary"]["contract"] == payload["summary"]
    assert set(payload["summary"]) >= {"sampled", "untested"}
    markdown = _render_revision_markdown(**kwargs)
    for text in (markdown, render_report_markdown(result)):
        assert "## 계약 점검 (host contract checks)" in text
        assert "sampled 1 / untested 1" in text and "pairs=1" in text
        assert "재현 주의" in text


def test_unavailable_contract_grading_is_explicit_not_zero():
    from base_harness.report.exporter import render_report_json, render_report_markdown
    from base_harness.report.reporter import _render_revision_json, _render_revision_markdown

    cat = parse_catalog(catalog(DC01, SCREEN))
    payload = {"catalog_id": cat.catalog_id, "catalog_sha256": cat.sha256,
               "planner_claim": cat.planner_claim, "error": "contract_evaluation_unavailable",
               "item_count": 2, "summary": {}, "items": []}
    result, kwargs = _contract_result(payload)
    expected = {"error": "contract_evaluation_unavailable", "item_count": 2}
    assert json.loads(render_report_json(result))["summary"]["contract"] == expected
    assert json.loads(_render_revision_json(**kwargs))["summary"]["contract"] == expected
    for text in (render_report_markdown(result), _render_revision_markdown(**kwargs)):
        assert "채점 불가" in text and "항목 2개" in text and "pass 0" not in text


def test_known_authenticated_proxy_row_does_not_block_an_anonymous_item():
    rows = probe_rows()
    proxy = copy.deepcopy(rows[1])
    proxy.update(seq=6, transaction_id="proxy-auth", source="proxy")
    proxy["record"]["request"]["context_ref"] = "ctx-1"  # a known authenticated caller
    rewire(proxy["record"])
    result = only(grade([DC01], [*rows, proxy]))
    assert (result.verdict, result.excluded) == ("PASS", {"caller_mismatch": 1})
    anonymous = copy.deepcopy(rows[1])
    anonymous.update(seq=7, transaction_id="proxy-anon", source="proxy")
    assert only(grade([DC01], [*rows, anonymous])).reason == "source_not_tool"  # paired case


DC01_BROAD_FAIL = {
    **DC01, "id": "DC-01B",
    "rule": {
        "kind": "key_omission_status", "omit": "/topic",
        "accepted": {"status": [200, 201], "response_has": ["/applicationNo"]},
        "pass_when": {"status": [400, 422]},
        "fail_when": {"status": [200, 201]},
    },
}


AUTHED = {**STATUS, "id": "S-AUTH", "caller": "authenticated",
          "rule": {"kind": "status", "pass_when": {"status": [200]},
                   "fail_when": {"status": [500]}}}


def test_unclassified_proxy_caller_stays_blocking():
    tool = http_row(1, f"{API}/admin", body='{"ok":1}', context_ref="ctx-1")
    proxy = http_row(2, f"{API}/admin", body='{"ok":1}',
                     req_headers=[{"name": "authorization", "value": MASK}])
    proxy["source"] = "proxy"  # masked Authorization, no context_ref: caller unknown
    result = only(grade([AUTHED], [tool, proxy], run="run"))
    assert (result.verdict, result.reason) == ("REVIEW", "source_not_tool")
    # A proxy record with a known opposite caller is a clean exclusion.
    known = http_row(3, f"{API}/admin", body='{"ok":1}')
    known["source"] = "proxy"
    result = only(grade([AUTHED], [tool, known], run="run"))
    assert (result.verdict, result.excluded) == ("PASS", {"caller_mismatch": 1})


def test_fail_claim_does_not_count_unknown_acceptance_as_zero():
    rows = probe_rows()
    respond(rows[1], 200, "<html>not json</html>")  # fail_when holds; acceptance unreadable
    result = only(grade([DC01_BROAD_FAIL], rows))
    assert result.verdict == "FAIL"
    claim = result.claim()
    assert "0 of them also met the accepted condition" not in claim
    assert "for 1 of them it is unknown whether the accepted condition" in claim


def test_fail_claim_names_the_condition_that_actually_held():
    rows = probe_rows()
    respond(rows[1], 200, "{}")  # meets fail_when (status only), not "accepted"
    result = only(grade([DC01_BROAD_FAIL], rows))
    assert result.verdict == "FAIL"
    claim = result.claim()
    assert "met the declared failure condition (status 200/201)" in claim
    assert "0 of them also met the accepted condition" in claim
    assert "were accepted" not in claim
    respond(rows[1], 200, '{"applicationNo":"APP-2"}')
    claim = only(grade([DC01_BROAD_FAIL], rows)).claim()
    assert "were accepted (status 200/201, response has /applicationNo)" in claim


# --------------------------------------------------------------------------- catalog schema


@pytest.mark.parametrize("change,where", [
    (lambda c: c["items"][0].update(verdict="PASS"), "$.contract_checks.items[0]"),
    (lambda c: c["items"][0].update({"현재 상태": "양호"}), "$.contract_checks.items[0]"),
    (lambda c: c.update(results={}), "$.contract_checks"),
    (lambda c: c["items"].append(copy.deepcopy(c["items"][0])), "items[1].id"),
    (lambda c: c["items"][0]["rule"]["accepted"].update(body=1), "rule.accepted"),
    (lambda c: c["items"][0]["rule"]["fail_when"].update(status=[400]), "contradictory"),
    (lambda c: c["items"][0].update(completion="decided", rule={"kind": "manual"}), "manual"),
    (lambda c: c.update(version=3), "version"),
    (lambda c: c.update(planner_claim="maybe"), "planner_claim"),
    (lambda c: c["items"][0].update(origin="https://host/path"), "origin"),
    (lambda c: c["items"][0].update(route="/a?b=1"), "route"),
    (lambda c: c["items"][0]["rule"].update(omit="/*"), "omit"),
    (lambda c: c["items"][0]["rule"].update(omit="/a*b"), "omit"),
    (lambda c: c["items"][0]["rule"]["pass_when"].update(status=[200]), "pass_when"),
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


def put_traffic(path, rows):
    """Durable traffic rows in the shared run database, as the traffic store keeps them."""
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.execute("BEGIN IMMEDIATE")
        prepare_traffic_schema(db)
        for row in rows:
            db.execute(
                "INSERT INTO traffic_entries(seq,run_id,intent_id,worker_run_id,transaction_id,"
                "source,created_at,record_json) VALUES(?,?,?,?,?,?,?,?)",
                (row["seq"], row["run_id"], row["intent_id"], row["worker_run_id"],
                 row["transaction_id"], row["source"], "2026-12-01T00:00:00+00:00",
                 json.dumps(row["record"], ensure_ascii=False, separators=(",", ":"))),
            )
        db.execute("COMMIT")


def contract_store(tmp_path, cat, rows, *, extra=(), write=True):
    store = SettlementStore(tmp_path / NAME)
    RunDB(store.path).initialize(RUN)
    criteria = Criteria((*cat.settlement_rules(), *extra))
    store.start(RUN, criteria, contract_catalog=cat.canonical_text())
    put_traffic(store.path, rows)
    evaluation = evaluate_catalog(cat, samples(rows), run_id=RUN)
    if write:
        store.collect_outputs(RUN, criteria, {}, (), contract={
            artifact: (cat.sha256, data) for artifact, data in evaluation.receipts().items()
        })
    return store, evaluation


def receive(store, cat, artifact, data):
    store.receive(RUN, artifact, origin=RUN, attempt=cat.attempt, sha256=digest(data),
                  completed=True, data=data)


def settle(store, evaluation, status="completed", planner_outcome="incomplete", claim=None,
           **extra):
    return store.settle(
        RUN, status, {"completed": "planner_completed", "failed": "planner_error"}[status],
        planner_outcome=planner_outcome, contract_unfinished=evaluation.unfinished(),
        contract_planner_claim=claim or evaluation.catalog.planner_claim,
        contract_counts=evaluation.summary(), **extra,
    )


def run_rows():
    rows = probe_rows()
    for row in rows:
        row["run_id"] = RUN
    return rows


UNVERIFIED = [f"contract:{artifact}:unverified" for artifact in CONTRACT_ARTIFACTS]


def test_binding_planner_incomplete_lowers_closed_contract_run(tmp_path):
    cat = parse_catalog(catalog(DC01))
    store, evaluation = contract_store(tmp_path, cat, run_rows())
    decision = settle(store, evaluation)
    assert (decision["assessment"], decision["reason"], decision["objective_outcome"]) == (
        "incomplete", "planner_reported_incomplete", "incomplete",
    )
    assert decision["contract"] == evaluation.summary()
    assert decision["contract_unfinished"] == decision["file_download_unfinished"] == []
    assert "planner_claim" not in decision
    assert {v for k, v in decision["validations"].items()} == {"valid"}


def test_advisory_planner_incomplete_is_recorded_not_applied(tmp_path):
    cat = parse_catalog(catalog(DC01, claim="advisory"))
    store, evaluation = contract_store(tmp_path, cat, run_rows())
    decision = settle(store, evaluation)
    assert (decision["assessment"], decision["objective_outcome"]) == ("complete", "achieved")
    assert decision["planner_claim"] == "incomplete_not_applied"


def test_advisory_argument_never_overrides_a_binding_catalog(tmp_path):
    cat = parse_catalog(catalog(DC01))
    store, evaluation = contract_store(tmp_path, cat, run_rows())
    with pytest.raises(ValueError, match="frozen catalog"):
        settle(store, evaluation, claim="advisory")
    # The paired allowed case: the same arguments with the catalog's own claim settle.
    assert settle(store, evaluation)["reason"] == "planner_reported_incomplete"


def test_engine_values_must_equal_the_replayed_receipts(tmp_path):
    cat = parse_catalog(catalog(DC01, claim="advisory"))
    store, evaluation = contract_store(tmp_path, cat, run_rows())
    with pytest.raises(ValueError, match="contract_counts"):
        store.settle(RUN, "completed", "planner_completed", planner_outcome="achieved",
                     contract_counts={**evaluation.summary(), "pass": 0})
    with pytest.raises(ValueError, match="contract_unfinished"):
        store.settle(RUN, "completed", "planner_completed", planner_outcome="achieved",
                     contract_unfinished=("contract:DC-01",))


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


def test_file_download_unfinished_is_kept_on_a_contract_run(tmp_path):
    cat = parse_catalog(catalog(DC01))
    store, evaluation = contract_store(tmp_path, cat, run_rows())
    decision = settle(store, evaluation, planner_outcome="achieved",
                      file_download_unfinished=("intent-x",))
    assert (decision["reason"], decision["file_download_unfinished"]) == (
        "file_download_unfinished", ["intent-x"],
    )
    assert decision["contract_unfinished"] == []


@pytest.mark.parametrize("damage", ["missing_samples", "empty_samples", "removed_ledger",
                                    "divergent_retry", "foreign_citation", "late_hwm",
                                    "catalog_removed"])
def test_unreproducible_receipts_are_unverified(tmp_path, damage):
    """Every contract closure is re-derived from host evidence; anything else is unverified."""
    cat = parse_catalog(catalog(DC01, claim="advisory"))
    rows = run_rows()
    store, evaluation = contract_store(tmp_path, cat, rows, write=False)
    data = receipt_bytes(evaluation)
    ledger, sample = data[CONTRACT_LEDGER_ARTIFACT], data[CONTRACT_SAMPLES_ARTIFACT]
    if damage != "removed_ledger":
        receive(store, cat, CONTRACT_LEDGER_ARTIFACT, ledger)
    if damage == "empty_samples":
        # The ledger claims pairs; a header-only samples receipt cannot be their record.
        receive(store, cat, CONTRACT_SAMPLES_ARTIFACT, sample.split(b"\n", 1)[0] + b"\n")
    elif damage == "divergent_retry":
        receive(store, cat, CONTRACT_SAMPLES_ARTIFACT, sample)
        receive(store, cat, CONTRACT_SAMPLES_ARTIFACT, sample.replace(b",pass,", b",fail,"))
    elif damage == "foreign_citation":
        worker = rows[0]["worker_run_id"].encode()
        receive(store, cat, CONTRACT_SAMPLES_ARTIFACT, sample.replace(worker, b"w" * len(worker)))
    elif damage != "missing_samples":
        receive(store, cat, CONTRACT_SAMPLES_ARTIFACT, sample)
    with closing(sqlite3.connect(store.path)) as db, db:
        if damage == "late_hwm":  # the ledger's traffic snapshot is no longer in the archive
            db.execute("DELETE FROM traffic_entries WHERE seq=?", (rows[-1]["seq"],))
        if damage == "catalog_removed":
            db.execute("DELETE FROM contract_catalogs")
    decision = store.settle(RUN, "completed", "planner_completed", planner_outcome="achieved")
    assert decision["contract_unfinished"] == UNVERIFIED
    assert decision["contract"] == {}
    assert (decision["reason"], decision["objective_outcome"]) == (
        "contract_unfinished", "incomplete",
    )
    assert all(decision["validations"][a] in ("invalid", "missing") for a in CONTRACT_ARTIFACTS)
    assert not set(decision["selected"]) & set(CONTRACT_ARTIFACTS)
    assert "planner_claim" not in decision


def test_identical_retry_and_same_transaction_id_of_two_workers_reproduce(tmp_path):
    cat = parse_catalog(catalog(DC01))
    rows = run_rows()
    other = copy.deepcopy(rows[1])
    other.update(seq=9, worker_run_id="worker-b")
    other["record"]["run_id"] = "worker-b"
    rows.append(other)  # same transaction id, another worker: never paired, still unresolved
    store, evaluation = contract_store(tmp_path, cat, rows)
    receive(store, cat, CONTRACT_SAMPLES_ARTIFACT, receipt_bytes(evaluation)[
        CONTRACT_SAMPLES_ARTIFACT])  # an identical retry is not a conflict
    decision = settle(store, evaluation)
    # Reproduced (not unverified); the open item keeps the ledger from verifying its rule.
    assert decision["contract_unfinished"] == ["contract:DC-01"]
    assert decision["validations"][CONTRACT_SAMPLES_ARTIFACT] == "valid"
    assert only(evaluation).reason == "cross_worker"
    cited = {
        (row[2], row[3]) for row in csv.reader(io.StringIO(
            receipt_bytes(evaluation)[CONTRACT_SAMPLES_ARTIFACT].decode()))
    }
    assert {("worker-b", rows[1]["transaction_id"]),
            (rows[1]["worker_run_id"], rows[1]["transaction_id"])} <= cited


def test_traffic_after_the_high_water_mark_does_not_change_the_replay(tmp_path):
    cat = parse_catalog(catalog(DC01))
    rows = run_rows()
    store, evaluation = contract_store(tmp_path, cat, rows)
    late = respond(copy.deepcopy(rows[1]), 200)
    late.update(seq=50, transaction_id="late")
    late["record"]["transaction_id"] = "late"
    put_traffic(store.path, [late])  # written after grading: not part of the snapshot
    decision = settle(store, evaluation)
    assert {decision["validations"][a] for a in CONTRACT_ARTIFACTS} == {"valid"}
    with closing(sqlite3.connect(store.path)) as db:
        facts = contract_facts(db, RUN, decision["cutoff"], store_criteria(cat))
        assert facts["ok"] and facts["counts"]["pass"] == 1
        assert len(contract_traffic_rows(db, RUN, evaluation.high_water)) == len(rows)
    ledger = list(csv.DictReader(io.StringIO(evaluation.receipts and receipt_bytes(
        evaluation)[CONTRACT_LEDGER_ARTIFACT].decode())))
    assert ledger[0]["traffic_hwm"] == str(rows[-1]["seq"])


@pytest.mark.parametrize("fifth,full", [("unpaired", "REVIEW"), ("violation", "FAIL")])
def test_receipts_graded_on_a_stale_traffic_prefix_are_rejected(tmp_path, fifth, full):
    """Rows 3, 4 and 5 are stored before either receipt; receipts graded through row 4 only
    would close DC-01 as PASS. Their mark is not the snapshot that existed: unverified."""
    cat = parse_catalog(catalog(DC01, claim="advisory"))
    rows = run_rows()
    extra = copy.deepcopy(rows[1])
    extra.update(seq=5, transaction_id="fifth")
    extra["record"]["transaction_id"] = "fifth"
    if fifth == "unpaired":
        fields = json.loads(extra["record"]["request"]["body"]["text"])
        extra = with_body(extra, json.dumps({**fields, "name": "x"}, ensure_ascii=False,
                                            separators=(",", ":")), seq=5, tx="fifth")
    else:
        respond(extra, 200)
    rows.append(extra)
    assert only(evaluate_catalog(cat, samples(rows), run_id=RUN)).verdict == full
    store, _ = contract_store(tmp_path, cat, rows, write=False)
    prefix = evaluate_catalog(cat, samples(rows), run_id=RUN, high_water=4)
    assert only(prefix).verdict == "PASS"
    for artifact, data in receipt_bytes(prefix).items():
        receive(store, cat, artifact, data)
    decision = store.settle(RUN, "completed", "planner_completed", planner_outcome="incomplete")
    assert decision["contract_unfinished"] == UNVERIFIED
    assert decision["objective_outcome"] != "achieved" and "planner_claim" not in decision
    with closing(sqlite3.connect(store.path)) as db:
        facts = contract_facts(db, RUN, decision["cutoff"], store_criteria(cat))
    assert (facts["ok"], facts["problem"]) == (False, "snapshot_mismatch")
    # The paired allowed case: the whole snapshot closes the item with its real verdict.
    other = tmp_path / "whole"
    other.mkdir()
    store, evaluation = contract_store(other, cat, rows)
    decision = settle(store, evaluation, planner_outcome="achieved")
    assert decision["contract"][full.lower()] == 1


def store_criteria(cat):
    return Criteria(tuple(cat.settlement_rules()))


def test_advisory_never_rescues_a_failed_run(tmp_path):
    cat = parse_catalog(catalog(DC01, claim="advisory"))
    store, evaluation = contract_store(tmp_path, cat, run_rows())
    decision = settle(store, evaluation, status="failed")
    assert decision["objective_outcome"] == "failed"
    assert "planner_claim" not in decision


def test_contract_arguments_require_contract_rules(tmp_path):
    store = SettlementStore(tmp_path / NAME)
    RunDB(store.path).initialize(RUN)
    store.start(RUN, Criteria((Rule("t", "csv", allow_empty=True, columns=("a",)),)))
    with pytest.raises(ValueError):
        store.settle(RUN, "completed", "planner_completed", contract_unfinished=("contract:x",))
    with pytest.raises(ValueError):
        store.settle(RUN, "completed", "planner_completed", contract_planner_claim="advisory")


def test_start_pins_only_the_declared_catalog(tmp_path):
    cat = parse_catalog(catalog(DC01))
    other = parse_catalog(catalog(DC01, claim="advisory"))
    store = SettlementStore(tmp_path / NAME)
    RunDB(store.path).initialize(RUN)
    with pytest.raises(ValueError):
        store.start(RUN, store_criteria(cat), contract_catalog=other.canonical_text())
    store.start(RUN, store_criteria(cat), contract_catalog=cat.canonical_text())
    store.start(RUN, store_criteria(cat), contract_catalog=cat.canonical_text())  # idempotent


def test_receipt_with_another_catalog_digest_is_not_selected(tmp_path):
    cat = parse_catalog(catalog(DC01))
    store, evaluation = contract_store(tmp_path, cat, run_rows(), write=False)
    data = receipt_bytes(evaluation)
    for artifact in CONTRACT_ARTIFACTS:
        store.receive(RUN, artifact, origin=RUN, attempt=contract_catalog_attempt("0" * 64),
                      sha256=hashlib.sha256(data[artifact]).hexdigest(), completed=True,
                      data=data[artifact])
    decision = store.settle(RUN, "completed", "planner_completed", planner_outcome=None)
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
    """Golden bytes were rendered at main@96e9064 by tests/support/contract_legacy_result.py.

    export.md alone was re-pinned for the user-requested Iter7 report layout (verdict counts and
    the result table first, run metadata under `## 실행 정보`). The JSON exports also include
    the empty discovery release state present at 5d7adee.
    """
    current = legacy_renderings()
    for name, text in current.items():
        expected = (FIXTURES / "legacy" / name).read_text(encoding="utf-8")
        if name in {"export.json", "revision.json"}:
            expected = expected.replace(
                '    "e2e_observations": []\n',
                '    "e2e_observations": [],\n'
                '    "discovery_release": {\n'
                '      "withheld_ids": [],\n'
                '      "suspended": false,\n'
                '      "withdrawals": 0\n'
                '    }\n',
            )
        assert text == expected, name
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

        # Invalid contract catalog is rejected without modifying the stored file.
        status, _ = _put(srv, "j", contract_checks={"version": 99, "items": []})
        assert status == 400
        assert canonical(_stored(tmp_path, "j")["contract_checks"]) == before

        # Explicit valid replacement succeeds and updates the catalog digest.
        edited = catalog(API_ITEM, catalog_id="edited")
        status, out = _put(srv, "j", contract_checks=edited)
        assert status == 200, out
        assert out["contract_checks"]["catalog_id"] == "edited"
        assert out["contract_checks"]["catalog_sha256"] == parse_catalog(edited).sha256

        status, job = _http_json(f"{srv.url}/jobs/j")
        assert status == 200
        summary = json.dumps(job)
        assert '"read_only": false' in summary and parse_catalog(edited).sha256 in summary

        # Jobs server starts contract runs, writes contract_catalog.json, and recovers cleanly.
        start_status, started = svc.start_job("local", "j", "req-contract-0001")
        assert start_status == 201, started
        run_id = started["run_id"]
        svc.wait_run(run_id, timeout_s=10.0)
        run_dir = tmp_path / "runs" / run_id
        assert (run_dir / "contract_catalog.json").is_file()
        assert (run_dir / "contract_catalog.json").read_text(encoding="utf-8") == (
            parse_catalog(edited).canonical_text() + "\n"
        )
        rec = svc._authorize_run("local", run_id)
        prepared, binding = svc._rebuild_for_recovery("local", rec, review=False)
        assert binding is None and prepared is not None
        assert prepared.cfg.contract_checks is not None
        assert prepared.cfg.contract_checks.sha256 == parse_catalog(edited).sha256
        svc._close_unregistered_harness(prepared.harness)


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
    ["DC-02", "API", "내 정보", "메뉴", "GET", "/api/me/{id}", "고객 · 인증: bearerAuth", "2",
     "x", "y", "", ""],
    ["UI-01", "화면", "메인", "메뉴", "화면", "/", "공개 · 인증 불필요", "3", "x", "y", "", ""],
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
                      "non_http_included": True, "skipped": [], "verdict_cells_stripped": 0,
                      "unknown_access_labels": []}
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
    # A quoted newline stays inside its field: the ID validator sees the real cell.
    (lambda h, r: (h, [["DC-01\nDC-09"] + r[0][1:]]), "DC-01"),
])
def test_checklist_import_rejections(mutate, match):
    header, rows = mutate(list(HEADER), copy.deepcopy(ROWS))
    with pytest.raises(contract_cli.ImportError_, match=match):
        contract_cli.checklist_to_catalog(checklist(*rows, header=header),
                                          origin="https://h.test", catalog_id="lab")


@pytest.mark.parametrize("label", ["미인증: 없음", "인증: 고객", "공개(로그인 시 추가 정보)", ""])
def test_unknown_access_labels_are_manual_any_caller_and_reported(label):
    rows = copy.deepcopy(ROWS[:1])
    rows[0][6] = label
    cat, report = contract_cli.checklist_to_catalog(
        checklist(*rows), origin="https://host.test", catalog_id="lab",
    )
    (item,) = parse_catalog(cat).items
    # Never guessed from a substring: "미인증: 없음" contains "인증:" but is not authenticated.
    assert (item.caller, item.rule.kind) == ("any", "manual")
    assert report["unknown_access_labels"] == [{"id": "DC-01", "label": label}]


@pytest.mark.parametrize("column,value", [
    (0, "DC-01\n"), (0, "DC-01\r\n"), (0, "\tDC-01"), (5, "/api/consultations\r\n"),
    (5, "/api/consultations\n"), (4, "POST\n"), (6, "공개\r"),
])
def test_control_characters_in_identity_cells_are_rejected_before_trimming(column, value):
    rows = copy.deepcopy(ROWS[:1])
    rows[0][column] = value
    with pytest.raises(contract_cli.ImportError_, match="control character"):
        contract_cli.checklist_to_catalog(checklist(*rows), origin="https://h.test",
                                          catalog_id="lab")
    rows[0][column] = value.strip()  # the paired allowed case
    contract_cli.checklist_to_catalog(checklist(*rows), origin="https://h.test", catalog_id="lab")


def test_checklist_csv_errors_are_import_errors_not_crashes():
    broken = checklist(*ROWS[:1]).replace("DC-01", '"DC-01"x', 1)
    with pytest.raises(contract_cli.ImportError_, match="line"):
        contract_cli.checklist_to_catalog(broken, origin="https://h.test", catalog_id="lab")
    nul = checklist(*ROWS[:1]).replace("상담", "\0", 1)
    with pytest.raises((contract_cli.ImportError_, ContractCatalogError)):
        contract_cli.checklist_to_catalog(nul, origin="https://h.test", catalog_id="lab")


def test_cli_init_reports_csv_errors(tmp_path, capsys):
    source = tmp_path / "list.csv"
    source.write_text(checklist(*ROWS[:1]).replace("DC-01", '"DC-01"x', 1), encoding="utf-8")
    assert contract_cli.main(["init", "--csv", str(source), "--origin", "https://host.test",
                              "--catalog-id", "lab"]) == 2
    assert "run-contract:" in capsys.readouterr().err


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
    assert (report["traffic_hwm"], report["matches_archived_receipts"]) == (4, None)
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


def test_run_plan_grades_contract_from_durable_rows_and_publishes_it(tmp_path, capsys):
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
                                      "sampled": 1, "untested": 1, "closed": 1}
    assert list(settlement["contract_unfinished"]) == ["contract:UI-1"]
    assert (settlement["reason"], result.objective_outcome.value) == (
        "contract_unfinished", "incomplete",
    )
    assert {settlement["validations"][a] for a in CONTRACT_ARTIFACTS} <= {"valid", "invalid"}
    assert settlement["validations"][CONTRACT_SAMPLES_ARTIFACT] == "valid"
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
        facts = contract_facts(db, result.run_id, settlement["cutoff"],
                               Criteria(tuple(cfg.contract_checks.settlement_rules())))
    assert facts["ok"] and facts["counts"] == settlement["contract"]
    report = json.loads(raw)
    markdown = markdown.decode() if isinstance(markdown, bytes) else markdown
    assert report["contract"]["items"][0]["verdict"] == "FAIL"
    assert report["summary"]["contract"] == settlement["contract"]
    assert "## 계약 점검 (host contract checks)" in markdown
    assert all(v["finding"]["check"] != "contract" for v in report.get("vulnerabilities", []))
    # The catalog is never objective metadata (planner/worker inputs are unchanged by it).
    assert "contract" not in json.dumps(report["objective"].get("metadata", {}))
    ledger = stored[CONTRACT_LEDGER_ARTIFACT].decode()
    assert ledger.splitlines()[1].startswith("P-1,FAIL,violating_sample,1,1,0,1,0,,,")

    # The closed run is read through the public assessment reader, not around it.
    from base_harness.report.assessment_source import read_assessment_source

    source = read_assessment_source(
        archive, run_id=result.run_id, revision=0,
        expected_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
    )
    assert source.contract_unfinished == ("contract:UI-1",)
    assert source.objective_outcome == "incomplete"

    # Retrospective evaluation of the closed copy reproduces the settled receipts.
    from base_harness import contract_cli as cli

    capsys.readouterr()
    assert cli.main(["evaluate", "--run-db", str(archive), "--run-id", result.run_id]) == 0
    replay = json.loads(capsys.readouterr().out)
    assert replay["catalog_matches_archive"] is True
    assert replay["matches_archived_receipts"] is True
    assert replay["settlement_replay"]["ok"] is True
    assert replay["matches_settled_receipts"] is True
    # Another catalog (binding claim, same items) that yields byte-identical CSVs is not a
    # reproduction of this archive: the pinned digest differs.
    binding = tmp_path / "binding.json"
    binding.write_text(json.dumps(catalog(item, screen)), encoding="utf-8")
    assert cli.main(["evaluate", "--run-db", str(archive), "--run-id", result.run_id,
                     "--catalog", str(binding)]) == 0
    other = json.loads(capsys.readouterr().out)
    assert other["receipts"] == replay["receipts"]
    assert (other["catalog_matches_archive"], other["matches_archived_receipts"],
            other["matches_settled_receipts"]) == (False, False, False)


class _RecordingModel(_Model):
    """The same scripted model, keeping every planner and worker request it receives."""

    def __init__(self, base, proposed):
        super().__init__(base, proposed)
        self.requests = []

    def complete(self, messages, tools):
        self.requests.append(json.dumps({
            "messages": [
                {"role": m.role, "content": m.content,
                 "tool_calls": [[c.id, c.name, c.arguments] for c in (m.tool_calls or ())]}
                for m in messages
            ],
            "tools": sorted(json.dumps(t, sort_keys=True, default=str) for t in tools or ()),
        }, ensure_ascii=False, sort_keys=True, default=str))
        return super().complete(messages, tools)


def _normalized(text, base, root):
    import re

    text = text.replace(base, "<base>").replace(base.removeprefix("http://"), "<host>")
    text = text.replace(str(root), "<root>")
    text = re.sub(r"[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}", "<id>", text)
    text = re.sub(r"[0-9a-f]{16,64}", "<hex>", text)  # ids and the per-run trust boundary
    text = re.sub(r"\(\d+ ms\)", "(<ms>)", text)  # transport timing of the fixture server
    text = re.sub(r"date: [^\\]*GMT", "date: <date>", text)
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(\+00:00|Z)?", "<time>", text)


def test_planner_and_worker_requests_are_identical_with_and_without_the_catalog(tmp_path):
    item = {"id": "P-1", "title": "Profile fields", "origin": "http://127.0.0.1:1",
            "method": "GET", "route": "/api/profile/{id}", "caller": "anonymous",
            "basis": "specification", "completion": "decided",
            "rule": {"kind": "response_fields", "status": [200], "allowed": ["/name"]}}
    seen = {}
    for name, contract in (("plain", None), ("catalog", True)):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Api)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            extra = {}
            if contract:
                extra["contract_checks"] = catalog({**item, "origin": base}, claim="advisory")
            root = tmp_path / name
            root.mkdir()
            cfg = load_experiment(write_experiment(
                root, worker_profiles=["general"],
                target={"base_url": base + "/",
                        "allowed_hosts": [f"127.0.0.1:{server.server_port}"]},
                **extra,
            ))
            model = _RecordingModel(base, "incomplete")
            run_experiment(cfg, capture_model_exchanges=False, model=model,
                           out_dir=root / "out")
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
        seen[name] = [_normalized(r, base, root) for r in model.requests]
    assert len(seen["plain"]) >= 3  # planner rounds, the worker call and its follow-up
    assert seen["catalog"] == seen["plain"]
    assert not any("P-1" in r or "Profile fields" in r or "contract_checks" in r
                   for r in seen["catalog"])


def test_contract_runner_reads_only_through_the_injected_reader():
    calls = []
    runner = ContractRunner(parse_catalog(catalog(DC01)),
                            lambda run: calls.append(run) or probe_rows())
    evaluation = runner.evaluate(PROBE_RUN)
    assert calls == [PROBE_RUN] and evaluation.summary()["pass"] == 1


# --------------------------------------------------------------------------- assessment source


def _contract_build(tmp_path, cat, rows, *, planner_outcome, receipts=None, extra=(),
                    records=(), before_settle=None, **settle_args):
    """A closed contract archive: pinned catalog, traffic, receipts, decision and summary."""
    from test_assessment_source_coverage import Built

    from base_harness.types import (
        EngineRunResult,
        EngineStopReason,
        ExplorationState,
        RunLifecycleStatus,
    )

    root = tmp_path / "original"
    root.mkdir(parents=True, exist_ok=True)
    path = root / NAME
    RunDB(path).initialize(RUN)
    store = SettlementStore(path)
    criteria = Criteria((*cat.settlement_rules(), *extra))
    store.start(RUN, criteria, contract_catalog=cat.canonical_text())
    put_traffic(path, rows)
    evaluation = evaluate_catalog(cat, samples(rows), run_id=RUN)
    for artifact, data in (receipt_bytes(evaluation) if receipts is None else receipts).items():
        receive(store, cat, artifact, data)
    if before_settle is not None:
        before_settle(store, path, evaluation)
    saved = store.settle(RUN, "completed", "planner_completed", planner_outcome=planner_outcome,
                         **settle_args)
    RunDB(path).publish_summary(EngineRunResult(
        RUN, ObjectiveSpec("Assess contracts", criteria=criteria),
        RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_COMPLETED,
        ExplorationState(run_id=RUN), settlement=saved,
    ))
    with closing(sqlite3.connect(path)) as db, db:  # the full report lists incomplete work
        raw, meta = db.execute("SELECT json,meta FROM public_reports WHERE revision=0").fetchone()
        doc, meta = json.loads(raw), json.loads(meta)
        doc["state"] = {"run_id": RUN, "summaries": [], "incomplete_work": list(records)}
        doc["worker_summaries"] = {}
        meta.pop("note", None)
        db.execute("UPDATE public_reports SET json=?,meta=? WHERE revision=0",
                   (canonical(doc).encode(), json.dumps(meta)))
    return Built(store, saved, root), evaluation


def _source_case(tmp_path, items, claim, planner_outcome, **kwargs):
    cat = parse_catalog(catalog(*items, claim=claim))
    built, evaluation = _contract_build(tmp_path, cat, run_rows(),
                                        planner_outcome=planner_outcome, **kwargs)
    return RUN, built, evaluation


def test_assessment_source_reads_open_contract_items_from_a_closed_copy(tmp_path):
    from test_assessment_source import _read

    run, built, _ = _source_case(tmp_path, [DC01, SCREEN], "advisory", "achieved")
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


def test_assessment_source_reads_file_download_reason_of_a_contract_run(tmp_path):
    from test_assessment_source import _assert_invalid, _read
    from test_assessment_source_coverage import DOWNLOAD

    record = {"intent_id": "intent-x", "reason": "download_incomplete"}
    run, built, _ = _source_case(tmp_path, [DC01], None, "achieved", extra=(DOWNLOAD,),
                                 records=[record], file_download_unfinished=("intent-x",))
    assert built.saved["reason"] == "file_download_unfinished"
    source = _read(built.copy(tmp_path), run, 0)
    assert source.objective_outcome == "incomplete"
    assert source.file_download_unfinished == ("intent-x",)
    # Not backed by a non-required incomplete record: refused.
    run, built, _ = _source_case(tmp_path / "unbacked", [DC01], None, "achieved",
                                 extra=(DOWNLOAD,), file_download_unfinished=("intent-x",))
    _assert_invalid(built.copy(tmp_path / "unbacked"), run, 0)


@pytest.mark.parametrize("damage", [
    "drop_item", "claim_on_incomplete", "foreign_item", "counts", "claim_on_binding",
    "receipt_removed", "traffic_removed", "catalog_removed", "drop_file_download",
])
def test_assessment_source_refuses_inconsistent_contract_decisions(tmp_path, damage):
    from test_assessment_source import _assert_invalid
    from test_assessment_source_coverage import rewrite

    claim = None if damage == "claim_on_binding" else "advisory"
    planner = "incomplete" if damage == "claim_on_binding" else "achieved"
    run, built, _ = _source_case(tmp_path, [DC01, SCREEN], claim, planner)

    def change(body):
        if damage == "drop_item":
            body["contract_unfinished"] = []
        elif damage in ("claim_on_incomplete", "claim_on_binding"):
            body["planner_claim"] = "incomplete_not_applied"
        elif damage == "foreign_item":
            body["contract_unfinished"] = ["contract:UI-1", "contract:ZZ-9"]
        elif damage == "counts":
            body["contract"] = {**body["contract"], "pass": body["contract"]["pass"] + 1}
        elif damage == "drop_file_download":
            del body["file_download_unfinished"]

    if damage in ("receipt_removed", "traffic_removed", "catalog_removed"):
        table = {"receipt_removed": "receipts WHERE artifact='contract_samples'",
                 "traffic_removed": "traffic_entries", "catalog_removed": "contract_catalogs"}
        with closing(sqlite3.connect(built.original)) as db, db:
            db.execute(f"DELETE FROM {table[damage]}")
    else:
        rewrite(built.original, built.saved["id"], change)
    _assert_invalid(built.copy(tmp_path), run, 0)


def test_initialization_persists_contract_unfinished_in_terminal_facts(tmp_path):
    from test_assessment_source import _read
    from test_assessment_source_coverage import _approved_input, _initialize, _rows

    run, built, _ = _source_case(tmp_path, [DC01, SCREEN], "advisory", "achieved")
    origin = built.copy(tmp_path, "init")
    private = tmp_path / "private-init"
    request = _approved_input(origin, private, _read(origin, run, 0))
    path = tmp_path / "init-evaluation.db"
    result = _initialize(private, path, request)
    ((facts,),) = _rows(
        path, "SELECT source_terminal_facts FROM runs WHERE run=?", (result.run_id,),
    )
    assert json.loads(facts) == {
        "contract_unfinished": ["contract:UI-1"], "required_work": [],
        "status": "completed", "stop_reason": "planner_completed",
    }


@pytest.mark.parametrize("damage", [
    "foreign_origin", "false_digest", "empty_receipt_list", "replaced_worker",
    "decision_cutoff", "selected_hash",
])
def test_assessment_source_binds_the_selected_contract_receipts(tmp_path, damage):
    from test_assessment_source import _assert_invalid
    from test_assessment_source_coverage import rewrite

    cat = parse_catalog(catalog(DC01, claim="advisory"))
    run, built, _ = _source_case(tmp_path, [DC01], "advisory", "achieved")
    assert built.saved["objective_outcome"] == "achieved"
    original = built.original
    with closing(sqlite3.connect(original)) as db, db:
        if damage == "foreign_origin":
            db.execute("UPDATE receipts SET origin='another-run' WHERE artifact=?",
                       (CONTRACT_SAMPLES_ARTIFACT,))
        elif damage == "false_digest":
            db.execute("UPDATE receipts SET claimed=? WHERE artifact=?",
                       ("0" * 64, CONTRACT_SAMPLES_ARTIFACT))
        elif damage == "replaced_worker":
            # Replace the cited worker in traffic and samples so the samples replay exactly,
            # with a digest different from the one the decision selected.
            worker = probe_rows()[0]["worker_run_id"]
            db.execute("UPDATE traffic_entries SET worker_run_id='wreplaced', "
                       "record_json=replace(record_json, ?, 'wreplaced')", (worker,))
            rows = contract_traffic_rows(db, RUN, 4)
            _, data = replay_receipts(cat, rows, run_id=RUN, high_water=4)
            new = data[CONTRACT_SAMPLES_ARTIFACT]
            db.execute("UPDATE receipts SET data=?, claimed=? WHERE artifact=?",
                       (new, digest(new), CONTRACT_SAMPLES_ARTIFACT))
    if damage in ("empty_receipt_list", "decision_cutoff", "selected_hash"):
        def change(body):
            if damage == "empty_receipt_list":
                body["receipts"] = []
            elif damage == "decision_cutoff":
                body["cutoff"] += 100
            else:
                body["selected"][CONTRACT_SAMPLES_ARTIFACT] = "f" * 64
        rewrite(original, built.saved["id"], change)
    _assert_invalid(built.copy(tmp_path), run, 0)


def test_assessment_source_control_for_bound_receipts_is_achieved(tmp_path):
    from test_assessment_source import _read

    run, built, _ = _source_case(tmp_path, [DC01], "advisory", "achieved")
    assert _read(built.copy(tmp_path), run, 0).objective_outcome == "achieved"


def test_identical_retry_after_more_traffic_does_not_stand_in_for_the_snapshot(tmp_path):
    """Receipts are sent, one more traffic row lands, and identical receipts are sent again.
    The original pair (pinned at the ledger's mark) stays valid; the retries (pinned at the
    later mark) cannot be the receipts a decision relies on."""
    from test_assessment_source import _assert_invalid, _read
    from test_assessment_source_coverage import rewrite

    cat = parse_catalog(catalog(DC01, claim="advisory"))
    late = respond(copy.deepcopy(run_rows()[1]), 400)
    late.update(seq=5, transaction_id="late", run_id=RUN)
    late["record"]["transaction_id"] = "late"

    def retry(store, path, evaluation):
        put_traffic(path, [late])
        for artifact, data in receipt_bytes(evaluation).items():
            receive(store, cat, artifact, data)

    run, built, _ = _source_case(tmp_path, [DC01], "advisory", "achieved", before_settle=retry)
    assert built.saved["objective_outcome"] == "achieved"
    with closing(sqlite3.connect(built.original)) as db:
        facts = contract_facts(db, RUN, built.saved["cutoff"], store_criteria(cat))
        pinned = dict(db.execute("SELECT seq,traffic_hwm FROM contract_snapshots").fetchall())
    assert facts["ok"]
    assert {pinned[s] for a in CONTRACT_ARTIFACTS for s in facts["receipts"][a][1]} == {4}
    assert sorted(pinned.values()) == [4, 4, 5, 5]
    assert _read(built.copy(tmp_path, "intact"), run, 0).objective_outcome == "achieved"
    originals = {s for a in CONTRACT_ARTIFACTS for s in facts["receipts"][a][1]}

    def only_retries(body):
        body["receipts"] = [e for e in body["receipts"] if e["seq"] not in originals]

    rewrite(built.original, built.saved["id"], only_retries)
    _assert_invalid(built.copy(tmp_path, "retries"), run, 0)
