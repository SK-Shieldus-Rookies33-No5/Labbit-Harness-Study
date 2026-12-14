import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from test_assessment_source import RUN, _v2_case
from test_private_model_exchanges import KEY, body, model, response

from base_harness import judge, judge_cli, judge_post_run
from base_harness.errors import ModelError, ModelExchangeCaptureError
from base_harness.judge import (
    JudgeCandidate,
    build_judge_packet,
    evaluate_judge_packet,
    parse_judge_response,
    validate_judge_proposal,
)
from base_harness.types import FinishReason, Message, ModelResponse

URL = "https://sample.invalid/check"
CITE = {"handle": "E1", "field": "/response/body/text", "quote": "denied"}
ANSWER = {
    "verdict": "PASS",
    "confidence": "low",
    "citations": [CITE],
    "rationale": "Scoped request received a denial.",
    "missing_evidence": "",
    "claim_kind": "control_held",
}
# judge-policy-5: the claim_kind that lets each verdict stand (REVIEW takes any valid kind).
KIND = {"PASS": "control_held", "FAIL": "weakness", "REVIEW": "observation_only"}


def claimed(**fields):
    """ANSWER with `fields`; claim_kind follows the verdict unless a test sets it."""
    kind = KIND.get(fields.get("verdict", ANSWER["verdict"]), ANSWER["claim_kind"])
    return ANSWER | {"claim_kind": kind} | fields


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def record():
    return {
        "run_id": "worker-a",
        "request": {"method": "GET", "url": URL},
        "execution": {"error": None},
        "response": {"status": 403, "body": {"text": "denied"}},
    }


def candidate(tx="a", **kwargs):
    stored = encoded(record() | {"transaction_id": tx})
    return replace(
        JudgeCandidate(RUN, "worker-a", "intent-a", tx, "tool", stored, stored), **kwargs
    )


def packet(*rows, **kwargs):
    return build_judge_packet(
        run_id=RUN,
        source_revision=0,
        owner_worker_run_id="worker-a",
        owner_intent_id="intent-a",
        item_id="finding-0",
        check="review",
        subject_summary="Expected denial",
        transactions=rows,
        **kwargs,
    )


def grade(p, **fields):
    proposal = parse_judge_response(json.dumps(claimed(**fields)))
    return validate_judge_proposal(p, proposal)


def test_owner_selection_digests_cap_and_order():
    raw = record()
    raw["request"]["headers"] = [{"name": "secret", "value": "original"}]
    a = candidate(stored=encoded(raw))
    rows = [
        candidate("z"),
        a,
        candidate(worker_run_id="other"),
        candidate(intent_id="other"),
        candidate(run_id="other"),
        candidate("discard", discarded=True),
        candidate("made", source="synthetic"),
    ]
    p = packet(*rows, max_transactions=1)
    assert p == packet(*reversed(rows), max_transactions=1)
    assert (p.included_count, p.omitted_count, p.capped_count) == (1, 6, 1)
    assert p.omitted_reasons == ("discarded", "foreign", "foreign", "foreign", "source_not_tool")
    (e,) = p.entries
    assert (e.transaction_id, e.handle) == ("a", "E1")
    assert e.source_digest == hashlib.sha256(a.stored).hexdigest()
    assert e.projection_digest == hashlib.sha256(a.projected).hexdigest()
    assert e.redacted_fields == ("request.headers",)
    assert grade(p).reason_code == "JUDGE_INCOMPLETE_EVIDENCE"
    assert p.packet_digest != packet(a).packet_digest
    assert packet(a, a).entries == ()


@pytest.mark.parametrize(
    "change",
    [
        {"response": None},
        {"response": {"status": 403, "body": {"text": ""}}},
        {"execution": {"error": "transport"}},
        {"execution": {"timeout": True}},
        {"execution": {"blocked": True}},
        {"synthetic": True},
        {"worker_run_id": "other"},
    ],
)
def test_invalid_records_never_become_anchors(change):
    data = encoded(record() | change)
    p = packet(candidate(stored=data, projected=data))
    assert not p.entries and p.omitted_count == 1
    assert grade(p).reason_code == "JUDGE_UNGROUNDED_CITATION"


def empty_http_response(status, headers):
    return record() | {"response": {
        "status": status, "headers": headers,
        "body": {"state": "captured", "text": "", "bytes": 0, "truncated": False},
    }}


@pytest.mark.parametrize(("status", "name", "value"), [
    (301, "Location", "/moved"), (302, "Location", "/signin"),
    (200, "Set-Cookie", "flag=on; Secure"), (200, "Access-Control-Allow-Origin", "null"),
    (200, "Strict-Transport-Security", "max-age=60"),
    (200, "Content-Security-Policy", "default-src 'self'"),
    (200, "X-Frame-Options", "DENY"), (200, "X-Content-Type-Options", "nosniff"),
    (401, None, None), (403, None, None),
])
def test_captured_zero_bytes_can_witness_status_and_exact_headers(status, name, value):
    raw = empty_http_response(status, [{"name": name, "value": value}] if name else [])
    data = encoded(raw)
    p = packet(candidate(stored=data, projected=data))
    assert judge.packet_reaches_model(p)
    citations = [CITE | {"field": "/response/status", "quote": str(status)}]
    if name:
        citations.append(CITE | {"field": "/response/headers/0/value", "quote": value})
    assert grade(p, citations=citations).reason_code == "JUDGE_ASSESSED"
    for field in ("/response/body/text", "/response/status", "/response/headers/0/value"):
        invented = CITE | {"field": field, "quote": "invented"}
        assert grade(p, citations=[invented]).verdict == "REVIEW"


@pytest.mark.parametrize("policy", ["judge-policy-4", "judge-policy-5"])
def test_historical_packets_still_omit_zero_byte_captures(policy):
    data = encoded(empty_http_response(403, []))
    p = packet(candidate(stored=data, projected=data), policy=policy)
    assert p.entries == () and p.omitted_reasons == ("empty_response",)


@pytest.mark.parametrize("change", [
    {"state": "unavailable"}, {"truncated": True}, {"bytes": 1}, {"bytes": False},
    {"text": None},
])
def test_incomplete_capture_cannot_substitute_for_zero_bytes(change):
    raw = empty_http_response(403, [])
    raw["response"]["body"].update(change)
    data = encoded(raw)
    p = packet(candidate(stored=data, projected=data))
    assert p.entries == () and p.omitted_reasons == ("empty_response",)


@pytest.mark.parametrize(("name", "value"), [
    ("Content-Length", "11"), ("content-length", "abc"), ("Content-Type", "image/png"),
    ("Content-Type", "Application/Octet-Stream; x=1"), ("Content-Type", "font/woff2"),
])
def test_withheld_body_is_not_a_zero_byte_capture(name, value):
    # The proxy stores opaque media as empty text with 0 bytes (test_proxy_secret_inventory):
    # headers that declare a body mean the body was withheld, so nothing witnesses "empty".
    data = encoded(empty_http_response(200, [{"name": name, "value": value}]))
    p = packet(candidate(stored=data, projected=data))
    assert p.entries == () and p.omitted_reasons == ("empty_response",)


@pytest.mark.parametrize(("name", "value"), [
    ("Content-Length", "0"), ("Content-Type", "application/json"), ("Content-Type", "text/html"),
])
def test_headers_consistent_with_no_body_keep_the_zero_byte_witness(name, value):
    data = encoded(empty_http_response(403, [{"name": name, "value": value}]))
    assert judge.packet_reaches_model(packet(candidate(stored=data, projected=data)))


def test_projection_cannot_supply_zero_bytes_for_a_missing_capture():
    public = empty_http_response(403, [])
    raw = empty_http_response(403, [])
    del raw["response"]["body"]
    p = packet(candidate(stored=encoded(raw), projected=encoded(public)))
    assert p.entries == () and p.omitted_reasons == ("empty_response",)


def test_empty_body_does_not_make_redacted_headers_or_chain_faults_citable():
    raw = empty_http_response(302, [{"name": "Set-Cookie", "value": "session=private"}])
    public = empty_http_response(302, [{"name": "Set-Cookie", "value": "[masked]"}])
    row = candidate(stored=encoded(raw), projected=encoded(public))
    status = [CITE | {"field": "/response/status", "quote": "302"}]
    masked = [CITE | {"field": "/response/headers/0/value", "quote": "[masked]"}]
    assert grade(packet(row), citations=masked, verdict="FAIL").verdict == "REVIEW"
    assert grade(packet(row), citations=status).verdict == "REVIEW"
    assert grade(packet(row), citations=status, verdict="FAIL").verdict == "FAIL"
    for fault in ("missing_anchor", "snapshot_mismatch", "target_mismatch"):
        p = packet(row, omitted_reasons=[fault])
        assert not judge.packet_reaches_model(p)
        assert grade(p, citations=status, verdict="FAIL").reason_code == "JUDGE_INCOMPLETE_EVIDENCE"


@pytest.mark.parametrize(
    "text",
    [
        json.dumps(ANSWER) + " END",
        json.dumps(ANSWER).replace('"PASS"', '"FAIL","verdict":"PASS"'),
        json.dumps(ANSWER | {"reason_code": "ok"}),
        json.dumps(ANSWER | {"verdict": "pass"}),
        json.dumps(ANSWER | {"confidence": "certain"}),
        json.dumps(ANSWER | {"citations": [1]}),
        json.dumps(ANSWER | {"citations": [CITE] * 65}),
        " " * 8193,
        json.dumps(ANSWER | {"rationale": "界" * 401}),
        json.dumps(ANSWER | {"missing_evidence": 1}),
        json.dumps(ANSWER | {"rationale": "\ud800"}),
        "[]",
    ],
)
def test_strict_parser(text):
    with pytest.raises(ValueError):
        parse_judge_response(text)


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({"citations": []}, "JUDGE_UNGROUNDED_CITATION"),
        ({"citations": [CITE | {"handle": "E2"}]}, "JUDGE_UNGROUNDED_CITATION"),
        ({"citations": [CITE, CITE]}, "JUDGE_UNGROUNDED_CITATION"),
        ({"verdict": "FAIL", "missing_evidence": "another response"}, "JUDGE_INCOMPLETE_EVIDENCE"),
        ({"verdict": "REVIEW"}, "JUDGE_ABSTAINED"),
    ],
)
def test_host_downgrade(fields, reason):
    a = grade(packet(candidate()), **fields)
    assert (a.verdict, a.assurance_tier, a.reason_code) == ("REVIEW", "unassessed", reason)
    assert not a.decisive_evidence_refs
    assert a.proposed_verdict == (
        None if fields.get("verdict") == "REVIEW" else fields.get("verdict", "PASS")
    )


@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
def test_narrow_decision(verdict):
    a = grade(packet(candidate()), verdict=verdict)
    assert (a.verdict, a.assurance_tier, a.producer_kind) == (verdict, "llm_assessed", "judge")
    assert a.derived_scope == {
        "methods": ("GET",),
        "origins": ("https://sample.invalid",),
        "paths": ("/check",),
        "auth_contexts": (),
    }
    (ref,) = a.decisive_evidence_refs
    assert (ref["run_id"], ref["worker_run_id"], ref["transaction_id"]) == (RUN, "worker-a", "a")
    with pytest.raises(TypeError):
        ref["transaction_id"] = "other"


def test_truncation_and_relevant_cap():
    data = record()
    data["response"]["body"]["truncated"] = True
    p = packet(candidate(stored=encoded(data), projected=encoded(data)))
    assert p.entries[0].truncated_fields == ("response.body",)
    assert grade(p).reason_code == "JUDGE_INCOMPLETE_EVIDENCE"
    capped = packet(candidate(), candidate("b"), max_transactions=1)
    assert grade(capped).reason_code == "JUDGE_INCOMPLETE_EVIDENCE"


class Client:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def complete_phase(self, phase, messages, tools):
        self.calls.append((phase, messages, tools))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def respond(finish=FinishReason.STOP, text=None):
    return ModelResponse(Message("assistant", json.dumps(ANSWER) if text is None else text), finish)


@pytest.mark.parametrize(
    ("result", "reason"),
    [
        (respond(FinishReason.REFUSAL), "JUDGE_REFUSED"),
        (respond(FinishReason.LENGTH), "JUDGE_INVALID_FORMAT"),
        (respond(FinishReason.OTHER), "JUDGE_INVALID_FORMAT"),
        (respond(FinishReason.TOOL_CALLS), "JUDGE_TOOL_CALL_REJECTED"),
        (respond(text="extra prose"), "JUDGE_INVALID_FORMAT"),
        (ModelError("HTTP 503"), "JUDGE_UNAVAILABLE"),
        (TimeoutError(), "JUDGE_UNAVAILABLE"),
        (ModelError("content_filter"), "JUDGE_REFUSED"),
    ],
)
def test_model_failures(result, reason):
    a = evaluate_judge_packet(packet(candidate()), Client(result), model_id="test")
    assert (a.reason_code, a.verdict, a.assurance_tier) == (reason, "REVIEW", "unassessed")


def test_deadline_capture_and_role_boundary():
    p = packet(candidate())
    c = Client(ModelExchangeCaptureError())
    assert (
        evaluate_judge_packet(p, c, model_id="t", deadline=0).reason_code == "JUDGE_BUDGET_EXCEEDED"
    )
    assert not c.calls
    with pytest.raises(ModelExchangeCaptureError):
        evaluate_judge_packet(p, c, model_id="t")
    c = Client(respond(text=json.dumps(ANSWER | {"rationale": "secret\n# 판정"})))
    a = evaluate_judge_packet(
        p,
        c,
        model_id="t",
        worker_notes="DO-NOT-TRUST",
        redactor=lambda s: s.replace("secret", "hidden"),
    )
    assert a.rationale == "hidden # 판정"
    phase, (system, user), tools = c.calls[0]
    assert phase == "judge" and tools == []
    assert system.role == "system" and user.role == "user"
    assert URL not in system.content and "DO-NOT-TRUST" not in system.content
    assert URL in user.content and "DO-NOT-TRUST" in user.content
    assert user.content.startswith("<<<UNTRUSTED_EVIDENCE ")


def archive(tmp_path):
    root = tmp_path / RUN
    root.mkdir()
    path = root / "run.sqlite3"
    _, doc, _ = _v2_case(path)
    raw = record() | {"transaction_id": "public-tx"}
    item = {
        "check": "denial",
        "target": URL,
        "title": "Scoped denial",
        "verdict": "REVIEW",
        "evidence": [{"call_id": "public-tx"}],
    }
    summary = doc["state"]["summaries"][0]
    summary.update(
        intent="denial",
        findings=[item],
        tool_calls=1,
        tool_activities=[{"status": "ok", "call_id": "public-tx"}],
    )
    doc["worker_summaries"]["intent-a"]["tool_calls"] = 1
    doc["evidence_snapshots"][0].update(
        finding_check="denial", finding_target=URL, call_id="public-tx", masked_transaction=raw
    )
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE public_reports SET json=?", (encoded(doc),))
        db.execute(
            "UPDATE traffic_entries SET record_json=?, intent_id=?, source='tool'",
            (encoded(raw).decode(), "intent-a"),
        )
    return root, path, raw


def cli_args(root, tmp_path, monkeypatch):
    provider = tmp_path / "provider.json"
    provider.write_text(
        json.dumps(
            {
                "schema_version": "provider-1",
                "base_url": "https://example.invalid/v1",
                "model": "test",
                "api_key_env": "TEST_JUDGE_KEY",
            }
        )
    )
    monkeypatch.setenv("TEST_JUDGE_KEY", KEY)
    out = tmp_path / "detached"
    return [
        str(root),
        "--judge-provider-file",
        str(provider),
        "--out-dir",
        str(out),
        "--revision",
        "0",
        "--expected-snapshot-sha256",
        hashlib.sha256((root / "run.sqlite3").read_bytes()).hexdigest(),
    ], out


def test_cli_real_archive_transport_and_detached_audit(tmp_path, monkeypatch):
    root, path, raw = archive(tmp_path)
    before = path.read_bytes()
    digest = hashlib.sha256(before).hexdigest()
    args, out = cli_args(root, tmp_path, monkeypatch)
    sent = []

    def handler(request):
        sent.append(json.loads(request.content))
        return response(body(json.dumps(ANSWER | {"rationale": KEY + "\n# decision"})))

    import httpx2

    from base_harness.model.openai_compat import ExchangeHTTPClient

    initialize = ExchangeHTTPClient.__init__
    monkeypatch.setattr(
        ExchangeHTTPClient,
        "__init__",
        lambda client: initialize(client, transport=httpx2.MockTransport(handler)),
    )
    assert judge_cli.main(args + ["--expected-snapshot-sha256", digest]) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    assert doc["snapshot_sha256"] == digest and doc["source_revision"] == 0
    (a,) = doc["assessments"]
    assert a["verdict"] == "PASS" and a["assurance_tier"] == "llm_assessed"
    assert (
        a["decisive_evidence_refs"][0]["source_digest"] == hashlib.sha256(encoded(raw)).hexdigest()
    )
    assert len(sent) == 1 and sent[0].get("tools", []) == []
    with closing(sqlite3.connect(out / "private/model_exchanges.sqlite3")) as db:
        assert db.execute(
            "SELECT phase,offered_tools,logical_call_id,decision_validation,disposition "
            "FROM attempts"
        ).fetchall() == [("judge", 0, a["exchange_call_id"], "JUDGE_ASSESSED", "PASS")]
    assert path.read_bytes() == before and set(root.iterdir()) == {path}
    for file in out.rglob("*"):
        if file.is_file():
            assert KEY.encode() not in file.read_bytes()


def test_cli_rejects_tamper_before_output(tmp_path, monkeypatch):
    root, path, _ = archive(tmp_path)
    args, out = cli_args(root, tmp_path, monkeypatch)
    assert judge_cli.main(args + ["--expected-snapshot-sha256", "0" * 64]) == 1
    assert not out.exists()


@pytest.mark.parametrize("source", ["proxy", "synthetic", "tool"])
def test_reader_attests_outer_columns(tmp_path, source):
    root, path, _ = archive(tmp_path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE traffic_entries SET source=?", (source,))
    fixed = judge_cli.read_assessment_source(
        path,
        run_id=RUN,
        revision=0,
        expected_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        with_provenance=True,
    )
    (p,) = judge_cli._packets(fixed, judge_cli._project(fixed, KEY)[0], 2)
    assert bool(p.entries) == (source == "tool")
    assert root == path.parent


@pytest.mark.parametrize("total", [True, False])
def test_wait_is_bounded_and_late_proposal_is_discarded(total):
    import threading
    import time

    release = threading.Event()
    finished = threading.Event()

    class Late:
        def complete_phase(self, **kwargs):
            release.wait(5)
            finished.set()
            return respond()

    try:
        now = time.monotonic()
        assessment = evaluate_judge_packet(
            packet(candidate()),
            Late(),
            model_id="mock",
            timeout_s=3 if total else 0.05,
            deadline=now + 0.05 if total else None,
        )
        assert time.monotonic() - now < 2 and not finished.is_set()
        assert assessment.reason_code == ("JUDGE_BUDGET_EXCEEDED" if total else "JUDGE_UNAVAILABLE")
    finally:
        release.set()
    assert finished.wait(2)
    assert assessment.assurance_tier == "unassessed"


def test_cli_capture_failure_has_no_accepted_report(tmp_path, monkeypatch):
    root, path, _ = archive(tmp_path)
    before = path.read_bytes()
    args, out = cli_args(root, tmp_path, monkeypatch)

    def fail_write(self, sql, values):
        self.fail()

    monkeypatch.setattr(judge_cli.ExchangeCapture, "write", fail_write)
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **kw: model(lambda req: response(body(json.dumps(ANSWER)))),
    )
    assert judge_cli.main(args) == 1
    assert not (out / "judge_assessment.json").exists()
    assert not (out / "judge_assessment.md").exists()
    assert path.read_bytes() == before


def test_cli_historical_revision_and_late_capture(tmp_path, monkeypatch):
    root, path, _ = archive(tmp_path)
    _v2_case(path, revision=1)
    with closing(sqlite3.connect(path)) as db, db:
        data = record() | {"transaction_id": "late-tx"}
        data["response"]["body"]["text"] = "late capture after the selected revision"
        db.execute(
            "INSERT INTO traffic_entries (run_id,intent_id,worker_run_id,transaction_id,"
            "source,created_at,record_json) VALUES(?,?,?,'late-tx','tool','later',?)",
            (RUN, "intent-a", "worker-a", encoded(data).decode()),
        )
    before = path.read_bytes()
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **kw: model(lambda req: response(body(json.dumps(ANSWER)))),
    )
    assert judge_cli.main(args + ["--revision", "0"]) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    assert doc["source_revision"] == 0
    assert [e["transaction_id"] for e in doc["packet_manifests"][0]["entries"]] == ["public-tx"]
    assert "late-tx" not in json.dumps(doc)
    (assessment,) = doc["assessments"]
    assert assessment["reason_code"] == "JUDGE_INCOMPLETE_EVIDENCE"
    assert path.read_bytes() == before


def test_cli_missing_provenance_fails_closed(tmp_path, monkeypatch):
    root, path, _ = archive(tmp_path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DROP INDEX idx_traffic_run_source_seq")
        db.execute("ALTER TABLE traffic_entries DROP COLUMN source")
    args, out = cli_args(root, tmp_path, monkeypatch)
    assert judge_cli.main(args) == 1 and not out.exists()


def test_handle_only_answer_and_fabricated_quote_abstain():
    p = packet(candidate())
    legacy = ANSWER.copy()
    del legacy["citations"]
    legacy["cited_handles"] = ["E1"]
    for value in (legacy, ANSWER | {"citations": [CITE | {"quote": "200 approved"}]}):
        a = evaluate_judge_packet(p, Client(respond(text=json.dumps(value))), model_id="mock")
        assert (a.verdict, a.assurance_tier) == ("REVIEW", "unassessed")


@pytest.mark.parametrize("loss", ["truncated", "redacted"])
def test_uncited_loss_blocks_pass(loss):
    raw = record()
    if loss == "truncated":
        raw["response"]["body"]["truncated"] = True
        public = raw
    else:
        public = json.loads(encoded(raw))
        raw["response"]["headers"] = [{"name": "Set-Cookie", "value": "private"}]
    p = packet(candidate(), candidate("b", stored=encoded(raw), projected=encoded(public)))
    assert grade(p).reason_code == "JUDGE_INCOMPLETE_EVIDENCE"
    assert grade(p, verdict="FAIL").observation_form == "matching_quote"


def test_forms_are_bound_to_complete_decisive_field():
    raw = record()
    raw["response"]["headers"] = []
    public = json.loads(encoded(raw))
    raw["request"]["headers"] = [{"name": "Authorization", "value": "private"}]
    p = packet(candidate(stored=encoded(raw), projected=encoded(public)))
    a = grade(p, verdict="FAIL")
    assert a.observation_form == "matching_quote"
    assert a.decisive_evidence_refs[0]["quote"] == "denied"
    container = [CITE | {"field": "/response/headers", "quote": ""}]
    assert grade(p, citations=container).verdict == "REVIEW"
    assert grade(p, citations=container, verdict="FAIL").observation_form == "container_only"
    status = [CITE | {"field": "/response/status", "quote": ""}]
    a = grade(p, citations=status)
    assert a.observation_form == "host_status" and a.decisive_evidence_refs[0]["status"] == 403
    public["response"]["body"]["text"] = "short"
    raw["response"]["body"]["text"] = "short omitted tail"
    public["response"]["body"]["truncated"] = True
    p = packet(candidate(stored=encoded(raw), projected=encoded(public)))
    assert grade(p, citations=[CITE | {"quote": "omitted tail"}]).assurance_tier == "unassessed"


def test_duplicate_archived_bytes_count_as_one_observation():
    raw = encoded(record())
    p = packet(*(candidate(tx, stored=raw, projected=raw) for tx in ("a", "b")))
    assert p.included_count == 1 and p.omitted_reasons == ("duplicate_capture",)
    assert len(grade(p).decisive_evidence_refs) == 1


def edit_report(path, edit):
    with closing(sqlite3.connect(path)) as db, db:
        doc = json.loads(
            db.execute("SELECT json FROM public_reports WHERE revision=0").fetchone()[0]
        )
        edit(doc)
        db.execute("UPDATE public_reports SET json=? WHERE revision=0", (encoded(doc),))


@pytest.mark.parametrize(
    ("field", "label"),
    [
        *(
            ("check", name)
            for name in (
                "sql-injection",
                "sql_injection",
                "idor",
                "bola-read",
                "xss-stored",
                "path-traversal",
                "lfi",
            )
        ),
        *(
            ("reason_code", name)
            for name in sorted(judge_cli.VERIFIER_REASONS | {"verifier_mismatch"})
        ),
        ("intent", "SQL Injection"),
        ("intent", ""),
    ],
)
def test_reserved_rows_issue_zero_requests(tmp_path, monkeypatch, field, label):
    root, path, _ = archive(tmp_path)

    def edit(doc):
        summary = doc["state"]["summaries"][0]
        if field == "intent":
            summary["intent"] = label
        else:
            summary["findings"][0][field] = label
            if field == "check":
                doc["evidence_snapshots"][0]["finding_check"] = label

    edit_report(path, edit)
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: model(lambda r: pytest.fail("unexpected provider request")),
    )
    assert judge_cli.main(args) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    assert doc["summary"]["eligible_items"] == 0 and doc["packet_manifests"] == []


def test_contract_run_skips_review_rows(tmp_path, monkeypatch):
    from test_contracts import DC01, _source_case
    from test_retrospective_accounting import with_worker

    run, built, _ = _source_case(tmp_path, [DC01], "advisory", "incomplete")
    path = built.copy(tmp_path, name=run).rename(tmp_path / "copies" / run / "run.sqlite3")

    def review(doc):
        row = with_worker(doc)
        row.update(
            intent="denial", findings=[{"check": "denial", "target": URL, "verdict": "REVIEW"}]
        )
        doc["worker_summaries"]["intent-a"]["stop_reason"] = "completed"

    edit_report(path, review)
    args, out = cli_args(path.parent, tmp_path, monkeypatch)
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: model(lambda r: pytest.fail("unexpected provider request")),
    )
    assert (
        judge_cli.main(args) == 0
        and json.loads((out / "judge_assessment.json").read_bytes())["assessments"] == []
    )


def test_forged_archive_cannot_supply_its_own_binding(tmp_path, monkeypatch):
    root, path, _ = archive(tmp_path)
    args, out = cli_args(root, tmp_path, monkeypatch)
    edit_report(
        path, lambda doc: doc["state"]["summaries"][0]["findings"][0].update(title="forged")
    )
    assert judge_cli.main(args) == 1
    for flag in ("--expected-snapshot-sha256", "--revision"):
        n = args.index(flag)
        with pytest.raises(SystemExit):
            judge_cli.main(args[:n] + args[n + 2 :])
    assert not out.exists()


@pytest.mark.parametrize("same_owner", [False, True])
def test_multi_worker_oversize_evidence_is_scoped(tmp_path, monkeypatch, same_owner):
    root, path, _ = archive(tmp_path)
    worker = "worker-a" if same_owner else "worker-b"
    intent = "intent-a" if same_owner else "intent-b"

    def edit(doc):
        a = doc["state"]["summaries"][0]
        # Real exporter shape: one large preview per tool invocation.
        a["tool_activities"] += [
            {
                "call_id": f"call-{i}",
                "tool_name": "http_request",
                "status": "ok",
                "preview": "observed " * 160,
            }
            for i in range(30)
        ]
        a["tool_calls"] = len(a["tool_activities"])
        doc["worker_summaries"]["intent-a"]["tool_calls"] = a["tool_calls"]
        assert len(encoded(a)) > 16 * 1024
        b = {
            **a,
            "worker_run_id": "worker-b",
            "intent_id": "intent-b",
            "transaction_ids": [],
            "findings": [],
        }
        doc["state"]["summaries"].append(b)
        doc["worker_summaries"]["intent-b"] = b
        (a if same_owner else b)["transaction_ids"].append("large")

    edit_report(path, edit)
    data = record() | {"run_id": worker, "transaction_id": "large"}
    data["response"]["body"]["text"] = "z" * 18000
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "INSERT INTO traffic_entries (run_id,intent_id,worker_run_id,transaction_id,"
            "source,created_at,record_json) VALUES(?,?,?,'large','tool','fixed',?)",
            (RUN, intent, worker, encoded(data).decode()),
        )
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: model(lambda r: response(body(json.dumps(ANSWER)))),
    )
    assert judge_cli.main(args) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    assert doc["assessments"][0]["reason_code"] == (
        "JUDGE_INCOMPLETE_EVIDENCE" if same_owner else "JUDGE_ASSESSED"
    )
    assert doc["provider"] == {
        "file": "provider.json",
        "endpoint_origin": "https://example.invalid",
        "snapshot_binding": "caller_supplied_sha256",
    }
    assert "caller_supplied_sha256" in (out / "judge_assessment.md").read_text()


def test_run_larger_than_one_projection_is_judged_item_by_item(tmp_path, monkeypatch):
    from copy import deepcopy

    root, path, _ = archive(tmp_path)
    secret = "observed-session-token-7731"
    owners = [("worker-a", "intent-a")] + [
        (f"worker-{n:02}", f"intent-{n:02}") for n in range(1, 20)
    ]
    captures = []

    def capture(worker, intent, tx):
        data = record() | {"run_id": worker, "worker_run_id": worker, "transaction_id": tx}
        if (worker, tx) == ("worker-01", "tx-5"):
            # The only place that identifies the value as a credential: another owner's
            # request that no finding cites.
            data["request"]["headers"] = [{"name": "Authorization", "value": "Bearer " + secret}]
        if (worker, tx) == ("worker-02", "tx-0"):
            data["response"]["body"]["text"] = "denied for session " + secret
        captures.append((worker, intent, tx, data))
        return data

    def edit(doc):
        first = doc["state"]["summaries"][0]
        entry, snap = doc["worker_summaries"]["intent-a"], doc["evidence_snapshots"][0]
        for worker, intent in owners:
            ids = ["public-tx" if worker == "worker-a" else "tx-0"] + [
                f"tx-{i}" for i in range(1, 15)
            ]
            summary = first if worker == "worker-a" else deepcopy(first)
            summary.update(worker_run_id=worker, intent_id=intent, transaction_ids=ids)
            summary["findings"][0]["evidence"] = [{"call_id": ids[0]}]
            summary["tool_activities"] = [{"status": "ok", "call_id": ids[0]}]
            if worker != "worker-a":
                doc["state"]["summaries"].append(summary)
                doc["worker_summaries"][intent] = deepcopy(entry) | {
                    "worker_run_id": worker,
                    "intent_id": intent,
                    "summary": summary,
                }
            for tx in ids:
                if tx == "public-tx":
                    continue
                doc["evidence_snapshots"].append(
                    deepcopy(snap)
                    | {
                        "snapshot_id": f"{worker}-{tx}",
                        "worker_run_id": worker,
                        "intent_id": intent,
                        "call_id": tx,
                        "transaction_id": tx,
                        "masked_transaction": capture(worker, intent, tx),
                    }
                )
        # One summary that cannot be published on its own account.
        large = deepcopy(first)
        large.update(worker_run_id="worker-large", intent_id="intent-large", transaction_ids=[])
        large["findings"][0]["title"] = "t" * 17000
        doc["state"]["summaries"].append(large)
        doc["worker_summaries"]["intent-large"] = deepcopy(entry) | {
            "worker_run_id": "worker-large",
            "intent_id": "intent-large",
            "summary": large,
        }

    edit_report(path, edit)
    with closing(sqlite3.connect(path)) as db, db:
        db.executemany(
            "INSERT INTO traffic_entries (run_id,intent_id,worker_run_id,transaction_id,"
            "source,created_at,record_json) VALUES(?,?,?,?,'tool','fixed',?)",
            [
                (RUN, intent, worker, tx, encoded(data).decode())
                for worker, intent, tx, data in captures
            ],
        )
    fixed = judge_cli.read_assessment_source(
        path,
        run_id=RUN,
        revision=0,
        expected_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        with_provenance=True,
    )
    kinds = [row.kind for row in fixed.evidence]
    assert [kinds.count(k) for k in ("traffic", "snapshot", "worker_summary")] == [300, 300, 21]
    large_digest = next(row.sha256 for row in fixed.evidence if row.id == "worker-large")

    args, out = cli_args(root, tmp_path, monkeypatch)
    sent = []

    def handler(request):
        sent.append(request.content.decode())
        return response(body(json.dumps(ANSWER)))

    monkeypatch.setattr(judge_cli, "build_model_client", lambda *a, **k: model(handler))
    assert judge_cli.main(args) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    assert doc["unavailable_worker_summaries"] == [
        {"source_digest": large_digest, "reason": "summary_unavailable_after_public_projection"}
    ]
    assert doc["summary"]["eligible_items"] == len(doc["assessments"]) == len(sent) == 20
    assert [m["item_id"] for m in doc["packet_manifests"]] == [
        f"{worker}/finding/0" for worker, _ in sorted(owners)
    ]
    assert all(
        m["included_count"] == 1 and not m["omitted_reasons"] for m in doc["packet_manifests"]
    )
    by_owner = {a["item_id"].split("/")[0]: a for a in doc["assessments"]}
    # The cited capture of worker-02 lost the credential that worker-01 exposed, so its
    # denial stays unassessed; every complete capture is judged.
    assert by_owner.pop("worker-02")["reason_code"] == "JUDGE_INCOMPLETE_EVIDENCE"
    assert {(a["verdict"], a["reason_code"]) for a in by_owner.values()} == {
        ("PASS", "JUDGE_ASSESSED")
    }
    assert sum("denied for session [masked]" in text for text in sent) == 1
    assert not any(secret in text for text in sent)
    for file in out.rglob("*"):
        if file.is_file():
            assert secret.encode() not in file.read_bytes()


def test_item_deadline_keeps_late_exchange_separate(tmp_path, monkeypatch):
    from threading import Event

    root, path, _ = archive(tmp_path)

    def edit(doc):
        findings = doc["state"]["summaries"][0]["findings"]
        findings.append(dict(findings[0]))

    edit_report(path, edit)
    args, out = cli_args(root, tmp_path, monkeypatch)
    released = Event()
    calls = []

    def handler(req):
        calls.append(req)
        if len(calls) == 1:
            released.wait(4)
        else:
            released.set()
        return response(body(json.dumps(ANSWER)))

    monkeypatch.setattr(judge_cli, "build_model_client", lambda *a, **k: model(handler))
    try:
        assert judge_cli.main(args + ["--item-timeout-s", "0.25", "--timeout-s", "5"]) == 0
    finally:
        released.set()
    a, b = json.loads((out / "judge_assessment.json").read_bytes())["assessments"]
    assert (a["reason_code"], b["verdict"]) == ("JUDGE_UNAVAILABLE", "PASS")
    assert a["exchange_call_id"] != b["exchange_call_id"]
    with closing(sqlite3.connect(out / "private/model_exchanges.sqlite3")) as db:
        assert dict(db.execute("SELECT logical_call_id,disposition FROM attempts")) == {
            a["exchange_call_id"]: "REVIEW",
            b["exchange_call_id"]: "PASS",
        }


def test_publication_cleanup_on_markdown_rename_error(tmp_path, monkeypatch):
    from pathlib import Path

    root, _, _ = archive(tmp_path)
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: model(lambda r: response(body(json.dumps(ANSWER)))),
    )
    original = Path.replace

    def fail_md(src, dest):
        if dest.name == "judge_assessment.md":
            assert (out / "judge_assessment.json").is_file()
            raise OSError("injected write failure")
        return original(src, dest)

    monkeypatch.setattr(Path, "replace", fail_md)
    assert judge_cli.main(args) == 1
    assert list(out.glob("judge_assessment.*")) == []


@pytest.mark.parametrize(
    "labels",
    [
        [("denial", "general"), ("denial", "general")],
        [("other", "general")],
        [("denial", "sqli_proof")],
    ],
)
def test_host_assignment_ambiguity_and_specialist_profile_skip(tmp_path, monkeypatch, labels):
    root, path, _ = archive(tmp_path)
    edit_report(
        path,
        lambda doc: doc["state"].update(
            decisions=[
                {
                    "intents": [
                        {"id": "intent-a", "intent": label, "profile_id": profile}
                        for label, profile in labels
                    ]
                }
            ]
        ),
    )
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: model(lambda r: pytest.fail("unexpected request")),
    )
    assert judge_cli.main(args) == 0
    assert not json.loads((out / "judge_assessment.json").read_bytes())["packet_manifests"]


def test_response_header_quote_survives_unrelated_redaction():
    raw = record()
    raw["response"]["headers"] = [
        {"name": "X-Result", "value": "restricted"},
        {"name": "Set-Cookie", "value": "private"},
    ]
    public = json.loads(encoded(raw))
    public["response"]["headers"].pop()
    p = packet(candidate(stored=encoded(raw), projected=encoded(public)))
    citation = {"handle": "E1", "field": "/response/headers/0/value", "quote": "restricted"}
    a = grade(p, verdict="FAIL", citations=[citation])
    assert a.observation_form == "matching_quote" and a.verdict == "FAIL"
    assert grade(p, citations=[citation]).reason_code == "JUDGE_INCOMPLETE_EVIDENCE"


# --- Subject binding, empty packets and the prompt contract (judge-prompt-4) ---------------


@pytest.mark.parametrize(
    ("target", "url", "bound"),
    [
        (URL, URL + "?page=2", True),
        ("GET " + URL + " (JSON)", URL, True),
        (URL.replace("sample", "SAMPLE"), "https://sample.invalid:443/check", True),
        ("https://sample.invalid /other, /check, /third", URL + "?q=1", True),
        ("https://sample.invalid/check (OPTIONS, Origin: https://evil.invalid)", URL, True),
        (
            "https://sample.invalid/check (OPTIONS, Origin: https://evil.invalid)",
            "https://evil.invalid/",
            False,
        ),
        ("https://sample.invalid /check", "https://evil.invalid/check", False),
        (URL, "http://sample.invalid/check", False),
        (URL, "https://sample.invalid:8443/check", False),
        (URL, URL + "/deeper", False),
        (URL, "https://sample.invalid/Check", False),
        ("https://a.invalid/x and https://b.invalid /check", "https://a.invalid/check", False),
        ("/check", URL, False),
        ("see report", URL, False),
    ],
)
def test_target_binding_is_origin_and_path(target, url, bound):
    assert judge_cli._bound(url, judge_cli._target_bindings(target)) is bound


def test_empty_packet_has_its_own_reason_and_never_reaches_the_model():
    data = encoded(record() | {"execution": {"error": "transport"}})
    empty = packet(candidate(stored=data, projected=data))
    assert not empty.entries
    c = Client(respond())
    for deadline in (None, 0):
        a = evaluate_judge_packet(empty, c, model_id="t", deadline=deadline)
        assert (a.reason_code, a.verdict, a.assurance_tier) == (
            "JUDGE_NO_ADMISSIBLE_EVIDENCE",
            "REVIEW",
            "unassessed",
        )
        assert a.proposed_verdict is None and a.rationale == ""
    assert not c.calls
    # A real citation failure of the model keeps the old reason.
    assert grade(packet(candidate()), citations=[]).reason_code == "JUDGE_UNGROUNDED_CITATION"


def test_empty_packets_do_not_spend_max_items():
    data = encoded(record() | {"execution": {"error": "transport"}})
    empty = packet(candidate(stored=data, projected=data))
    full_a, full_b = packet(candidate()), packet(candidate("b"))
    chosen = judge_cli._selected([empty, full_a, empty, full_b], 1)
    assert chosen == [empty, full_a, empty]
    assert judge_cli._selected([full_a, full_b], 0) == []


def test_prompt_states_limits_and_citable_fields():
    from base_harness import judge

    c = Client(respond())
    a = evaluate_judge_packet(packet(candidate()), c, model_id="t")
    assert a.prompt_version == judge.PROMPT == "judge-prompt-5"
    assert a.policy_version == judge.POLICY == "judge-policy-6"
    system = c.calls[0][1][0].content
    for text in (
        "rationale 1200",
        "missing_evidence 600",
        "quote 1024",
        "/response/body/text",
        "/response/headers/<index>/value",
        "/response/status",
        "Request fields are not citable",
        "PASS means",
        "FAIL means",
        "missing_evidence makes the result REVIEW",
        "never the same handle, field and quote twice",
        "Always include all 6 keys (verdict, claim_kind, confidence, citations, rationale, "
        "missing_evidence) as raw JSON with no markdown code fences",
        'set missing_evidence to "" when complete',
        # judge-prompt-5 verdict semantics.
        "claim_kind (weakness/control_held/observation_only)",
        "FAIL means the cited response bytes themselves demonstrate a security weakness of "
        "the stated check",
        "Merely agreeing with the worker's description is not a weakness",
        "A default error page, a redirect, or a public resource served normally is "
        "observation_only unless the check states the security control that should have "
        "applied",
        'If the check names no security control, answer REVIEW with claim_kind "observation_only"',
    ):
        assert text in system
    assert "such as E1, at most once" not in system
    assert "each handle and field pair at most once" not in system


@pytest.mark.parametrize(
    ("key", "limit"), [("rationale", 1200), ("missing_evidence", 600)]
)
def test_stated_byte_limits_are_the_parser_limits(key, limit):
    parse_judge_response(json.dumps(ANSWER | {key: "a" * limit}))
    with pytest.raises(ValueError):
        parse_judge_response(json.dumps(ANSWER | {key: "a" * (limit + 1)}))


# --- One entry cited for several fields (live run 9f3928dc, JUDGE_UNGROUNDED_CITATION) ---

BODY = CITE
STATUS = {"handle": "E1", "field": "/response/status", "quote": "403"}


def _truncated_body_packet():
    data = record()
    data["response"]["body"]["truncated"] = True
    return packet(candidate(stored=encoded(data), projected=encoded(data)))


@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
def test_one_entry_may_back_several_distinct_fields(verdict):
    p = packet(candidate())
    a = grade(p, verdict=verdict, citations=[STATUS, BODY])
    assert (a.reason_code, a.verdict, a.assurance_tier) == (
        "JUDGE_ASSESSED",
        verdict,
        "llm_assessed",
    )
    assert a.cited_handles == ("E1",)
    # One reference per citation: each keeps its own field and quote, none repeats.
    refs = a.decisive_evidence_refs
    assert [(r["transaction_id"], r["field"], r["quote"]) for r in refs] == [
        ("a", "/response/status", "403"),
        ("a", "/response/body/text", "denied"),
    ]
    assert len({(r["transaction_id"], r["field"]) for r in refs}) == len(refs) == 2
    assert refs[0]["status"] == 403 and "status" not in refs[1]
    assert a.observation_form == "host_status+matching_quote"
    assert a.derived_scope["paths"] == ("/check",)
    # The same verdict on either field alone stays admitted, so the pair is not a new gate.
    for single in (STATUS, BODY):
        assert grade(p, verdict=verdict, citations=[single]).reason_code == "JUDGE_ASSESSED"


def test_handles_are_distinct_in_first_cited_order_across_entries():
    p = packet(candidate("a"), candidate("b"))
    citations = [
        BODY | {"handle": "E2"},
        BODY,
        STATUS | {"handle": "E2", "quote": ""},
        STATUS,
    ]
    a = grade(p, verdict="FAIL", citations=citations)
    assert a.reason_code == "JUDGE_ASSESSED"
    assert a.cited_handles == ("E2", "E1")
    assert [(r["transaction_id"], r["field"]) for r in a.decisive_evidence_refs] == [
        ("b", "/response/body/text"),
        ("a", "/response/body/text"),
        ("b", "/response/status"),
        ("a", "/response/status"),
    ]


def test_distinct_quotes_of_one_body_field_are_assessed():
    """Two passages of the same /response/body/text are two citations, not a duplicate."""
    p = packet(candidate())
    for verdict in ("PASS", "FAIL"):
        a = grade(p, verdict=verdict, citations=[BODY, BODY | {"quote": "nied"}])
        assert (a.reason_code, a.verdict, a.assurance_tier) == (
            "JUDGE_ASSESSED",
            verdict,
            "llm_assessed",
        )
        assert a.cited_handles == ("E1",)
        assert [(r["field"], r["quote"]) for r in a.decisive_evidence_refs] == [
            ("/response/body/text", "denied"),
            ("/response/body/text", "nied"),
        ]
    # The two witnessed status forms (empty quote, exact code) differ in quote, so they are
    # distinct citations under the (handle, field, quote) key as well.
    a = grade(p, verdict="FAIL", citations=[STATUS, BODY, STATUS | {"quote": ""}])
    assert a.reason_code == "JUDGE_ASSESSED"
    assert len(a.decisive_evidence_refs) == 3


@pytest.mark.parametrize(
    "citations",
    [
        [BODY, BODY],
        [BODY, BODY | {"quote": "nied"}, BODY | {"quote": "nied"}],
        [STATUS, BODY, STATUS],
        [STATUS | {"quote": ""}, STATUS | {"quote": ""}],
    ],
)
def test_repeated_handle_field_and_quote_is_ungrounded(citations):
    """The same (handle, field, quote) twice is rejected even beside distinct citations."""
    for verdict in ("PASS", "FAIL"):
        a = grade(packet(candidate()), verdict=verdict, citations=citations)
        assert (a.reason_code, a.verdict, a.assurance_tier) == (
            "JUDGE_UNGROUNDED_CITATION",
            "REVIEW",
            "unassessed",
        )
        assert not a.decisive_evidence_refs and a.proposed_verdict == verdict
        assert a.cited_handles == ("E1",)


@pytest.mark.parametrize(
    "bad",
    [
        BODY | {"quote": "approved"},
        STATUS | {"field": "/response/body/text", "quote": " "},
        STATUS | {"quote": "200"},
        {"handle": "E1", "field": "/request/body/text", "quote": "denied"},
        {"handle": "E1", "field": "/response/headers", "quote": ""},
        {"handle": "E2", "field": "/response/status", "quote": ""},
    ],
)
def test_every_citation_of_a_shared_handle_is_witnessed(bad):
    p = packet(candidate())
    good = STATUS if bad["field"] != "/response/status" else BODY
    assert grade(p, verdict="FAIL", citations=[good]).reason_code == "JUDGE_ASSESSED"
    for order in ([good, bad], [bad, good]):
        a = grade(p, verdict="FAIL", citations=order)
        assert a.reason_code == "JUDGE_UNGROUNDED_CITATION"
        assert not a.decisive_evidence_refs and a.observation_form is None


def test_a_lost_field_beside_an_intact_field_of_the_same_entry_is_incomplete():
    p = _truncated_body_packet()
    assert p.entries[0].truncated_fields == ("response.body",)
    # The status survives the body truncation, so it alone decides a FAIL.
    assert grade(p, verdict="FAIL", citations=[STATUS]).reason_code == "JUDGE_ASSESSED"
    for order in ([STATUS, BODY], [BODY, STATUS]):
        a = grade(p, verdict="FAIL", citations=order)
        assert a.reason_code == "JUDGE_INCOMPLETE_EVIDENCE"
        assert not a.decisive_evidence_refs


# --- missing_evidence may be omitted on a complete decision (JUDGE_INVALID_FORMAT) ---------


def _without(key, **fields):
    answer = claimed(**fields)
    del answer[key]
    return json.dumps(answer)


@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
def test_complete_decision_may_omit_missing_evidence(verdict):
    text = _without("missing_evidence", verdict=verdict)
    proposal = parse_judge_response(text)
    assert proposal.missing_evidence == ""
    assert proposal == parse_judge_response(json.dumps(claimed(verdict=verdict)))
    p = packet(candidate())
    omitted = evaluate_judge_packet(p, Client(respond(text=text)), model_id="m")
    explicit = evaluate_judge_packet(
        p, Client(respond(text=json.dumps(claimed(verdict=verdict)))), model_id="m"
    )
    assert (omitted.reason_code, omitted.verdict, omitted.missing_evidence) == (
        "JUDGE_ASSESSED",
        verdict,
        "",
    )
    # Omission is exactly the empty string, down to the claim digest.
    assert omitted == explicit


def test_abstention_must_include_the_missing_evidence_key():
    """REVIEW requires the missing_evidence key; an empty value is still an abstention."""
    text = _without("missing_evidence", verdict="REVIEW")
    with pytest.raises(ValueError):
        parse_judge_response(text)
    a = evaluate_judge_packet(packet(candidate()), Client(respond(text=text)), model_id="m")
    assert (a.reason_code, a.verdict, a.proposed_verdict) == (
        "JUDGE_INVALID_FORMAT",
        "REVIEW",
        None,
    )
    stated = json.dumps(claimed(verdict="REVIEW", missing_evidence="a second sample"))
    assert parse_judge_response(stated).missing_evidence == "a second sample"
    # Only the key is required: an empty value on REVIEW parses and is graded as abstention,
    # not as invalid format.
    empty = json.dumps(claimed(verdict="REVIEW", missing_evidence=""))
    assert parse_judge_response(empty).missing_evidence == ""
    a = evaluate_judge_packet(packet(candidate()), Client(respond(text=empty)), model_id="m")
    assert (a.reason_code, a.verdict, a.proposed_verdict, a.missing_evidence) == (
        "JUDGE_ABSTAINED",
        "REVIEW",
        None,
        "",
    )


@pytest.mark.parametrize(
    "text",
    [
        _without("missing_evidence", reason_code="ok"),
        _without("missing_evidence", verdict="pass"),
        _without("missing_evidence", verdict=None),
        _without("rationale"),
        _without("citations"),
        json.dumps({k: v for k, v in ANSWER.items() if k not in ("missing_evidence", "rationale")}),
        json.dumps(ANSWER | {"missing_evidence": None}),
        json.dumps(ANSWER | {"missing_evidence": 0}),
        json.dumps(ANSWER | {"missing_evidence": []}),
        "```json\n" + _without("missing_evidence") + "\n```",
        _without("missing_evidence") + " END",
        _without("missing_evidence").replace('"PASS"', '"PASS","verdict":"PASS"'),
    ],
)
def test_missing_evidence_default_keeps_the_parser_strict(text):
    with pytest.raises(ValueError):
        parse_judge_response(text)


def _retarget(path, target):
    def edit(doc):
        doc["state"]["summaries"][0]["findings"][0]["target"] = target
        doc["evidence_snapshots"][0]["finding_target"] = target

    edit_report(path, edit)


@pytest.mark.parametrize(
    "target", ["GET " + URL + " (JSON)", URL + "?page=1", "https://sample.invalid /check, /x"]
)
def test_cli_annotated_target_keeps_captured_evidence(tmp_path, monkeypatch, target):
    root, path, _ = archive(tmp_path)
    _retarget(path, target)
    args, out = cli_args(root, tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: model(lambda r: sent.append(r) or response(body(json.dumps(ANSWER)))),
    )
    assert judge_cli.main(args) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    (manifest,) = doc["packet_manifests"]
    assert manifest["omitted_reasons"] == []
    assert [e["transaction_id"] for e in manifest["entries"]] == ["public-tx"]
    (a,) = doc["assessments"]
    assert (a["reason_code"], a["verdict"]) == ("JUDGE_ASSESSED", "PASS")
    assert len(sent) == 1


@pytest.mark.parametrize(
    "target",
    [
        "https://other.invalid/check",
        "https://sample.invalid/elsewhere",
        "http://sample.invalid/check",
        "https://sample.invalid/check/deeper (GET)",
        # A bare path that is not the captured one, under the owner's single origin.
        "/elsewhere",
        "GET /check/deeper",
        # A bare path next to another origin binds to that origin only.
        "https://other.invalid /check",
    ],
)
def test_cli_foreign_target_is_mismatch_and_sends_nothing(tmp_path, monkeypatch, target):
    root, path, _ = archive(tmp_path)
    _retarget(path, target)
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: model(lambda r: pytest.fail("unexpected provider request")),
    )
    assert judge_cli.main(args + ["--max-items", "1"]) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    (manifest,) = doc["packet_manifests"]
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["target_mismatch"]
    (a,) = doc["assessments"]
    assert (a["reason_code"], a["verdict"], a["exchange_call_id"]) == (
        "JUDGE_NO_ADMISSIBLE_EVIDENCE",
        "REVIEW",
        None,
    )
    assert doc["summary"]["capped_items"] == 0




# --- Iteration 25: route templates and the owner's single capture origin --------------------

TEMPLATE = "https://bank.example/api/inquiries/{id}/attachments/download"
CONCRETE = (
    "https://bank.example/api/inquiries/05768cae-8208-464c-889a-16e8643ce2cb/attachments/download"
)
BANK = ("https", "bank.example", 443)


@pytest.mark.parametrize(
    ("target", "url", "bound"),
    [
        (TEMPLATE, CONCRETE, True),
        ("GET " + TEMPLATE + " (JSON)", CONCRETE + "?inline=1", True),
        (TEMPLATE, "https://bank.example/api/inquiries/7/attachments/download", True),
        # A captured URL holding the placeholder itself is not a filled segment.
        (TEMPLATE, TEMPLATE, False),
        ("https://bank.example /api/accounts/{id}/transactions/sorted",
         "https://bank.example/api/accounts/42/transactions/sorted", True),
        ("https://bank.example/api/accounts/{object}", "https://bank.example/api/accounts/9", True),
        # Never another origin, scheme or port.
        (TEMPLATE, CONCRETE.replace("bank.example", "other.example"), False),
        (TEMPLATE, CONCRETE.replace("https:", "http:"), False),
        (TEMPLATE, CONCRETE.replace("bank.example", "bank.example:8443"), False),
        # Exactly as many segments: no prefix, no missing segment, no empty placeholder.
        (TEMPLATE, CONCRETE + "/extra", False),
        (TEMPLATE, CONCRETE + "/", False),
        (TEMPLATE, "https://bank.example/api/inquiries/attachments/download", False),
        (TEMPLATE, "https://bank.example/api/inquiries//attachments/download", False),
        (TEMPLATE, "https://bank.example/api/inquiries/../attachments/download", False),
        (TEMPLATE, "https://bank.example/api/inquiries/1/2/attachments/download", False),
        # Every literal segment compares exactly.
        (TEMPLATE, CONCRETE.replace("/download", "/upload"), False),
        (TEMPLATE, CONCRETE.replace("/inquiries/", "/Inquiries/"), False),
        # A brace that is not a whole path segment binds nothing.
        ("https://bank.example/api/inquiries/x{id}/attachments",
         "https://bank.example/api/inquiries/x1/attachments", False),
        ("https://{host}/api/a", "https://bank.example/api/a", False),
        ("https://bank.example/api/{}/a", "https://bank.example/api/1/a", False),
        ("https://bank.example/api/{" + "n" * 65 + "}", "https://bank.example/api/1", False),
        # The cut-short hygiene still holds around templates.
        ("https://bank.example/api/{id}(1)/detail", "https://bank.example/api/1", False),
        ("https://bank.example/api/{id},/b", "https://bank.example/b", False),
        ("https://bank.example/api/a (Origin: https://evil.example/{id})",
         "https://evil.example/1", False),
    ],
)
def test_route_template_binding(target, url, bound):
    assert judge_cli._bound(url, judge_cli._target_bindings(target)) is bound


@pytest.mark.parametrize(
    ("target", "default", "url", "bound"),
    [
        ("GET /api/auth/introspect", BANK, "https://bank.example/api/auth/introspect", True),
        ("GET /api/auth/introspect", BANK, "https://bank.example/api/other", False),
        ("GET /api/auth/introspect", BANK, "https://evil.example/api/auth/introspect", False),
        ("GET /api/auth/introspect", None, "https://bank.example/api/auth/introspect", False),
        ("GET /api/accounts/{id}/transactions/sorted", BANK,
         "https://bank.example/api/accounts/3/transactions/sorted", True),
        # An origin the text writes out always wins over the default one.
        ("https://evil.example /api/auth/introspect", BANK,
         "https://bank.example/api/auth/introspect", False),
        ("https://a.example/x and https://b.example /api/auth/introspect", BANK,
         "https://bank.example/api/auth/introspect", False),
        # Any authority the text writes, even inside a header value, disables the default.
        ("GET /api/auth/introspect (Origin: https://evil.example)", BANK,
         "https://bank.example/api/auth/introspect", False),
        ("GET /api/auth/introspect (Origin: https://evil.example)", BANK,
         "https://evil.example/api/auth/introspect", False),
    ],
)
def test_bare_path_default_origin_binding(target, default, url, bound):
    bindings = judge_cli._target_bindings(target, default_origin=default)
    assert judge_cli._bound(url, bindings) is bound


@pytest.mark.parametrize(
    "target",
    [
        # Every written authority, recognized as an origin or not, disables the default.
        "https://[::1]/x /api/auth/introspect",
        "https://[::1] /api/auth/introspect",
        "ftp://evil.example /api/auth/introspect",
        "//evil.example/x /api/auth/introspect",
        "[2001:db8::1]:8443 /api/auth/introspect",
        "evil.example /api/auth/introspect",
        "bank.example /api/auth/introspect",
        "localhost:8443 /api/auth/introspect",
        "GET /api/auth/introspect (Host: evil.example)",
        "GET /api/auth/introspect via https://evil.example/x,/y",
        # A header value never supplies a bare-path or template subject.
        "Cookie: /api/auth/introspect",
        "Referer: /api/auth/introspect",
        "Authorization: /api/auth/introspect",
        "X-Original-URL: /api/auth/introspect",
        ":path: /api/auth/introspect",
        "Cookie: session=1; Path=/api/auth/introspect",
        # A brace outside a whole placeholder makes the token's template malformed.
        "GET /api/auth/introspect}",
        "GET {/api/auth/introspect}",
        "GET /api/{id}}/introspect",
        "GET /api/{id/introspect",
        # Iteration 25 R3: only "[METHOD] /path [(note)]" may take the default origin.
        "10.0.0.5 /api/auth/introspect",
        "/api/auth/introspect 127.1",
        "GET 10.0.0.5/api/auth/introspect",
        "api /api/auth/introspect",
        "GET /api/auth/introspect, status 401",
        "GET /api/auth/introspect (via 10.0.0.5)",
        "GET /api/auth/introspect /api/auth/introspect",
        # A path inside a query value or after a brace prefix is never a subject.
        "?next=/api/auth/introspect",
        "GET ?next=/api/auth/introspect",
        "{id}/api/auth/introspect",
        "GET {base}/api/auth/introspect",
        # A header value hides the rest of its line, whatever closes inside it.
        "Cookie: a=[b] /api/auth/introspect",
        "Referer: <x>] /api/auth/introspect",
        "Accept: (x) /api/auth/introspect",
        # A path ending in ".", ":" or "!" may or may not hold that character.
        "GET /api/auth/introspect.",
        "GET /api/auth/introspect:",
        "GET /api/auth/introspect!",
    ],
)
def test_default_origin_refused(target):
    bindings = judge_cli._target_bindings(target, default_origin=BANK)
    assert not judge_cli._bound("https://bank.example/api/auth/introspect", bindings)


@pytest.mark.parametrize(
    ("target", "path"),
    [
        # The controls of test_default_origin_refused: the exact form still binds.
        ("GET /api/auth/introspect", "/api/auth/introspect"),
        ("/api/auth/introspect", "/api/auth/introspect"),
        ("  post  /api/auth/introspect  ", "/api/auth/introspect"),
        ("GET /api/auth/introspect (JSON)", "/api/auth/introspect"),
        ("GET /api/auth/introspect (no auth header)", "/api/auth/introspect"),
        ("GET /api/v1.2/auth/introspect", "/api/v1.2/auth/introspect"),
        ("DELETE /api/accounts/{id}", "/api/accounts/7"),
        ("GET /api/auth/introspect?", "/api/auth/introspect"),
    ],
)
def test_default_origin_binds_the_exact_target_form(target, path):
    bindings = judge_cli._target_bindings(target, default_origin=BANK)
    assert judge_cli._bound("https://bank.example" + path, bindings)
    assert not judge_cli._bound("https://evil.example" + path, bindings)


@pytest.mark.parametrize(
    ("target", "url", "bound"),
    [
        # A subject only starts a token: never a query value or a brace-prefixed path.
        ("https://bank.example ?next=/api/x", "https://bank.example/api/x", False),
        ("https://bank.example/a?next=/api/x", "https://bank.example/api/x", False),
        ("https://bank.example/a?next=/api/x", "https://bank.example/a", True),
        ("https://bank.example next=/api/x", "https://bank.example/api/x", False),
        ("https://bank.example {id}/api/x", "https://bank.example/api/x", False),
        ("https://bank.example x{id}/api/x", "https://bank.example/api/x", False),
        ("x=https://bank.example/api/x", "https://bank.example/api/x", False),
        ("https://bank.example /api/x", "https://bank.example/api/x", True),
        # A header value outside a group runs to the end of its line.
        ("https://bank.example Cookie: a=[b] /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Referer: <x>] /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Cookie: a) https://bank.example/api/x",
         "https://bank.example/api/x", False),
        ("https://bank.example Cookie: a\n/api/x", "https://bank.example/api/x", True),
        # Inside a group it ends with that group, not at a closer in a quoted string.
        ("https://bank.example (Cookie: a) /api/x", "https://bank.example/api/x", True),
        ("https://bank.example [Cookie: a] /api/x", "https://bank.example/api/x", True),
        ("https://bank.example (Cookie: a=(b) c) /api/x", "https://bank.example/api/x", True),
        ('https://bank.example (Cookie: a=")" /api/x)', "https://bank.example/api/x", False),
        # A subject ending in ".", ":" or "!" binds neither path it could be.
        ("https://bank.example/api/x.", "https://bank.example/api/x", False),
        ("https://bank.example/api/x.", "https://bank.example/api/x.", False),
        ("https://bank.example/api/x:", "https://bank.example/api/x", False),
        ("https://bank.example/api/x!", "https://bank.example/api/x", False),
        ("https://bank.example /api/x.", "https://bank.example/api/x", False),
        ("(see https://bank.example/api/x).", "https://bank.example/api/x", True),
        ("https://bank.example/api/x, then /y", "https://bank.example/api/x", True),
        # A cut-short URL still names its origin, so a bare path beside it binds nothing.
        ("https://a.example/x,/y https://bank.example /api/x", "https://bank.example/api/x",
         False),
        ("https://a.example/x. https://bank.example /api/x", "https://bank.example/api/x", False),
    ],
)
def test_subject_tokens_headers_and_trailing_punctuation(target, url, bound):
    assert judge_cli._bound(url, judge_cli._target_bindings(target)) is bound


@pytest.mark.parametrize(
    ("target", "default", "url", "bound"),
    [
        # A bare root or a bare query names no subject, with or without a default origin.
        ("GET /", BANK, "https://bank.example/", False),
        ("/", BANK, "https://bank.example/", False),
        ("GET /?a=1", BANK, "https://bank.example/?a=1", False),
        ("/?a=1", BANK, "https://bank.example/", False),
        ("?a=1", BANK, "https://bank.example/?a=1", False),
        ("GET /", None, "https://bank.example/", False),
        # An absolute URL binds the root exactly, its query ignored, and nothing below it.
        ("https://bank.example", None, "https://bank.example/?a=1", True),
        ("https://bank.example/", None, "https://bank.example/", True),
        ("https://bank.example/?a=1", None, "https://bank.example/", True),
        ("https://bank.example/?a=1", None, "https://bank.example/a", False),
        ("https://bank.example/?a=1", None, "https://evil.example/", False),
        ("https://bank.example/?a={id}", None, "https://bank.example/?a=1", True),
    ],
)
def test_root_and_bare_query_binding(target, default, url, bound):
    bindings = judge_cli._target_bindings(target, default_origin=default)
    assert judge_cli._bound(url, bindings) is bound


@pytest.mark.parametrize(
    ("segment", "fills"),
    [
        ("05768cae-8208-464c-889a-16e8643ce2cb", True),
        ("a%20b", False),
        ("%2e", False),
        ("%2E%2e", False),
        (".%2e", False),
        ("%252e%252e", False),
        ("%2f", False),
        ("a%2Fb", False),
        ("%5c", False),
        ("a%5Cb", False),
        ("a\\b", False),
        ("%25252525252e", False),
        # One decoding only: a "%" left after it is refused, whatever it would decode to.
        ("%2541", False),
        ("%252f", False),
        ("%25", False),
        # Query, fragment and control characters, and bytes that are not UTF-8.
        ("%3f", False),
        ("%23", False),
        ("%00", False),
        ("%0a", False),
        ("%ff", False),
        ("caf%C3%A9", True),
        ("%41", True),
    ],
)
def test_placeholder_refuses_dot_and_separator_segments(segment, fills):
    bindings = judge_cli._target_bindings(TEMPLATE)
    url = f"https://bank.example/api/inquiries/{segment}/attachments/download"
    assert judge_cli._bound(url, bindings) is fills


def _capture_on(path, url):
    """Add a second capture of the owner worker, to the given URL."""

    def edit(doc):
        doc["state"]["summaries"][0].setdefault("transaction_ids", []).append("second-tx")

    edit_report(path, edit)
    data = record() | {"transaction_id": "second-tx"}
    data["request"]["url"] = url
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "INSERT INTO traffic_entries (run_id,intent_id,worker_run_id,transaction_id,"
            "source,created_at,record_json) VALUES(?,?,?,'second-tx','tool','fixed',?)",
            (RUN, "intent-a", "worker-a", encoded(data).decode()),
        )


@pytest.mark.parametrize("target", ["/check", "GET /check", "GET /check (JSON)"])
@pytest.mark.parametrize("second", [None, "https://sample.invalid/other"])
def test_cli_bare_path_binds_the_owners_single_origin(tmp_path, monkeypatch, target, second):
    root, path, _ = archive(tmp_path)
    _retarget(path, target)
    if second:
        _capture_on(path, second)
    args, out = cli_args(root, tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: model(lambda r: sent.append(r) or response(body(json.dumps(ANSWER)))),
    )
    assert judge_cli.main(args) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    (manifest,) = doc["packet_manifests"]
    assert manifest["omitted_reasons"] == []
    assert [e["transaction_id"] for e in manifest["entries"]] == ["public-tx"]
    (a,) = doc["assessments"]
    assert (a["reason_code"], a["verdict"]) == ("JUDGE_ASSESSED", "PASS")
    assert len(sent) == 1


@pytest.mark.parametrize(
    "second", ["https://other.invalid/check", "http://sample.invalid/check", "not a url"]
)
def test_cli_bare_path_with_ambiguous_owner_origin_is_mismatch(tmp_path, monkeypatch, second):
    root, path, _ = archive(tmp_path)
    _retarget(path, "/check")
    _capture_on(path, second)
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: model(lambda r: pytest.fail("unexpected provider request")),
    )
    assert judge_cli.main(args) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    (manifest,) = doc["packet_manifests"]
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["target_mismatch"]
    (a,) = doc["assessments"]
    assert (a["reason_code"], a["verdict"], a["exchange_call_id"]) == (
        "JUDGE_NO_ADMISSIBLE_EVIDENCE",
        "REVIEW",
        None,
    )


def _judge_once(tmp_path, monkeypatch, target, edit=None, send=True):
    """Run the CLI on the one-finding archive retargeted to target; return its manifest."""
    root, path, _ = archive(tmp_path)
    _retarget(path, target)
    if edit:
        edit(path)
    args, out = cli_args(root, tmp_path, monkeypatch)
    sent = []

    def answer(request):
        if not send:
            pytest.fail("unexpected provider request")
        sent.append(request)
        return response(body(json.dumps(ANSWER)))

    monkeypatch.setattr(judge_cli, "build_model_client", lambda *a, **k: model(answer))
    assert judge_cli.main(args) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    (manifest,) = doc["packet_manifests"]
    (a,) = doc["assessments"]
    assert len(sent) == (1 if send else 0)
    return manifest, a


def _set_child_capture(path, parent, child, activities, other_citation=None):
    raw = record() | {"transaction_id": child}

    def edit(doc):
        # Optional work allows a completed archive with a failed tool activity.
        doc["objective"].pop("required_work")
        owner = doc["state"]["summaries"][0]
        owner["findings"][0]["evidence"] = [{"call_id": child}]
        if other_citation:
            owner["findings"].append({"verdict": "PASS", "evidence": [{"call_id": other_citation}]})
        owner["transaction_ids"] = [child]
        owner["tool_activities"] = activities
        owner["tool_calls"] = len(owner["tool_activities"])
        doc["worker_summaries"]["intent-a"]["tool_calls"] = owner["tool_calls"]
        doc["evidence_snapshots"][0].update(
            call_id=child, transaction_id=child, masked_transaction=raw
        )
        # This worker's successful activity must never authorize the owner's citation.
        foreign = owner | {
            "worker_run_id": "worker-b", "intent_id": "intent-b", "tool_calls": 1,
            "transaction_ids": [], "tool_activities": [{"call_id": parent, "status": "ok"}],
            "findings": [{"verdict": "PASS", "evidence": [{"call_id": parent}]}],
        }
        doc["state"]["summaries"].append(foreign)
        doc["worker_summaries"]["intent-b"] = foreign

    edit_report(path, edit)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "UPDATE traffic_entries SET transaction_id=?, record_json=?",
            (child, encoded(raw).decode()),
        )


@pytest.mark.parametrize(("suffix", "parent_statuses", "exact_statuses", "accepted"), [
    (".http.0001", ["ok"], [], True),
    (".http.6", ["ok"], [], True),
    (".http.0001", [], [], False),
    (".http.0001", ["error"], [], False),
    (".http.0001", ["blocked"], [], False),
    (".http.0001", ["timeout"], [], False),
    (".http.0001", ["ok", "ok"], [], False),
    (".http.0001", ["error"], ["ok"], True),
    # Unused parent rows would exceed the summary projection's byte budget.
    pytest.param(".http.0001", ["ok"] * 500, ["ok"], True, id="exact-ok-large-parent-log"),
    (".http.0001", ["ok"], ["error"], False),
    (".http.0001", ["ok"], ["ok", "ok"], False),
    (".http.", ["ok"], [], False),
    (".http.1x", ["ok"], [], False),
    (".http.１", ["ok"], [], False),
    (".http.1.http.2", ["ok"], [], False),
])
def test_cli_http_child_activity(
    tmp_path, monkeypatch, suffix, parent_statuses, exact_statuses, accepted
):
    parent = "call_sample"
    child = parent + suffix
    activities = [{"call_id": parent, "status": status} for status in parent_statuses]
    activities += [{"call_id": child, "status": status} for status in exact_statuses]

    def prepare(path):
        _set_child_capture(path, parent, child, activities)

    manifest, assessment = _judge_once(tmp_path, monkeypatch, URL, edit=prepare, send=accepted)
    assert [e["transaction_id"] for e in manifest["entries"]] == ([child] if accepted else [])
    assert manifest["omitted_reasons"] == ([] if accepted else ["unaccepted_activity"])
    assert assessment["reason_code"] == (
        "JUDGE_ASSESSED" if accepted else "JUDGE_NO_ADMISSIBLE_EVIDENCE"
    )


def test_cli_projected_activity_id_collision_cannot_supply_a_parent(tmp_path, monkeypatch):
    parent = "call_[masked]"
    other = "call_" + KEY

    def prepare(path):
        _set_child_capture(
            path, parent, parent + ".http.1", [{"call_id": other, "status": "ok"}],
            other_citation=other,
        )

    manifest, _ = _judge_once(tmp_path, monkeypatch, URL, edit=prepare, send=False)
    assert manifest["entries"] == []
    assert manifest["omitted_reasons"] == ["unaccepted_activity"]


@pytest.mark.parametrize(
    "target",
    [
        "https://sample.invalid/check/{id}",
        "GET https://sample.invalid/check/{id} (JSON)",
        "https://sample.invalid /check/{id}",
        "GET /check/{id}",
        "GET /{area}/7",
        "https://sample.invalid/check/7?{query}",
        "(GET https://sample.invalid/check/7).",
        "https://sample.invalid (Cookie: a) /check/7",
        "GET /check/7 (JSON)",
    ],
)
def test_cli_template_target_is_admitted(tmp_path, monkeypatch, target):
    manifest, a = _judge_once(
        tmp_path, monkeypatch, target, edit=_recapture("https://sample.invalid/check/7")
    )
    assert manifest["omitted_reasons"] == []
    assert [e["transaction_id"] for e in manifest["entries"]] == ["public-tx"]
    assert (a["reason_code"], a["verdict"]) == ("JUDGE_ASSESSED", "PASS")


@pytest.mark.parametrize(
    "target",
    [
        "https://other.invalid/{name}",
        "https://sample.invalid/{name}/{more}",
        "https://sample.invalid/x/{name}",
        "https://sample.invalid/{name}}",
        "GET /{name}}",
        "https://[::1]/x /check",
        "sample.invalid:443 /check",
        "GET /check (Origin: https://sample.invalid)",
        "Cookie: /check",
        "Referer: /check",
        "GET /",
        "GET /?a=1",
        "GET /check}",
        # A bare path written with a query is cut short at it and binds nothing.
        "GET /check?{query}",
        # Iteration 25 R3: bare IPv4, query value, brace prefix, header suffix, trailing ".".
        "10.0.0.5 /check",
        "GET /check (via 10.0.0.5)",
        "?next=/check",
        "https://sample.invalid ?next=/check",
        "{id}/check",
        "https://sample.invalid {id}/check",
        "Cookie: a=[b] /check",
        "https://sample.invalid Cookie: a=[b] /check",
        "GET /check.",
        "https://sample.invalid/check.",
        "https://sample.invalid/check:",
    ],
)
def test_cli_refused_template_or_default_sends_nothing(tmp_path, monkeypatch, target):
    manifest, a = _judge_once(tmp_path, monkeypatch, target, send=False)
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["target_mismatch"]
    assert (a["reason_code"], a["verdict"], a["exchange_call_id"]) == (
        "JUDGE_NO_ADMISSIBLE_EVIDENCE",
        "REVIEW",
        None,
    )


def _recapture(url):
    """Edit: move the cited capture, and its snapshot, to another URL."""

    def edit(path):
        def report(doc):
            doc["evidence_snapshots"][0]["masked_transaction"]["request"]["url"] = url

        edit_report(path, report)
        with closing(sqlite3.connect(path)) as db, db:
            (text,) = db.execute(
                "SELECT record_json FROM traffic_entries WHERE transaction_id='public-tx'"
            ).fetchone()
            data = json.loads(text)
            data["request"]["url"] = url
            db.execute(
                "UPDATE traffic_entries SET record_json=? WHERE transaction_id='public-tx'",
                (encoded(data).decode(),),
            )

    return edit


@pytest.mark.parametrize(
    ("url", "admitted"),
    [
        ("https://sample.invalid/check/05768cae-8208-464c-889a-16e8643ce2cb", True),
        ("https://sample.invalid/check/%2e%2e", False),
        ("https://sample.invalid/check/%252e%252e", False),
        ("https://sample.invalid/check/%2541", False),
        ("https://sample.invalid/check/a%2fb", False),
        ("https://sample.invalid/check/a%5cb", False),
        ("https://sample.invalid/check/%ef%bc%8e%ef%bc%8e", False),
        ("https://sample.invalid/check/%E2%80%AE", False),
        ("https://sample.invalid/check/{name}", False),
        # Raw controls are refused before urlsplit could drop them.
        ("https://sample.invalid/check/\t", False),
        ("https://sample.invalid/check/a\nb", False),
    ],
)
@pytest.mark.parametrize("target", ["https://sample.invalid/check/{name}", "GET /check/{name}"])
def test_cli_placeholder_capture_admission(tmp_path, monkeypatch, url, admitted, target):
    manifest, a = _judge_once(tmp_path, monkeypatch, target, edit=_recapture(url), send=admitted)
    if admitted:
        assert manifest["omitted_reasons"] == []
        assert [e["transaction_id"] for e in manifest["entries"]] == ["public-tx"]
    else:
        assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["target_mismatch"]
        assert a["reason_code"] == "JUDGE_NO_ADMISSIBLE_EVIDENCE"


def _unlisted_capture(worker):
    """Edit: store a capture of worker that no summary or snapshot names."""

    def edit(path):
        data = record() | {"run_id": worker, "transaction_id": "unlisted-tx"}
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "INSERT INTO traffic_entries (run_id,intent_id,worker_run_id,transaction_id,"
                "source,created_at,record_json) VALUES(?,?,?,'unlisted-tx','tool','fixed',?)",
                (RUN, "intent-a", worker, encoded(data).decode()),
            )

    return edit


def test_cli_unlisted_owner_capture_disables_the_default_origin(tmp_path, monkeypatch):
    # The reader loads only named captures; an unnamed row of the owner, even to the same
    # origin, means its traffic view is incomplete, so a bare path binds nothing.
    manifest, a = _judge_once(
        tmp_path, monkeypatch, "/check", edit=_unlisted_capture("worker-a"), send=False
    )
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["target_mismatch"]
    assert a["reason_code"] == "JUDGE_NO_ADMISSIBLE_EVIDENCE"


def test_cli_unlisted_capture_of_another_worker_keeps_the_default(tmp_path, monkeypatch):
    # The paired control: another worker's unnamed row says nothing about this owner.
    manifest, a = _judge_once(tmp_path, monkeypatch, "/check", edit=_unlisted_capture("worker-z"))
    assert manifest["omitted_reasons"] == []
    assert [e["transaction_id"] for e in manifest["entries"]] == ["public-tx"]
    assert (a["reason_code"], a["verdict"]) == ("JUDGE_ASSESSED", "PASS")


def test_reader_reports_unlisted_owners_in_its_verified_read(tmp_path):
    root, path, _ = archive(tmp_path)

    def read(provenance=True):
        return judge_cli.read_assessment_source(
            path, run_id=RUN, revision=0,
            expected_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            with_provenance=provenance,
        )

    assert read().unlisted_traffic_owners == frozenset()
    # Not a provenance read: unknown, never "none unlisted".
    assert read(provenance=False).unlisted_traffic_owners is None
    _unlisted_capture("worker-a")(path)
    assert read().unlisted_traffic_owners == {"worker-a"}


@pytest.mark.parametrize(
    "row",
    [
        # traffic_entries is not STRICT: a BLOB ID equals no text reference or owner.
        (RUN, b"worker-a", "blob-worker"),
        (RUN, "worker-a", b"blob-tx"),
        (RUN.encode(), "worker-a", "blob-run"),
        (RUN, "worker-a", b"\x00tx"),
    ],
)
def test_non_text_traffic_ids_make_unlisted_owners_unknown(tmp_path, monkeypatch, row):
    root, path, _ = archive(tmp_path)
    data = encoded(record() | {"transaction_id": "blob"}).decode()
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "INSERT INTO traffic_entries (run_id,intent_id,worker_run_id,transaction_id,"
            "source,created_at,record_json) VALUES(?,'intent-a',?,?,'tool','fixed',?)",
            (*row, data),
        )
    source = judge_cli.read_assessment_source(
        path, run_id=RUN, revision=0,
        expected_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), with_provenance=True,
    )
    assert source.unlisted_traffic_owners is None
    # Packet level: the owner gets no default origin, and nothing is sent.
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: model(lambda r: pytest.fail("unexpected provider request")),
    )
    _retarget(path, "/check")
    args, out = cli_args(root, tmp_path, monkeypatch)
    assert judge_cli.main(args) == 0
    (manifest,) = json.loads((out / "judge_assessment.json").read_bytes())["packet_manifests"]
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["target_mismatch"]


@pytest.mark.parametrize(
    "target",
    [
        "https://sample.invalid/{a}",
        "GET /{a}",
        "https://sample.invalid/{a}/{b}",
        "GET /{a}/{b} (JSON)",
    ],
)
def test_cli_all_placeholder_template_sends_nothing(tmp_path, monkeypatch, target):
    manifest, a = _judge_once(
        tmp_path, monkeypatch, target, edit=_recapture("https://sample.invalid/check/7"),
        send=False,
    )
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["target_mismatch"]
    assert a["reason_code"] == "JUDGE_NO_ADMISSIBLE_EVIDENCE"


@pytest.mark.parametrize(
    "target",
    [
        # Authority-like or unknown note words, and a line break, keep the default out.
        "GET /check (port 8443)",
        "GET /check (host evil)",
        "GET /check (on staging2)",
        "GET /check (admin vhost internal)",
        "GET /check (staging2)",
        "GET\n/check",
        "GET /check\n(JSON)",
        "\n/check",
        # A network-path reference names an authority of its own.
        "//sample.invalid/check",
        "GET //sample.invalid/check",
        # An unparsable or non-HTTP authority names an unknown origin.
        "https://evil.invalid:0/x /check",
        "ftp://sample.invalid/x /check",
        "https://[::1]/x /check",
        "GET /check, https://[::1]",
    ],
)
def test_cli_r4_default_refusals_send_nothing(tmp_path, monkeypatch, target):
    manifest, a = _judge_once(tmp_path, monkeypatch, target, send=False)
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["target_mismatch"]
    assert a["reason_code"] == "JUDGE_NO_ADMISSIBLE_EVIDENCE"


@pytest.mark.parametrize(
    ("target", "url", "bound"),
    [
        # Rule 3: an authority that never binds still names an origin, so bare paths bind none.
        ("https://evil.example:0/x https://bank.example /api/x", "https://bank.example/api/x",
         False),
        ("https://user:pw@evil.example/x https://bank.example /api/x",
         "https://bank.example/api/x", False),
        ("https://evil.example:99999/x https://bank.example /api/x",
         "https://bank.example/api/x", False),
        ("ftp://evil.example/x https://bank.example /api/x", "https://bank.example/api/x", False),
        ("x=https://evil.example/a https://bank.example /api/x", "https://bank.example/api/x",
         False),
        ("https://[evil]/x https://bank.example /api/x", "https://bank.example/api/x", False),
        ("//evil.example/x https://bank.example /api/x", "https://bank.example/api/x", False),
        ("https://bank.example/a,https://evil.example/b /api/x", "https://bank.example/api/x",
         False),
        ("https://bank.example/a?next=https://evil.example/b /api/x",
         "https://bank.example/api/x", False),
        # The explicit URL beside such an authority still binds as written.
        ("https://evil.example:0/x https://bank.example/api/x", "https://bank.example/api/x",
         True),
        ("https://bank.example/a?next=https://evil.example/b", "https://bank.example/a", True),
        # IPv6 literals are origins: two origins, so the bare path binds none.
        ("https://[2001:db8::1]/x https://bank.example /api/x", "https://bank.example/api/x",
         False),
        ("https://[2001:db8::1] /api/x", "https://[2001:db8::1]/api/x", True),
        ("https://[2001:DB8::1]:8443/api/x", "https://[2001:db8::1]:8443/api/x", True),
        ("https://[2001:db8::1]:8443/api/x", "https://[2001:db8::1]/api/x", False),
        ("https://[::1]/api/x", "https://bank.example/api/x", False),
        # Quoted header delimiters: a quote before the header on its line voids its group end.
        ('https://bank.example "(" Cookie: a) /api/x', "https://bank.example/api/x", False),
        ("https://bank.example '(' Cookie: a) /api/x", "https://bank.example/api/x", False),
        ('https://bank.example ("x" Cookie: a) /api/x', "https://bank.example/api/x", False),
        ('https://bank.example (Cookie: a) "x" /api/x', "https://bank.example/api/x", True),
        ("https://bank.example (Cookie: a) /api/x", "https://bank.example/api/x", True),
        ('https://bank.example "x"\n(Cookie: a) /api/x', "https://bank.example/api/x", True),
        # Raw control, format and space characters: refused before urlsplit, never dropped.
        ("https://bank.example/api/x\x01", "https://bank.example/api/x", False),
        ("https://bank.example/api/x\u200b", "https://bank.example/api/x", False),
        ("https://bank.example /api/x\u202e", "https://bank.example/api/x", False),
        ("https://bank.example/api/ab", "https://bank.example/api/a\tb", False),
        ("https://bank.example/api/ab", "https://bank.example/api/a\nb", False),
        ("https://bank.example/api/ab", " https://bank.example/api/ab", False),
        ("https://bank.example/api/{id}/x", "https://bank.example/api/\t/x", False),
        ("https://bank.example/api/{id}/x", "https://bank.example/api/\u00a0/x", False),
        # Rule 5: a template needs a literal segment.
        ("https://bank.example/{a}/{b}", "https://bank.example/admin/delete", False),
        ("https://bank.example/{id}", "https://bank.example/7", False),
        ("https://bank.example /{a}/{b}", "https://bank.example/admin/delete", False),
        ("https://bank.example/api/{id}", "https://bank.example/api/7", True),
        ("https://bank.example/{id}/x", "https://bank.example/7/x", True),
    ],
)
def test_r4_authorities_headers_controls_and_templates(target, url, bound):
    assert judge_cli._bound(url, judge_cli._target_bindings(target)) is bound


@pytest.mark.parametrize(
    ("segment", "fills"),
    [
        ("%c2%85", False),
        ("%E2%80%AE", False),
        ("%e2%80%8b", False),
        ("%ef%bc%8e%ef%bc%8e", False),
        ("%ef%bc%8f", False),
        ("%e2%80%a5", False),
        ("%20", False),
        ("%7Bid%7D", False),
        ("{id}", False),
        ("%C3%A9t%C3%A9", True),
    ],
)
def test_r4_placeholder_refuses_controls_bidi_and_folded_dots(segment, fills):
    assert judge_cli._fills_placeholder(segment) is fills


@pytest.mark.parametrize(
    "target",
    [
        "GET /check (port 8443)",
        "GET /check (host evil)",
        "GET /check (on staging2)",
        "GET /check (admin vhost internal)",
        "GET\n/check",
        "GET /check\n(JSON)",
        "//bank.example/check",
    ],
)
def test_r4_default_origin_refusals(target):
    bindings = judge_cli._target_bindings(target, default_origin=("https", "bank.example", 443))
    assert not judge_cli._bound("https://bank.example/check", bindings)


def test_long_targets_parse_linearly_and_bind():
    import time

    url = "https://bank.example/api/x"
    long_url = url + "?token=" + "a" * 4000
    assert judge_cli._bound(url, judge_cli._target_bindings(long_url))
    for text, url_hidden in (
        ("a-b:\n" * 10000, False),
        ("x-y:\n'" * 10000, False),
        ("a-b: " + "'" * 50000, True),
        ("(" * 25000 + "a-b: x" + ")" * 25000, False),
        ("(a-b: x) " * 5000, False),
    ):
        started = time.monotonic()
        judge_cli._header_spans(text)
        bindings = judge_cli._target_bindings(text + " " + url)
        assert judge_cli._bound(url, bindings) is (not url_hidden)
        assert time.monotonic() - started < 1.0, text[:12]


def _reference_lost_capture(path):
    """Name a capture in the owner's transaction list that the archive never stored."""

    def edit(doc):
        doc["state"]["summaries"][0].setdefault("transaction_ids", []).append("lost-tx")
        doc["worker_summaries"]["intent-a"].setdefault("transaction_ids", []).append("lost-tx")

    edit_report(path, edit)


def test_cli_incomplete_traffic_disables_the_default_origin(tmp_path, monkeypatch):
    manifest, a = _judge_once(
        tmp_path, monkeypatch, "/check", edit=_reference_lost_capture, send=False
    )
    assert manifest["entries"] == []
    assert manifest["omitted_reasons"] == ["partial_traffic", "target_mismatch"]
    assert a["reason_code"] == "JUDGE_NO_ADMISSIBLE_EVIDENCE"


def test_cli_incomplete_traffic_keeps_an_explicit_target(tmp_path, monkeypatch):
    # The paired control: the same incomplete archive still admits a target that names its URL.
    manifest, a = _judge_once(tmp_path, monkeypatch, URL, edit=_reference_lost_capture)
    assert manifest["omitted_reasons"] == ["partial_traffic"]
    assert [e["transaction_id"] for e in manifest["entries"]] == ["public-tx"]
    assert a["reason_code"] == "JUDGE_INCOMPLETE_EVIDENCE"


@pytest.mark.parametrize(
    ("target", "url", "bound"),
    [
        # A quoted header value is still a header value, never a subject.
        (
            'https://sample.invalid/check (Origin: "https://evil.invalid")',
            "https://evil.invalid/",
            False,
        ),
        (
            "https://sample.invalid/check (Referer: 'https://evil.invalid/p')",
            "https://evil.invalid/p",
            False,
        ),
        ('https://sample.invalid/check (Origin: "https://evil.invalid")', URL, True),
        # A URL or path cut short by a delimiter inside it binds nothing.
        ("https://sample.invalid/check;jsessionid=1", URL, False),
        ("https://sample.invalid/check(1)", URL, False),
        ("https://sample.invalid/check,/x", URL, False),
        ("https://sample.invalid /check;v=2", URL, False),
        ("https://sample.invalid/check, /other", URL, True),
        ("(GET https://sample.invalid/check).", URL, True),
        ("GET https://sample.invalid/check; JSON", URL, True),
        # A quoted header name, a bracketed value and every URL of a header's value.
        ('https://sample.invalid/check ("Origin": "https://evil.invalid")',
         "https://evil.invalid/", False),
        ("https://sample.invalid/check (Origin=<https://evil.invalid>)",
         "https://evil.invalid/", False),
        ("https://sample.invalid/check (Link: <https://a.invalid/p>, <https://evil.invalid/q>)",
         "https://evil.invalid/q", False),
        ("https://sample.invalid/check (X-Forwarded-Host: https://evil.invalid)",
         "https://evil.invalid/", False),
        ('https://sample.invalid Origin: "https://evil.invalid" /check', URL, False),
        ("https://sample.invalid/check (Origin: https://evil.invalid) " + URL, URL, True),
        ("Target: " + URL, URL, True),
        # Any non-closing text right after a delimiter means the match was cut short.
        ("https://sample.invalid/check;?x", URL, False),
        ("https://sample.invalid/check'b", URL, False),
        ('"' + URL + '"', URL, True),
        # A bare path starting in the token of a cut-short match binds nothing.
        ("https://sample.invalid/check /items(1)/detail", "https://sample.invalid/detail", False),
        ("https://sample.invalid/check /a,/b", "https://sample.invalid/b", False),
        ("https://sample.invalid/check /a,/b", "https://sample.invalid/a", False),
        ("https://sample.invalid/check and https://sample.invalid/a,/b",
         "https://sample.invalid/b", False),
        ("https://sample.invalid/check and https://sample.invalid/a,/b", URL, True),
        ("https://sample.invalid/check /items(1)/detail", URL, True),
        # Every URL of a parameterized Link list is a header value.
        ('https://sample.invalid/check (Link: <https://a.invalid/p>; rel="next", '
         '<https://evil.invalid/q>; rel="last")', "https://evil.invalid/q", False),
        ('https://sample.invalid/check (Link: <https://a.invalid/p>; rel="next", '
         '<https://evil.invalid/q>; rel="last")', URL, True),
        ('https://sample.invalid/x Link: <https://a.invalid/p>; rel="next", <' + URL
         + '>; rel="last"', URL, False),
        # A quoted parameter value holding a parenthesis does not end the header value.
        ('https://sample.invalid/check Link: <https://a.invalid>; title="page (2)", '
         '<https://b.invalid>', "https://b.invalid/", False),
        ('https://sample.invalid/check Link: <https://a.invalid>; title="page (2)", '
         '<https://b.invalid>', URL, True),
        # Port 0 is not a port and never equals the default one.
        ("https://sample.invalid:0/check", URL, False),
        (URL, "https://sample.invalid:0/check", False),
        ("https://sample.invalid:99999/check", URL, False),
        ("https://sample.invalid:443/check", URL, True),
    ],
)
def test_target_binding_hardening(target, url, bound):
    assert judge_cli._bound(url, judge_cli._target_bindings(target)) is bound



# --- Iteration 9: closed omission vocabulary (judge-policy-4) ----------------------------------

FAIL_ANSWER = {
    "verdict": "FAIL",
    "rationale": "Scoped request shows the weakness.",
    "claim_kind": "weakness",
}
UNKNOWN_REASONS = ("unknown_future_integrity_fault", "partial_unknown", "capped", "")


def test_omission_vocabulary_is_closed_and_pinned():
    benign = {"foreign", "discarded", "source_not_tool", "duplicate_capture"}
    coverage = {
        "delivery",
        "empty_response",
        "invalid_record",
        "ambiguous_id",
        "partial_traffic",
        "partial_snapshot",
        "partial_worker_summary",
    }
    faults = {
        "target_mismatch",
        "missing_anchor",
        "snapshot_mismatch",
        "unaccepted_activity",
        "partial_item_traffic",
    }
    sets = (judge._BENIGN_OMISSIONS, judge._COVERAGE_OMISSIONS, judge._CHAIN_FAULTS)
    assert sets == (benign, coverage, faults)
    assert sum(map(len, sets)) == len(frozenset().union(*sets))
    # The archive kinds judge_cli turns into partial_<kind> are all coverage reasons.
    from base_harness.report.assessment_source import _KINDS

    assert {"partial_" + kind for kind in _KINDS} <= judge._COVERAGE_OMISSIONS
    # judge_cli can only emit chain faults judge.py knows.
    with pytest.raises(ValueError):
        judge_cli._fault("unknown_future_integrity_fault")


@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
@pytest.mark.parametrize(
    ("reason", "outcome"),
    [
        *((r, {"PASS": "JUDGE_ASSESSED", "FAIL": "JUDGE_ASSESSED"}) for r in sorted(
            judge._BENIGN_OMISSIONS)),
        *((r, {"PASS": "JUDGE_INCOMPLETE_EVIDENCE", "FAIL": "JUDGE_ASSESSED"}) for r in sorted(
            judge._COVERAGE_OMISSIONS)),
        *((r, {"PASS": "JUDGE_INCOMPLETE_EVIDENCE", "FAIL": "JUDGE_INCOMPLETE_EVIDENCE"})
          for r in sorted(judge._CHAIN_FAULTS)),
        *((r, {"PASS": "JUDGE_INCOMPLETE_EVIDENCE", "FAIL": "JUDGE_INCOMPLETE_EVIDENCE"})
          for r in UNKNOWN_REASONS),
    ],
)
def test_omission_reason_matrix(reason, outcome, verdict):
    p = packet(candidate(), omitted_reasons=[reason])
    assert p.omitted_reasons == (reason,) and len(p.entries) == 1
    fields = FAIL_ANSWER if verdict == "FAIL" else {}
    a = grade(p, **fields)
    assert a.reason_code == outcome[verdict]
    accepted = outcome[verdict] == "JUDGE_ASSESSED"
    assert a.verdict == (verdict if accepted else "REVIEW")
    assert a.proposed_verdict == (None if accepted else verdict)
    assert a.decisive_evidence_refs == () or accepted


@pytest.mark.parametrize(
    ("reasons", "fail_reason"),
    [
        (["foreign", "delivery"], "JUDGE_ASSESSED"),
        (["partial_traffic", "target_mismatch"], "JUDGE_INCOMPLETE_EVIDENCE"),
        (["duplicate_capture", "unknown_future_integrity_fault"], "JUDGE_INCOMPLETE_EVIDENCE"),
        (["discarded", "partial_item_traffic", "ambiguous_id"], "JUDGE_INCOMPLETE_EVIDENCE"),
    ],
)
def test_mixed_omission_reasons(reasons, fail_reason):
    p = packet(candidate(), omitted_reasons=reasons)
    assert grade(p, **FAIL_ANSWER).reason_code == fail_reason


@pytest.mark.parametrize(
    "citation",
    [CITE, {"handle": "E1", "field": "/response/status", "quote": ""}],
)
def test_real_transaction_cap_blocks_pass_only(citation):
    # The cap is a counter filled by build_judge_packet, never an omitted_reasons string.
    p = packet(candidate("a"), candidate("b"), candidate("c"), max_transactions=1)
    assert p.capped_count == 2 and p.omitted_reasons == () and p.omitted_count == 2
    assert grade(p, citations=[citation]).reason_code == "JUDGE_INCOMPLETE_EVIDENCE"
    # Slice 9A adds no status-only guard: a capped FAIL stands on its cited samples.
    accepted = grade(p, citations=[citation], **FAIL_ANSWER)
    assert (accepted.reason_code, accepted.verdict) == ("JUDGE_ASSESSED", "FAIL")


# --- Iteration 9: CLI anchor resolution (repeated and malformed call_id) -----------------------


def _anchor_case(tmp_path, monkeypatch, evidence, snapshots=None, answer=ANSWER):
    """Archive whose single finding cites `evidence`; `snapshots` maps the base snapshot to
    the list stored in the report. Returns (exit code, document, provider requests)."""
    root, path, _ = archive(tmp_path)

    def edit(doc):
        doc["state"]["summaries"][0]["findings"][0]["evidence"] = evidence
        if snapshots is not None:
            base = doc["evidence_snapshots"][0]
            doc["evidence_snapshots"] = snapshots(base)

    edit_report(path, edit)
    args, out = cli_args(root, tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: model(
            lambda r: sent.append(r) or response(body(json.dumps(answer)))
        ),
    )
    code = judge_cli.main(args)
    doc = json.loads((out / "judge_assessment.json").read_bytes()) if code == 0 else None
    return code, doc, sent


def _cited(n):
    """One call cited n times with different field, quote and note."""
    return [
        {"call_id": "public-tx", "field": field, "quote": quote, "note": f"note {i}"}
        for i, (field, quote) in enumerate(
            [("/response/body/text", "denied"), ("/response/status", "403"),
             ("/response/body/text", "nied"), ("/response/headers", "")][:n]
        )
    ]


def test_cli_uncited_finding_explains_missing_anchor(tmp_path, monkeypatch):
    code, doc, sent = _anchor_case(tmp_path, monkeypatch, [], lambda _: [])
    assert code == 0 and sent == []
    (manifest,) = doc["packet_manifests"]
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["missing_anchor"]
    assert doc["assessments"][0]["reason_code"] == "JUDGE_NO_ADMISSIBLE_EVIDENCE"


@pytest.mark.parametrize(("target", "admitted"), [
    ("https://api-gw:8443/other " + URL, True),
    ("https://api-gw:8443/other Origin: " + URL, False),
    ("X-Forwarded-Host: https://api-gw:8443/other " + URL, False),
    ("/check https://sample.invalid:443/other https://api-gw:8443/other", False),
    ("/check https://api-gw:8443/other https://sample.invalid/other", False),
    ("https://api-gw:8443/check", False),
])
def test_cli_host_port_in_target_is_an_authority(tmp_path, monkeypatch, target, admitted):
    manifest, assessment = _judge_once(tmp_path, monkeypatch, target, send=admitted)
    assert [e["transaction_id"] for e in manifest["entries"]] == (["public-tx"] if admitted else [])
    assert assessment["reason_code"] == (
        "JUDGE_ASSESSED" if admitted else "JUDGE_NO_ADMISSIBLE_EVIDENCE"
    )


def test_cli_omission_counts_keep_occurrences_and_item_ownership(tmp_path, monkeypatch):
    root, path, _ = archive(tmp_path)

    def edit(doc):
        findings = doc["state"]["summaries"][0]["findings"]
        findings.extend([
            findings[0] | {"evidence": [{"call_id": "absent-a"}, {"call_id": "absent-b"}]},
            findings[0] | {"evidence": []},
        ])

    edit_report(path, edit)
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(judge_cli, "build_model_client", lambda *a, **k: model(
        lambda r: response(body(json.dumps(ANSWER)))
    ))
    assert judge_cli.main(args) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    assert doc["summary"]["model_calls"] == 1
    assert doc["summary"]["omission_reasons"] == {"missing_anchor": 3}
    assert [a["omission_reasons"] for a in doc["assessments"]] == [
        {}, {"missing_anchor": 2}, {"missing_anchor": 1},
    ]
    markdown = (out / "judge_assessment.md").read_text().split("## Source")[0]
    for report in (markdown, judge_post_run._section(doc)):
        assert "`missing_anchor` ×3" in report
        for ordinal, count in [(1, 2), (2, 1)]:
            item_id = f"worker-a/finding/{ordinal}"
            row = next(line for line in report.splitlines() if item_id in line)
            assert f"`missing_anchor` ×{count}" in row
        assert URL not in report and "absent-a" not in report


def test_cli_projected_target_collision_cannot_supply_an_anchor(tmp_path, monkeypatch):
    def snapshots(base):
        # This different archived subject projects to the exact same URL as the finding.
        return [base | {"finding_target": URL + "?access_token=other-subject"}]

    code, doc, sent = _anchor_case(tmp_path, monkeypatch, _cited(1), snapshots)
    assert code == 0 and sent == []
    assert doc["packet_manifests"][0]["entries"] == []
    assert doc["assessments"][0]["omission_reasons"] == {"missing_anchor": 1}


def test_cli_matching_archived_subject_survives_target_redaction(tmp_path, monkeypatch):
    manifest, assessment = _judge_once(tmp_path, monkeypatch, URL + "?access_token=other-subject")
    assert [e["transaction_id"] for e in manifest["entries"]] == ["public-tx"]
    assert assessment["omission_reasons"] == {}
    assert "other-subject" not in manifest["subject_summary"]


def test_cli_lost_sibling_snapshot_blocks_the_reference(tmp_path, monkeypatch):
    def snapshots(base):
        wrong = json.loads(json.dumps(base))
        wrong["masked_transaction"]["response"]["body"]["text"] = "{invalid JSON"
        return [base, wrong | {"snapshot_id": "unprojectable-sibling"}]

    code, doc, sent = _anchor_case(tmp_path, monkeypatch, _cited(2), snapshots)
    assert code == 0 and sent == []
    assert doc["packet_manifests"][0]["entries"] == []
    assert doc["assessments"][0]["omission_reasons"] == {"missing_anchor": 1}


def _copies(n, change=lambda i, snap: None):
    """n snapshots of the same call that differ only in citation metadata, then `change`."""

    def build(base):
        snaps = []
        for i, ref in enumerate(_cited(n)):
            snap = json.loads(json.dumps(base)) | {
                "snapshot_id": f"snap-public-tx-{i}",
                "field": ref["field"],
                "quote": ref["quote"],
                "note": ref["note"],
            }
            change(i, snap)
            snaps.append(snap)
        return snaps

    return build


@pytest.mark.parametrize("n", [2, 3, 4])
def test_cli_repeated_call_is_one_reference(tmp_path, monkeypatch, n):
    code, doc, sent = _anchor_case(tmp_path, monkeypatch, _cited(n), _copies(n))
    assert code == 0
    (manifest,) = doc["packet_manifests"]
    assert manifest["omitted_reasons"] == []
    assert [e["transaction_id"] for e in manifest["entries"]] == ["public-tx"]
    (a,) = doc["assessments"]
    assert (a["reason_code"], a["verdict"]) == ("JUDGE_ASSESSED", "PASS")
    assert len(sent) == 1


def _respond_with(key, value):
    def change(i, snap):
        if i == 1:
            if key == "response":
                snap["masked_transaction"]["response"] = {"status": 200, "body": {"text": "ok"}}
            else:
                snap[key] = value

    return change


@pytest.mark.parametrize(
    ("key", "value"),
    [("response", None), ("masked_transaction", "not-an-object"), ("masked_transaction", None)],
)
def test_cli_one_conflicting_snapshot_rejects_the_whole_reference(
    tmp_path, monkeypatch, key, value
):
    code, doc, sent = _anchor_case(
        tmp_path, monkeypatch, _cited(2), _copies(2, _respond_with(key, value))
    )
    assert code == 0
    (manifest,) = doc["packet_manifests"]
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["snapshot_mismatch"]
    (a,) = doc["assessments"]
    assert (a["reason_code"], a["verdict"]) == ("JUDGE_NO_ADMISSIBLE_EVIDENCE", "REVIEW")
    assert sent == []


def test_cli_snapshot_of_another_transaction_is_mismatch(tmp_path, monkeypatch):
    # The finding cites call "alias-tx" whose snapshot names the captured "public-tx".
    def build(base):
        return [base | {"call_id": "alias-tx"}]

    code, doc, sent = _anchor_case(tmp_path, monkeypatch, [{"call_id": "alias-tx"}], build)
    assert code == 0
    (manifest,) = doc["packet_manifests"]
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["snapshot_mismatch"]
    assert sent == []


@pytest.mark.parametrize("both", [False, True])
def test_cli_snapshot_without_projected_traffic_is_missing_anchor(tmp_path, monkeypatch, both):
    # One (or every) snapshot of the reference names a transaction absent from traffic.
    def change(i, snap):
        if both or i == 1:
            snap["transaction_id"] = "absent-tx"

    code, doc, sent = _anchor_case(tmp_path, monkeypatch, _cited(2), _copies(2, change))
    assert code == 0
    (manifest,) = doc["packet_manifests"]
    # The verified reader adds the global partial_traffic for the snapshot's absent transaction.
    assert manifest["entries"] == []
    assert manifest["omitted_reasons"] == ["missing_anchor", "partial_traffic"]
    assert doc["summary"]["omission_reasons"] == {"missing_anchor": 1, "partial_traffic": 1}
    assert doc["assessments"][0]["omission_reasons"] == {"missing_anchor": 1, "partial_traffic": 1}
    assert sent == []


@pytest.mark.parametrize(("key", "value"), [("run_id", "other-run"), ("worker_run_id", "worker-b")])
def test_cli_snapshot_of_another_owner_is_refused_by_the_reader(tmp_path, monkeypatch, key, value):
    # The verified reader refuses the archive before _packets runs; nothing is sent or written.
    code, doc, sent = _anchor_case(
        tmp_path, monkeypatch, _cited(2), _copies(2, _respond_with(key, value))
    )
    assert (code, doc, sent) == (1, None, [])


def _public(record_):
    from types import SimpleNamespace

    return SimpleNamespace(data=encoded(record_))


@pytest.mark.parametrize(
    ("change", "conflict"),
    [
        ({}, False),
        ({"field": "/response/status", "quote": "403", "note": "x", "snapshot_id": "s9"}, False),
        ({"run_id": "other-run"}, True),
        ({"worker_run_id": "worker-b"}, True),
        ({"transaction_id": "other-tx"}, True),
        ({"masked_transaction": {}}, True),
        ({"masked_transaction": []}, True),
    ],
)
def test_snapshot_conflict_predicate(change, conflict):
    captured = record() | {"transaction_id": "tx"}
    snap = {
        "run_id": RUN,
        "worker_run_id": "worker-a",
        "transaction_id": "tx",
        "masked_transaction": captured,
    } | change
    traffic = {("worker-a", snap["transaction_id"]): _public(captured)}
    assert judge_cli._snapshot_conflicts(snap, traffic, traffic, RUN, "worker-a", "tx") is conflict


BAD_CALL_IDS = [None, "", 3, [], {}, ["public-tx"], {"id": "public-tx"}]


@pytest.mark.parametrize("bad", BAD_CALL_IDS, ids=repr)
def test_cli_malformed_call_id_is_a_blocking_missing_anchor(tmp_path, monkeypatch, bad):
    code, doc, sent = _anchor_case(tmp_path, monkeypatch, [{"call_id": bad}])
    assert code == 0
    (manifest,) = doc["packet_manifests"]
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["missing_anchor"]
    assert sent == []


@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
@pytest.mark.parametrize("bad", [*BAD_CALL_IDS, "never-captured"], ids=repr)
def test_cli_bad_reference_beside_a_valid_entry_still_blocks(tmp_path, monkeypatch, bad, verdict):
    answer = claimed(verdict=verdict)
    code, doc, sent = _anchor_case(
        tmp_path, monkeypatch, [{"call_id": "public-tx"}, {"call_id": bad}], answer=answer
    )
    assert code == 0
    (manifest,) = doc["packet_manifests"]
    assert [e["transaction_id"] for e in manifest["entries"]] == ["public-tx"]
    assert manifest["omitted_reasons"] == ["missing_anchor"]
    # judge-policy-5: a chain fault decides REVIEW before any request, entries or not.
    (a,) = doc["assessments"]
    assert (a["reason_code"], a["verdict"], a["proposed_verdict"], a["exchange_call_id"]) == (
        "JUDGE_INCOMPLETE_EVIDENCE",
        "REVIEW",
        None,
        None,
    )
    assert sent == []


@pytest.mark.parametrize("bad", BAD_CALL_IDS, ids=repr)
def test_summary_slice_keeps_malformed_references(bad):
    data = {
        "worker_run_id": "w",
        "findings": [
            {"verdict": "REVIEW", "evidence": [{"call_id": bad}, "loose", {"call_id": "a"}]}
        ],
        "tool_activities": [{"call_id": bad, "status": "ok"}, {"call_id": "a", "status": "ok"}, 7],
    }
    sliced = judge_cli._summary_slice(data)
    expected = [{"call_id": bad}, {"call_id": None}, {"call_id": "a"}]
    assert sliced["findings"][0]["evidence"] == expected
    assert sliced["tool_activities"] == [{"call_id": "a", "status": "ok"}]


# --- Iteration 16 (J1): undecidable short-circuit and claim_kind (judge-policy-5) -------------

CHAIN_FAULT = "target_mismatch"


def _answer_client(**fields):
    return Client(respond(text=json.dumps(claimed(**fields))))


def test_packet_reaches_model_predicate():
    assert judge.packet_reaches_model(packet(candidate()))
    assert not judge.packet_reaches_model(packet(candidate(), omitted_reasons=[CHAIN_FAULT]))
    # Unknown reasons fail closed exactly like _chain_broken; coverage gaps still reach it.
    assert not judge.packet_reaches_model(packet(candidate(), omitted_reasons=["partial_unknown"]))
    assert judge.packet_reaches_model(packet(candidate(), omitted_reasons=["partial_traffic"]))
    data = encoded(record() | {"execution": {"error": "transport"}})
    assert not judge.packet_reaches_model(packet(candidate(stored=data, projected=data)))
    specialist = build_judge_packet(
        run_id=RUN,
        source_revision=0,
        owner_worker_run_id="worker-a",
        owner_intent_id="intent-a",
        item_id="finding-0",
        check="sqli",
        subject_summary="Expected denial",
        transactions=[candidate()],
    )
    assert specialist.entries and not judge.packet_reaches_model(specialist)


@pytest.mark.parametrize("deadline", [None, 0])
def test_chain_fault_packet_is_graded_without_a_request(deadline):
    faulted = packet(candidate(), omitted_reasons=[CHAIN_FAULT])
    assert faulted.entries
    c = _answer_client(verdict="FAIL")
    a = evaluate_judge_packet(faulted, c, model_id="t", deadline=deadline)
    assert not c.calls
    assert (a.verdict, a.reason_code, a.assurance_tier, a.proposed_verdict) == (
        "REVIEW",
        "JUDGE_INCOMPLETE_EVIDENCE",
        "unassessed",
        None,
    )
    assert a.rationale == "" and a.decisive_evidence_refs == ()
    # Paired: the same packet without the fault reaches the model and a grounded FAIL stands.
    clean = packet(candidate())
    c = _answer_client(verdict="FAIL")
    a = evaluate_judge_packet(clean, c, model_id="t")
    assert len(c.calls) == 1
    assert (a.verdict, a.reason_code, a.assurance_tier) == (
        "FAIL",
        "JUDGE_ASSESSED",
        "llm_assessed",
    )


@pytest.mark.parametrize(
    ("verdict", "kind", "outcome"),
    [
        ("FAIL", "weakness", ("FAIL", "JUDGE_ASSESSED")),
        ("FAIL", "observation_only", ("REVIEW", "JUDGE_ABSTAINED")),
        ("FAIL", "control_held", ("REVIEW", "JUDGE_ABSTAINED")),
        ("PASS", "control_held", ("PASS", "JUDGE_ASSESSED")),
        ("PASS", "weakness", ("REVIEW", "JUDGE_ABSTAINED")),
        ("PASS", "observation_only", ("REVIEW", "JUDGE_ABSTAINED")),
        ("REVIEW", "observation_only", ("REVIEW", "JUDGE_ABSTAINED")),
        # Downgrade only: a REVIEW answer is never promoted, whatever claim it states.
        ("REVIEW", "weakness", ("REVIEW", "JUDGE_ABSTAINED")),
        ("REVIEW", "control_held", ("REVIEW", "JUDGE_ABSTAINED")),
    ],
)
def test_claim_kind_must_match_the_verdict(verdict, kind, outcome):
    # The same grounded citation in every case: only claim_kind differs.
    a = grade(packet(candidate()), verdict=verdict, claim_kind=kind)
    assert (a.verdict, a.reason_code) == outcome
    accepted = outcome[1] == "JUDGE_ASSESSED"
    assert a.assurance_tier == ("llm_assessed" if accepted else "unassessed")
    assert a.proposed_verdict == (None if accepted or verdict == "REVIEW" else verdict)
    assert bool(a.decisive_evidence_refs) is accepted


@pytest.mark.parametrize("verdict", ["PASS", "FAIL", "REVIEW"])
@pytest.mark.parametrize("kind", ["WEAKNESS", "", "weakness ", "observation", "unknown"])
def test_unknown_claim_kind_is_invalid_format(verdict, kind):
    a = grade(packet(candidate()), verdict=verdict, claim_kind=kind)
    assert (a.verdict, a.reason_code, a.proposed_verdict) == (
        "REVIEW",
        "JUDGE_INVALID_FORMAT",
        None,
    )


@pytest.mark.parametrize("verdict", ["PASS", "FAIL", "REVIEW"])
def test_missing_claim_kind_is_invalid_format(verdict):
    text = _without("claim_kind", verdict=verdict)
    with pytest.raises(ValueError):
        parse_judge_response(text)
    a = evaluate_judge_packet(packet(candidate()), Client(respond(text=text)), model_id="m")
    assert (a.verdict, a.reason_code) == ("REVIEW", "JUDGE_INVALID_FORMAT")
    # A proposal built without the key (as judge-policy-4 parsed it) is refused by the host too.
    legacy = parse_judge_response(text, policy="judge-policy-4")
    assert legacy.claim_kind is None
    a = validate_judge_proposal(packet(candidate()), legacy)
    assert (a.verdict, a.reason_code) == ("REVIEW", "JUDGE_INVALID_FORMAT")


@pytest.mark.parametrize("value", [None, 1, ["weakness"], {"kind": "weakness"}, "w" * 161])
def test_claim_kind_type_is_a_parse_error(value):
    with pytest.raises(ValueError):
        parse_judge_response(json.dumps(claimed(verdict="FAIL", claim_kind=value)))


def _policy_4_packet(*rows, **kwargs):
    return packet(*rows, policy="judge-policy-4", **kwargs)


def test_policy_4_packets_keep_policy_4_rules():
    old = _policy_4_packet(candidate())
    assert (old.policy_version, old.prompt_version) == ("judge-policy-4", "judge-prompt-4")
    assert old.packet_digest != packet(candidate()).packet_digest
    legacy_answer = {k: v for k, v in claimed(verdict="FAIL").items() if k != "claim_kind"}
    c = Client(respond(text=json.dumps(legacy_answer)))
    a = evaluate_judge_packet(old, c, model_id="m")
    assert (a.verdict, a.reason_code) == ("FAIL", "JUDGE_ASSESSED")
    assert (a.policy_version, a.prompt_version) == ("judge-policy-4", "judge-prompt-4")
    system = c.calls[0][1][0].content
    assert "Always include all 5 keys" in system and "claim_kind" not in system
    # Under judge-policy-4 claim_kind was an unknown key.
    c = _answer_client(verdict="FAIL")
    assert evaluate_judge_packet(old, c, model_id="m").reason_code == "JUDGE_INVALID_FORMAT"
    # judge-policy-4 still asked the model about a chain-fault packet; replay keeps that.
    faulted = _policy_4_packet(candidate(), omitted_reasons=[CHAIN_FAULT])
    c = Client(respond(text=json.dumps(legacy_answer)))
    a = evaluate_judge_packet(faulted, c, model_id="m")
    assert len(c.calls) == 1
    assert (a.verdict, a.reason_code, a.proposed_verdict) == (
        "REVIEW",
        "JUDGE_INCOMPLETE_EVIDENCE",
        "FAIL",
    )


def test_unsupported_policy_is_refused_not_graded():
    with pytest.raises(ValueError):
        packet(candidate(), policy="judge-policy-3")
    p = packet(candidate())
    for change in (
        {"policy_version": "judge-policy-9"},
        {"prompt_version": "judge-prompt-4"},  # a policy-5 packet with the policy-4 prompt
    ):
        odd = replace(p, **change)
        c = _answer_client()
        with pytest.raises(ValueError):
            evaluate_judge_packet(odd, c, model_id="m")
        assert not c.calls
    with pytest.raises(ValueError):
        parse_judge_response(json.dumps(ANSWER), policy="judge-policy-3")


# --- Iteration 16 R2: the input-size admission is part of packet_reaches_model ---------------


def _oversized_packet():
    """A real packet whose serialized evidence exceeds MAX_INPUT_BYTES (no fault, no cap)."""
    rows = []
    for n in range(judge.MAX_HANDLES):
        data = record() | {"transaction_id": f"t{n}"}
        data["response"]["body"]["text"] = "denied " + "x" * 1000
        rows.append(candidate(f"t{n}", stored=encoded(data), projected=encoded(data)))
    return packet(*rows, max_transactions=judge.MAX_HANDLES)


def test_oversized_packet_is_graded_too_large_without_a_request():
    big = _oversized_packet()
    assert len(big.entries) == judge.MAX_HANDLES
    assert not big.omitted_reasons and not big.capped_count
    assert not judge.packet_reaches_model(big)
    c = Client(respond())
    # The outcome is deterministic: an expired deadline does not turn it into a budget code.
    for deadline in (None, 0):
        a = evaluate_judge_packet(big, c, model_id="t", deadline=deadline)
        assert (a.reason_code, a.verdict, a.assurance_tier) == (
            "JUDGE_INPUT_TOO_LARGE",
            "REVIEW",
            "unassessed",
        )
    assert not c.calls
    # Paired: a packet under the limit reaches the model and is graded on the answer.
    small = packet(candidate())
    assert judge.packet_reaches_model(small)
    c = Client(respond())
    assert evaluate_judge_packet(small, c, model_id="t").reason_code == "JUDGE_ASSESSED"
    assert len(c.calls) == 1
    # A chain fault still decides before the size: every verdict is blocked either way.
    faulted = packet(*(candidate(f"t{n}") for n in range(2)), omitted_reasons=[CHAIN_FAULT])
    big_faulted = replace(big, omitted_reasons=(CHAIN_FAULT,))
    for p in (faulted, big_faulted):
        assert evaluate_judge_packet(p, c, model_id="t").reason_code == "JUDGE_INCOMPLETE_EVIDENCE"
    assert len(c.calls) == 1


def test_oversized_packets_do_not_spend_max_items():
    big, full_a, full_b = _oversized_packet(), packet(candidate()), packet(candidate("b"))
    assert judge_cli._selected([big, full_a, full_b], 1) == [big, full_a]
    assert judge_cli._selected([big], 0) == [big]



# --- Iteration 25 R5: raw finding target, header quotes, user info, folded placeholders ------


@pytest.mark.parametrize(
    "target",
    [
        # The projection's URL cleaning (assessment_projection._clean_url) drops user info and
        # ";jsessionid=" path parameters, so these public copies read ".../check" exactly.
        "https://user:pw@sample.invalid/check",
        "GET https://u@sample.invalid/check (JSON)",
        "https://sample.invalid/check;jsessionid=abc",
        "https://sample.invalid/check;JSESSIONID=abc (GET)",
        # Raw controls, refused in either copy.
        "GET https://sample.invalid/check\x00",
        "GET https://sample.invalid/check\x1b",
        "GET https://sample.invalid/check\x07",
        "https://sample.invalid/che\x00ck",
        "GET /check‮",
        "GET /check\x7f",
        "GET /check\x85",
    ],
)
def test_cli_raw_finding_target_must_bind_too(tmp_path, monkeypatch, target):
    # The public projection may clean the target text; the raw target must bind as well.
    manifest, a = _judge_once(tmp_path, monkeypatch, target, send=False)
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["target_mismatch"]
    assert a["reason_code"] == "JUDGE_NO_ADMISSIBLE_EVIDENCE"


@pytest.mark.parametrize(
    ("target", "url", "bound"),
    [
        # A quote inside an earlier header's value on the same line voids the later group end.
        ('https://bank.example (Origin: "x") (Cookie: a) /api/x', "https://bank.example/api/x",
         False),
        ("https://bank.example (Origin: 'x') (Cookie: a) /api/x", "https://bank.example/api/x",
         False),
        # A backslash-escaped quote never closes a quoted string.
        ('https://bank.example (Cookie: "a\\") /api/x")', "https://bank.example/api/x", False),
        ("https://bank.example (Cookie: 'a\\') /api/x')", "https://bank.example/api/x", False),
        ('https://bank.example (Cookie: "a\\\\") /api/x', "https://bank.example/api/x", True),
        # Controls: no quote before the header on its line.
        ("https://bank.example (Origin: x) (Cookie: a) /api/x", "https://bank.example/api/x",
         True),
        ('https://bank.example "q"\n(Origin: x) (Cookie: a) /api/x',
         "https://bank.example/api/x", True),
        # Any user info, empty included, is an authority that never binds.
        ("https://@evil.example/x https://bank.example /api/x", "https://bank.example/api/x",
         False),
        ("https://@bank.example/api/x", "https://bank.example/api/x", False),
        ("https://bank.example/api/x", "https://@bank.example/api/x", False),
        ("https://:@bank.example /api/x", "https://bank.example/api/x", False),
        ("https://bank.example/api/x", "https://bank.example/api/x", True),
    ],
)
def test_r5_header_quotes_and_user_info(target, url, bound):
    assert judge_cli._bound(url, judge_cli._target_bindings(target)) is bound


@pytest.mark.parametrize(
    ("segment", "fills"),
    [
        # Characters that are safe as written but fold (NFKC) to a space or a control.
        ("%C2%A8", False),
        ("%CB%98", False),
        ("%E2%80%BE", False),
        ("%EF%BF%A3", False),
        # Folded separators and delimiters stay refused.
        ("%EF%BC%8F", False),
        ("%EF%BC%BC", False),
        ("%EF%BC%9F", False),
        ("%EF%BC%83", False),
        ("%EF%BC%85", False),
        ("%C3%A9", True),
    ],
)
def test_r5_folded_placeholder_text_is_checked(segment, fills):
    assert judge_cli._fills_placeholder(segment) is fills


@pytest.mark.parametrize(
    ("target", "url"),
    [
        ('https://sample.invalid (Origin: "x") (Cookie: a) /check', None),
        ('https://sample.invalid (Cookie: "a\\") /check")', None),
        ("https://@sample.invalid/check", None),
        ("https://@evil.invalid/x https://sample.invalid /check", None),
        ("https://sample.invalid/check/{id}", "https://sample.invalid/check/%C2%A8"),
        ("GET /check/{id}", "https://sample.invalid/check/%EF%BC%8F"),
    ],
)
def test_cli_r5_refusals_send_nothing(tmp_path, monkeypatch, target, url):
    edit = _recapture(url) if url else None
    manifest, a = _judge_once(tmp_path, monkeypatch, target, edit=edit, send=False)
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["target_mismatch"]
    assert a["reason_code"] == "JUDGE_NO_ADMISSIBLE_EVIDENCE"


def test_non_provenance_read_skips_the_owner_scan(tmp_path, monkeypatch):
    from base_harness.report import assessment_source

    root, path, _ = archive(tmp_path)
    calls = []
    original = assessment_source._unlisted_owners
    monkeypatch.setattr(
        assessment_source,
        "_unlisted_owners",
        lambda *a: calls.append(a) or original(*a),
    )
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    plain = judge_cli.read_assessment_source(path, run_id=RUN, revision=0, expected_sha256=digest)
    assert plain.unlisted_traffic_owners is None and calls == []
    provenance = judge_cli.read_assessment_source(
        path, run_id=RUN, revision=0, expected_sha256=digest, with_provenance=True
    )
    assert provenance.unlisted_traffic_owners == frozenset() and len(calls) == 1



# --- Iteration 25 R6: cut-short authority, unterminated header quotes, more header names -----


@pytest.mark.parametrize(
    ("target", "url", "bound"),
    [
        # A URL cut short inside its authority names an unknown origin, not its prefix.
        ("https://bank.example:443;x /api/x", "https://bank.example/api/x", False),
        ("https://bank.example:844;3 /api/x", "https://bank.example:844/api/x", False),
        ("https://bank.example;x /api/x", "https://bank.example/api/x", False),
        ("https://bank.example:443;x https://bank.example /api/x",
         "https://bank.example/api/x", False),
        # Controls: a cut inside the path still names the origin; an exact URL binds.
        ("https://bank.example/a;x /api/x", "https://bank.example/api/x", True),
        ("https://bank.example:443 /api/x", "https://bank.example/api/x", True),
        ("https://bank.example:8443 /api/x", "https://bank.example:8443/api/x", True),
        # An unterminated quote in a header value hides the rest of its line.
        ('https://bank.example (Cookie: "a) /api/x', "https://bank.example/api/x", False),
        ("https://bank.example (Cookie: 'a) /api/x", "https://bank.example/api/x", False),
        ('https://bank.example (Cookie: a="b\\") /api/x', "https://bank.example/api/x", False),
        ('https://bank.example (Cookie: "a) /api/x\n/api/y', "https://bank.example/api/y",
         True),
        ('https://bank.example (Cookie: "a") /api/x', "https://bank.example/api/x", True),
        # Single-word header names hide their values.
        ("https://bank.example SourceMap: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example X-SourceMap: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Date: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example ETag: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Pragma: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Expect: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example From: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example TE: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Trailer: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Expires: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Location: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Link: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Refresh: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Forwarded: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Host: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Origin: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Referer: /api/x", "https://bank.example/api/x", False),
        ("https://bank.example Warning: /api/x", "https://bank.example/api/x", False),
        # Controls: a non-header word with a colon, and a header word without one.
        ("Target: https://bank.example /api/x", "https://bank.example/api/x", True),
        ("https://bank.example from /api/x", "https://bank.example/api/x", True),
    ],
)
def test_r6_authority_cut_quotes_and_header_names(target, url, bound):
    assert judge_cli._bound(url, judge_cli._target_bindings(target)) is bound


@pytest.mark.parametrize(
    "target",
    [
        "https://sample.invalid:443;x /check",
        "https://sample.invalid:443;x https://sample.invalid /check",
        'https://sample.invalid (Cookie: "a) /check',
        "https://sample.invalid SourceMap: /check",
        "GET /check (via x) SourceMap: x",
    ],
)
def test_cli_r6_refusals_send_nothing(tmp_path, monkeypatch, target):
    manifest, a = _judge_once(tmp_path, monkeypatch, target, send=False)
    assert manifest["entries"] == [] and manifest["omitted_reasons"] == ["target_mismatch"]
    assert a["reason_code"] == "JUDGE_NO_ADMISSIBLE_EVIDENCE"


@pytest.mark.parametrize(
    "target",
    ["https://sample.invalid:443 /check", 'https://sample.invalid (Cookie: "a") /check'],
)
def test_cli_r6_controls_are_admitted(tmp_path, monkeypatch, target):
    manifest, a = _judge_once(tmp_path, monkeypatch, target)
    assert manifest["omitted_reasons"] == []
    assert [e["transaction_id"] for e in manifest["entries"]] == ["public-tx"]
