import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from test_assessment_source import RUN, _v2_case
from test_private_model_exchanges import KEY, body, model, response

from base_harness import judge_cli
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
ANSWER = {
    "verdict": "PASS",
    "confidence": "low",
    "cited_handles": ["E1"],
    "rationale": "Scoped request received a denial.",
    "missing_evidence": "",
}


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
    stored = encoded(record())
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
    proposal = parse_judge_response(json.dumps(ANSWER | fields))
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


@pytest.mark.parametrize(
    "text",
    [
        json.dumps(ANSWER) + " END",
        json.dumps(ANSWER).replace('"PASS"', '"FAIL","verdict":"PASS"'),
        json.dumps(ANSWER | {"reason_code": "ok"}),
        json.dumps(ANSWER | {"verdict": "pass"}),
        json.dumps(ANSWER | {"confidence": "certain"}),
        json.dumps(ANSWER | {"cited_handles": [1]}),
        json.dumps(ANSWER | {"cited_handles": ["E1"] * 65}),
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
        ({"cited_handles": []}, "JUDGE_UNGROUNDED_CITATION"),
        ({"cited_handles": ["E2"]}, "JUDGE_UNGROUNDED_CITATION"),
        ({"cited_handles": ["E1", "E1"]}, "JUDGE_UNGROUNDED_CITATION"),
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
        findings=[item], tool_calls=1, tool_activities=[{"status": "ok", "call_id": "public-tx"}]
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
    return [str(root), "--judge-provider-file", str(provider), "--out-dir", str(out)], out


def test_cli_real_archive_transport_and_detached_audit(tmp_path, monkeypatch):
    root, path, raw = archive(tmp_path)
    before = path.read_bytes()
    digest = hashlib.sha256(before).hexdigest()
    args, out = cli_args(root, tmp_path, monkeypatch)
    sent = []

    def handler(request):
        sent.append(json.loads(request.content))
        return response(body(json.dumps(ANSWER | {"rationale": KEY + "\n# decision"})))

    monkeypatch.setattr(judge_cli, "OpenAICompatClient", lambda *a, **kw: model(handler))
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
        "OpenAICompatClient",
        lambda *a, **kw: model(lambda req: response(body(json.dumps(ANSWER)))),
    )
    assert judge_cli.main(args) == 1
    assert not (out / "judge_assessment.json").exists()
    assert not (out / "judge_assessment.md").exists()
    assert path.read_bytes() == before


def test_cli_historical_revision_and_late_capture(tmp_path, monkeypatch):
    root, path, _ = archive(tmp_path)
    _v2_case(path, revision=1)
    before = path.read_bytes()
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(
        judge_cli,
        "OpenAICompatClient",
        lambda *a, **kw: model(lambda req: response(body(json.dumps(ANSWER)))),
    )
    assert judge_cli.main(args + ["--revision", "0"]) == 0
    doc = json.loads((out / "judge_assessment.json").read_bytes())
    assert doc["source_revision"] == 0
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
