"""script/replay_judge_policy.py: offline replay of recorded judge answers.

Contract: the tool rebuilds each packet from judge_assessment.json, feeds the answer archived in
private/model_exchanges.sqlite3 back through base_harness.judge.evaluate_judge_packet and
compares verdict and reason_code with the record. Every assessment is replayed (match or diff),
skipped (the model was never asked, or a host clock/transport outcome) or unreplayable (the two
files do not fit together). Exit 0 means the replay ran, 1 (only with --fail-on-diff) that an
outcome differs or an item is unreplayable, 2 that the inputs are unusable. Nothing in or next
to the inputs is written.

The exchange archive must be a closed, stable file: pending writes in a -wal or -journal next to
the database file itself (symlinks resolved) or next to the given path make the input unusable.
An assessment is a match only when its packet_digest is the digest of the manifest it names.

Fixtures: packets come from build_judge_packet and exchange rows from the real ExchangeCapture
writer, so a change of either serialized format reaches these tests. Recorded verdicts and
expected replay outcomes are literals; no test derives its expectation from the tool. No test
reaches a provider.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sqlite3
import sys
from contextlib import closing
from dataclasses import asdict
from pathlib import Path

import pytest

from base_harness import judge
from base_harness.judge import JudgeCandidate, build_judge_packet
from base_harness.model.exchanges import ExchangeCapture, LogicalCall
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "script" / "replay_judge_policy.py"
RUN = "run-replay"
CITE = {"handle": "E1", "field": "/response/body/text", "quote": "denied"}
UNKNOWN_REASON = "unknown_future_integrity_fault"
REPORT_KEYS = {
    "schema_version",
    "assessment_path",
    "exchanges_path",
    "run_id",
    "assessment_id",
    "policy",
    "prompt",
    "counts",
    "skipped_by_reason",
    "verdicts",
    "reasons",
    "diffs",
    "unreplayable",
    "skipped_items",
    "claim_drift",
    "clean",
}
COUNT_KEYS = {
    "total_assessments",
    "model_reached",
    "skipped",
    "replayed",
    "exact_matches",
    "diffs",
    "unreplayable",
    "claim_drift",
}


def _load():
    spec = importlib.util.spec_from_file_location("replay_judge_policy", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


replay = _load()


def answer(verdict, **fields):
    return json.dumps(
        {
            "verdict": verdict,
            "confidence": "low",
            "citations": [] if verdict == "REVIEW" else [CITE],
            "rationale": "The cited response decides this sample.",
            "missing_evidence": "",
        }
        | fields
    )


# The historical fixtures were recorded under judge-policy-4 (answers without claim_kind) and
# must keep replaying unchanged; judge-policy-5 fixtures pass policy=judge.POLICY.
HISTORICAL_POLICY = "judge-policy-4"


def packet(item_id, *, samples=1, omitted_reasons=(), policy=HISTORICAL_POLICY, padding=""):
    rows = []
    for n in range(samples):
        stored = json.dumps(
            {
                "run_id": "worker-a",
                "transaction_id": f"tx-{n}",
                "request": {"method": "GET", "url": "https://sample.invalid/check"},
                "execution": {"error": None},
                "response": {"status": 403, "body": {"text": f"denied {n}{padding}"}},
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        rows.append(JudgeCandidate(RUN, "worker-a", "intent-a", f"tx-{n}", "tool", stored, stored))
    return build_judge_packet(
        run_id=RUN,
        source_revision=0,
        owner_worker_run_id="worker-a",
        owner_intent_id="intent-a",
        item_id=item_id,
        check="review",
        subject_summary="Expected denial",
        transactions=rows,
        omitted_reasons=omitted_reasons,
        policy=policy,
    )


class Archive:
    """A judge output directory written the way run-judge writes one."""

    def __init__(self, tmp_path: Path) -> None:
        self.run_dir = tmp_path / RUN
        self.judge = self.run_dir / "judge"
        self.judge.mkdir(parents=True, mode=0o700)
        self.assessment = self.judge / "judge_assessment.json"
        self.exchanges = self.judge / "private" / "model_exchanges.sqlite3"
        self.capture = ExchangeCapture(self.judge)
        self.manifests: list[dict] = []
        self.assessments: list[dict] = []

    def add(self, pkt, verdict, reason, response=None, *, asked=True):
        """Record one graded item. response: answer text, a ModelResponse, or None (no answer)."""
        call_id = None
        if asked:
            call_id = f"call-{len(self.assessments)}"
            call = LogicalCall(self.capture, "judge", call_id)
            call.request(b'{"tools": []}')
            if response is not None:
                if isinstance(response, str):
                    response = ModelResponse(
                        Message("assistant", response), FinishReason.STOP, model="model-x"
                    )
                call.response("received", 200, None, b"{}")
                call.normalized(response)
            assert self.capture.finish_judge(call_id, reason, verdict) == call_id
        self.manifests.append(asdict(pkt))
        self.assessments.append(
            {
                "assessment_id": f"assessment-{len(self.assessments)}",
                "item_id": pkt.item_id,
                "check": pkt.check,
                "verdict": verdict,
                "reason_code": reason,
                "claim_digest": "0" * 64,
                "packet_id": pkt.packet_id,
                "packet_digest": pkt.packet_digest,
                "model_id": "model-x",
                "policy_version": "judge-policy-3",
                "prompt_version": pkt.prompt_version,
                "exchange_call_id": call_id,
            }
        )
        return self

    def write(self):
        document = {
            "schema_version": "judge-assessment-2",
            "assessment_id": "assessment-doc",
            "run_id": RUN,
            "packet_manifests": self.manifests,
            "assessments": self.assessments,
        }
        self.assessment.write_text(json.dumps(document), encoding="utf-8")
        return self


def run_json(capsys, *argv):
    code = replay.main([*map(str, argv), "--json"])
    captured = capsys.readouterr()
    assert captured.err == ""
    return code, json.loads(captured.out)


def rewrite_document(archive, **overrides):
    """Replace top-level keys of the written assessment document; a value of ... drops the key."""
    document = json.loads(archive.assessment.read_text(encoding="utf-8")) | overrides
    document = {k: v for k, v in document.items() if v is not ...}
    archive.assessment.write_text(json.dumps(document), encoding="utf-8")


def resign(manifest: dict) -> None:
    """Make a hand-edited manifest hash to its own packet_digest again (schema tag is a literal)."""
    unsigned = manifest | {"packet_id": "", "packet_digest": ""}
    sha = hashlib.sha256(
        json.dumps(
            {"schema": "judge-packet-2", "manifest": unsigned},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("ascii")
    ).hexdigest()
    manifest |= {"packet_id": f"packet-{sha}", "packet_digest": sha}


def tree(root: Path):
    return {
        str(p.relative_to(root)): (
            p.stat().st_mtime_ns,
            hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None,
        )
        for p in sorted(root.rglob("*"))
    }


def test_unchanged_policy_replays_every_recorded_outcome(tmp_path, capsys):
    archive = (
        Archive(tmp_path)
        .add(packet("pass"), "PASS", "JUDGE_ASSESSED", answer("PASS"))
        .add(packet("fail", omitted_reasons=["foreign"]), "FAIL", "JUDGE_ASSESSED", answer("FAIL"))
        .add(packet("abstain"), "REVIEW", "JUDGE_ABSTAINED", answer("REVIEW"))
        .add(packet("garbled"), "REVIEW", "JUDGE_INVALID_FORMAT", "not json")
        .add(
            packet("fabricated"),
            "REVIEW",
            "JUDGE_UNGROUNDED_CITATION",
            answer("PASS", citations=[CITE | {"quote": "granted"}]),
        )
        .write()
    )

    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")

    assert code == 0
    assert report["counts"] == {
        "total_assessments": 5,
        "model_reached": 5,
        "skipped": 0,
        "replayed": 5,
        "exact_matches": 5,
        "diffs": 0,
        "unreplayable": 0,
        # The fixture's claim digests are placeholders: drift is reported and never fails.
        "claim_drift": 5,
    }
    assert report["diffs"] == [] and report["clean"] is True
    expected = {"FAIL": 1, "REVIEW": 3, "PASS": 1}
    assert report["verdicts"] == {"recorded": expected, "replayed": expected}
    assert report["reasons"]["recorded"] == report["reasons"]["replayed"]


def test_policy_change_is_reported_as_a_diff_and_fails_on_request(tmp_path, capsys):
    archive = (
        Archive(tmp_path)
        # Recorded under a policy that still let an unknown omission reason through.
        .add(
            packet("unknown-omission", omitted_reasons=[UNKNOWN_REASON]),
            "FAIL",
            "JUDGE_ASSESSED",
            answer("FAIL"),
        )
        # The same answer beside a benign omission must stay a match.
        .add(
            packet("benign", omitted_reasons=["foreign"]), "FAIL", "JUDGE_ASSESSED", answer("FAIL")
        )
        .write()
    )

    code, report = run_json(capsys, archive.run_dir)
    assert code == 0  # without --fail-on-diff a diff is a finding, not a failure
    assert report["diffs"] == [
        {
            "item_id": "unknown-omission",
            "check": "review",
            "recorded_verdict": "FAIL",
            "recorded_reason": "JUDGE_ASSESSED",
            "replayed_verdict": "REVIEW",
            "replayed_reason": "JUDGE_INCOMPLETE_EVIDENCE",
        }
    ]
    assert (report["counts"]["exact_matches"], report["counts"]["diffs"]) == (1, 1)
    assert report["verdicts"] == {
        "recorded": {"FAIL": 2, "REVIEW": 0, "PASS": 0},
        "replayed": {"FAIL": 1, "REVIEW": 1, "PASS": 0},
    }
    assert report["policy"] == {"recorded": ["judge-policy-3"], "current": judge.POLICY}
    assert report["clean"] is False

    assert replay.main([str(archive.run_dir), "--fail-on-diff"]) == 1
    text = capsys.readouterr().out
    assert "FAIL/JUDGE_ASSESSED" in text and "REVIEW/JUDGE_INCOMPLETE_EVIDENCE" in text
    assert "1 outcome(s) differ" in text


@pytest.mark.parametrize(
    ("response", "reason"),
    [
        (
            ModelResponse(
                Message("assistant", "", (ToolCall("c1", "http_request", {"url": "x"}, "{}"),)),
                FinishReason.TOOL_CALLS,
            ),
            "JUDGE_TOOL_CALL_REJECTED",
        ),
        (
            ModelResponse(Message("assistant", answer("PASS")), FinishReason.LENGTH),
            "JUDGE_INVALID_FORMAT",
        ),
        (ModelResponse(Message("assistant", ""), FinishReason.REFUSAL), "JUDGE_REFUSED"),
    ],
)
def test_host_classification_of_a_recorded_answer_is_replayed(tmp_path, capsys, response, reason):
    archive = Archive(tmp_path).add(packet("item"), "REVIEW", reason, response).write()

    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")

    assert (code, report["counts"]["exact_matches"], report["diffs"]) == (0, 1, [])
    assert report["reasons"]["replayed"] == {reason: 1}


def test_items_without_a_model_answer_are_skipped_not_replayed(tmp_path, capsys):
    archive = (
        Archive(tmp_path)
        .add(packet("empty", samples=0), "REVIEW", "JUDGE_NO_ADMISSIBLE_EVIDENCE", asked=False)
        .add(packet("transport"), "REVIEW", "JUDGE_UNAVAILABLE")  # request sent, no answer
        # A late answer exists, but the live run never admitted it.
        .add(packet("late"), "REVIEW", "JUDGE_BUDGET_EXCEEDED", answer("PASS"))
        .add(packet("pass"), "PASS", "JUDGE_ASSESSED", answer("PASS"))
        .write()
    )

    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")

    assert code == 0
    counts = report["counts"]
    assert (counts["total_assessments"], counts["model_reached"]) == (4, 3)
    assert (counts["skipped"], counts["replayed"], counts["unreplayable"]) == (3, 1, 0)
    assert report["skipped_by_reason"] == {
        "JUDGE_BUDGET_EXCEEDED": 1,
        "JUDGE_NO_ADMISSIBLE_EVIDENCE": 1,
        "JUDGE_UNAVAILABLE": 1,
    }
    assert {r["item_id"]: r["skip_reason"] for r in report["skipped_items"]} == {
        "empty": "model_not_called",
        "transport": "host_outcome_without_admitted_answer",
        "late": "host_outcome_without_admitted_answer",
    }
    # Skipped items keep their recorded verdict in the replayed totals.
    assert report["verdicts"]["replayed"] == {"FAIL": 0, "REVIEW": 3, "PASS": 1}


def test_report_without_model_reached_items_needs_no_exchange_archive(tmp_path, capsys):
    archive = Archive(tmp_path).add(
        packet("empty", samples=0), "REVIEW", "JUDGE_NO_ADMISSIBLE_EVIDENCE", asked=False
    )
    archive.write()
    assert not archive.exchanges.exists()

    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")

    assert (code, report["counts"]["skipped"], report["clean"]) == (0, 1, True)


def test_archive_is_read_without_any_write_even_when_read_only(tmp_path, capsys):
    archive = (
        Archive(tmp_path)
        .add(packet("pass"), "PASS", "JUDGE_ASSESSED", answer("PASS"))
        .add(
            packet("changed", omitted_reasons=[UNKNOWN_REASON]),
            "FAIL",
            "JUDGE_ASSESSED",
            answer("FAIL"),
        )
        .write()
    )
    private = archive.exchanges.parent
    # The archive is a WAL database: a plain mode=ro connection would create -shm and -wal here.
    assert archive.exchanges.read_bytes()[18:20] == b"\x02\x02"
    assert os.listdir(private) == ["model_exchanges.sqlite3"]
    before = tree(tmp_path)

    assert replay.main([str(archive.run_dir)]) == 0
    capsys.readouterr()
    assert tree(tmp_path) == before  # writable directory: still no sidecar, no touched file

    locked = [archive.exchanges, archive.assessment, private, archive.judge, archive.run_dir]
    modes = [p.stat().st_mode for p in locked]
    try:
        for path in locked:
            path.chmod(0o500 if path.is_dir() else 0o400)
        before = tree(tmp_path)
        code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")
        assert tree(tmp_path) == before
    finally:
        for path, mode in zip(reversed(locked), reversed(modes), strict=True):
            path.chmod(mode)
    assert (code, report["counts"]["exact_matches"], report["counts"]["diffs"]) == (1, 1, 1)


def test_the_three_input_forms_read_the_same_files(tmp_path, capsys):
    archive = (
        Archive(tmp_path).add(packet("pass"), "PASS", "JUDGE_ASSESSED", answer("PASS")).write()
    )

    reports = [
        run_json(capsys, *argv)[1]
        for argv in (
            [archive.run_dir],  # run directory holding judge/
            [archive.judge],  # detached judge output directory
            ["--assessment", archive.assessment, "--exchanges", archive.exchanges],
        )
    ]

    assert all(r["assessment_path"] == str(archive.assessment) for r in reports)
    assert all(r["exchanges_path"] == str(archive.exchanges) for r in reports)
    assert reports[0] == reports[1] == reports[2]


def test_json_report_shape_and_count_invariants(tmp_path, capsys):
    archive = (
        Archive(tmp_path)
        .add(packet("pass"), "PASS", "JUDGE_ASSESSED", answer("PASS"))
        .add(
            packet("changed", omitted_reasons=[UNKNOWN_REASON]),
            "FAIL",
            "JUDGE_ASSESSED",
            answer("FAIL"),
        )
        .add(packet("empty", samples=0), "REVIEW", "JUDGE_NO_ADMISSIBLE_EVIDENCE", asked=False)
        .write()
    )
    archive.assessments[0]["exchange_call_id"] = "call-absent"
    archive.write()

    code, report = run_json(capsys, archive.run_dir)

    assert code == 0
    assert set(report) == REPORT_KEYS
    assert report["schema_version"] == "judge-policy-replay-1"
    assert (report["run_id"], report["assessment_id"]) == (RUN, "assessment-doc")
    counts = report["counts"]
    assert set(counts) == COUNT_KEYS and all(type(v) is int for v in counts.values())
    assert counts["total_assessments"] == (
        counts["replayed"] + counts["skipped"] + counts["unreplayable"]
    )
    assert counts["replayed"] == counts["exact_matches"] + counts["diffs"]
    assert (counts["diffs"], counts["skipped"], counts["unreplayable"]) == (
        len(report["diffs"]),
        len(report["skipped_items"]),
        len(report["unreplayable"]),
    )
    assert set(report["diffs"][0]) == {
        "item_id",
        "check",
        "recorded_verdict",
        "recorded_reason",
        "replayed_verdict",
        "replayed_reason",
    }
    for side in ("recorded", "replayed"):
        assert list(report["verdicts"][side]) == ["FAIL", "REVIEW", "PASS"]
        assert sum(report["verdicts"][side].values()) == counts["total_assessments"]
        assert sum(report["reasons"][side].values()) == counts["total_assessments"]
    assert report["policy"]["current"] == judge.POLICY
    assert report["prompt"]["current"] == judge.PROMPT
    assert type(report["clean"]) is bool


def _break_exchange_link(archive):
    archive.assessments[0]["exchange_call_id"] = "call-absent"


def _break_disposition(archive):
    archive.assessments[0] |= {"verdict": "FAIL"}


def _break_manifest(archive):
    archive.manifests[0]["omitted_count"] += 1


def _drop_manifest(archive):
    archive.manifests.clear()


def _unknown_manifest_key(archive):
    archive.manifests[0]["future_field"] = 1


def _garble_answer(archive):
    with closing(sqlite3.connect(archive.exchanges)) as db, db:
        db.execute("UPDATE attempts SET normalized_response=?", (b"{not json",))


def _reuse_call_id(archive):
    archive.manifests.append(dict(archive.manifests[0]))
    archive.assessments.append(dict(archive.assessments[0]))


def _foreign_assessment_digest(archive):
    # The manifest still hashes to its own digest; only the assessment's copy disagrees.
    archive.assessments[0]["packet_digest"] = "f" * 64


def _resigned_manifest_with_mistyped_field(archive):
    # Self-consistent digest, but subject_summary is not the string the dataclass declares.
    archive.manifests[0]["subject_summary"] = 7
    resign(archive.manifests[0])
    archive.assessments[0] |= {
        "packet_id": archive.manifests[0]["packet_id"],
        "packet_digest": archive.manifests[0]["packet_digest"],
    }


def _resigned_manifest_with_mistyped_entry_field(archive):
    archive.manifests[0]["entries"][0]["status_code"] = "403"
    resign(archive.manifests[0])
    archive.assessments[0] |= {
        "packet_id": archive.manifests[0]["packet_id"],
        "packet_digest": archive.manifests[0]["packet_digest"],
    }


def _answer_stored_as_a_number(archive):
    with closing(sqlite3.connect(archive.exchanges)) as db, db:
        db.execute("UPDATE attempts SET normalized_response=?", (10**12,))


@pytest.mark.parametrize(
    ("damage", "problem"),
    [
        (_break_exchange_link, "exchange_missing"),
        (_break_disposition, "exchange_disposition_mismatch"),
        (_break_manifest, "packet_manifest_invalid"),
        (_unknown_manifest_key, "packet_manifest_invalid"),
        (_drop_manifest, "packet_manifest_missing"),
        (_garble_answer, "recorded_answer_invalid"),
        (_reuse_call_id, "exchange_call_id_reused"),
        (_foreign_assessment_digest, "packet_digest_mismatch"),
        (_resigned_manifest_with_mistyped_field, "packet_manifest_invalid"),
        (_resigned_manifest_with_mistyped_entry_field, "packet_manifest_invalid"),
        (_answer_stored_as_a_number, "recorded_answer_invalid"),
    ],
)
def test_files_that_do_not_fit_together_are_unreplayable_never_a_match(
    tmp_path, capsys, damage, problem
):
    archive = (
        Archive(tmp_path).add(packet("pass"), "PASS", "JUDGE_ASSESSED", answer("PASS")).write()
    )
    damage(archive)
    archive.write()

    code, report = run_json(capsys, archive.run_dir)

    assert code == 0
    assert {u["problem"] for u in report["unreplayable"]} == {problem}
    assert report["unreplayable"][0]["item_id"] == "pass"
    assert (report["counts"]["exact_matches"], report["counts"]["diffs"]) == (0, 0)
    assert report["clean"] is False
    assert replay.main([str(archive.run_dir), "--fail-on-diff"]) == 1
    assert "Unreplayable" in capsys.readouterr().out


def _no_run_dir(archive):
    return [archive.run_dir / "absent"]


def _no_assessment(archive):
    archive.assessment.unlink()
    return [archive.run_dir]


def _no_exchanges(archive):
    archive.exchanges.unlink()
    return [archive.run_dir]


def _corrupt_json(archive):
    archive.assessment.write_text('{"schema_version": ', encoding="utf-8")
    return [archive.run_dir]


def _json_not_an_object(archive):
    archive.assessment.write_text("[]", encoding="utf-8")
    return [archive.run_dir]


def _unknown_schema(archive):
    archive.assessment.write_text('{"schema_version": "judge-assessment-99"}', encoding="utf-8")
    return [archive.run_dir]


def _assessment_without_verdict(archive):
    del archive.assessments[0]["verdict"]
    archive.write()
    return [archive.run_dir]


def _corrupt_database(archive):
    archive.exchanges.write_bytes(b"not a sqlite database" * 64)
    return [archive.run_dir]


def _foreign_database(archive):
    archive.exchanges.unlink()
    with closing(sqlite3.connect(archive.exchanges)) as db, db:
        db.execute("CREATE TABLE other (x)")
    return [archive.run_dir]


def _open_write_ahead_log(archive):
    archive.exchanges.with_name(archive.exchanges.name + "-wal").write_bytes(b"\0" * 32)
    return [archive.run_dir]


def _open_rollback_journal(archive):
    archive.exchanges.with_name(archive.exchanges.name + "-journal").write_bytes(b"\0" * 32)
    return [archive.run_dir]


def _dangling_archive_symlink(archive):
    archive.exchanges.unlink()
    archive.exchanges.symlink_to(archive.exchanges.with_name("absent.sqlite3"))
    return [archive.run_dir]


def _archive_is_a_directory(archive):
    archive.exchanges.unlink()
    archive.exchanges.mkdir()
    return [archive.run_dir]


def _archive_table_lacks_columns(archive):
    archive.exchanges.unlink()
    with closing(sqlite3.connect(archive.exchanges)) as db, db:
        db.execute("CREATE TABLE attempts (logical_call_id TEXT, phase TEXT)")
        db.execute("PRAGMA user_version=1")
    return [archive.run_dir]


def _archive_without_attempts_table(archive):
    archive.exchanges.unlink()
    with closing(sqlite3.connect(archive.exchanges)) as db, db:
        db.execute("CREATE TABLE other (x)")
        db.execute("PRAGMA user_version=1")
    return [archive.run_dir]


def _schema_version_is_a_list(archive):
    rewrite_document(archive, schema_version=["judge-assessment-2"])
    return [archive.run_dir]


def _schema_version_is_an_object(archive):
    rewrite_document(archive, schema_version={"judge-assessment-2": 1})
    return [archive.run_dir]


def _no_schema_version(archive):
    rewrite_document(archive, schema_version=...)
    return [archive.run_dir]


def _no_assessments(archive):
    rewrite_document(archive, assessments=...)
    return [archive.run_dir]


def _assessments_is_an_object(archive):
    rewrite_document(archive, assessments={"0": archive.assessments[0]})
    return [archive.run_dir]


def _assessment_entry_is_a_list(archive):
    rewrite_document(archive, assessments=[[]])
    return [archive.run_dir]


def _no_packet_manifests(archive):
    rewrite_document(archive, packet_manifests=...)
    return [archive.run_dir]


def _packet_manifests_is_a_string(archive):
    rewrite_document(archive, packet_manifests="none")
    return [archive.run_dir]


def _assessment_without_call_id(archive):
    del archive.assessments[0]["exchange_call_id"]
    archive.write()
    return [archive.run_dir]


def _call_id_is_a_number(archive):
    archive.assessments[0]["exchange_call_id"] = 7
    archive.write()
    return [archive.run_dir]


def _call_id_is_a_list(archive):
    archive.assessments[0]["exchange_call_id"] = ["call-0"]
    archive.write()
    return [archive.run_dir]


def _call_id_is_not_utf8_text(archive):
    archive.assessments[0]["exchange_call_id"] = "call-\ud800"
    archive.write()
    return [archive.run_dir]


def _assessment_without_packet_digest(archive):
    del archive.assessments[0]["packet_digest"]
    archive.write()
    return [archive.run_dir]


def _empty_packet_digest(archive):
    archive.assessments[0]["packet_digest"] = ""
    archive.write()
    return [archive.run_dir]


def _packet_digest_is_null(archive):
    archive.assessments[0]["packet_digest"] = None
    archive.write()
    return [archive.run_dir]


def _no_arguments(archive):
    return []


def _assessment_without_exchanges(archive):
    return ["--assessment", archive.assessment]


@pytest.mark.parametrize(
    "setup",
    [
        _no_run_dir,
        _no_assessment,
        _no_exchanges,
        _corrupt_json,
        _json_not_an_object,
        _unknown_schema,
        _assessment_without_verdict,
        _corrupt_database,
        _foreign_database,
        _open_write_ahead_log,
        _open_rollback_journal,
        _dangling_archive_symlink,
        _archive_is_a_directory,
        _archive_table_lacks_columns,
        _archive_without_attempts_table,
        _schema_version_is_a_list,
        _schema_version_is_an_object,
        _no_schema_version,
        _no_assessments,
        _assessments_is_an_object,
        _assessment_entry_is_a_list,
        _no_packet_manifests,
        _packet_manifests_is_a_string,
        _assessment_without_call_id,
        _call_id_is_a_number,
        _call_id_is_a_list,
        _call_id_is_not_utf8_text,
        _assessment_without_packet_digest,
        _empty_packet_digest,
        _packet_digest_is_null,
        _no_arguments,
        _assessment_without_exchanges,
    ],
)
@pytest.mark.parametrize("flags", [[], ["--json", "--fail-on-diff"]])
def test_unusable_inputs_exit_2_with_one_clean_line(tmp_path, capsys, setup, flags):
    archive = (
        Archive(tmp_path).add(packet("pass"), "PASS", "JUDGE_ASSESSED", answer("PASS")).write()
    )
    argv = [str(a) for a in setup(archive)] + flags

    code = replay.main(argv)

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert captured.err.startswith("replay-judge-policy failed: ")
    assert captured.err.count("\n") == 1 and "Traceback" not in captured.err


def _symlink_elsewhere(tmp_path, archive, *, directory=False):
    """Paths that reach the archive only through a symlink placed in another directory."""
    aliases = tmp_path / "aliases"
    aliases.mkdir()
    if directory:
        (aliases / "judge").symlink_to(archive.judge, target_is_directory=True)
        return aliases / "judge" / "private" / "model_exchanges.sqlite3"
    link = aliases / "exchanges.sqlite3"
    link.symlink_to(archive.exchanges)
    return link


@pytest.mark.parametrize("directory", [False, True], ids=["file-symlink", "directory-symlink"])
def test_symlinked_archive_with_pending_wal_is_refused_not_read_stale(tmp_path, capsys, directory):
    archive = (
        Archive(tmp_path).add(packet("pass"), "PASS", "JUDGE_ASSESSED", answer("PASS")).write()
    )
    link = _symlink_elsewhere(tmp_path, archive, directory=directory)
    argv = ["--assessment", archive.assessment, "--exchanges", link, "--fail-on-diff"]

    # Allowed: a symlink to a closed archive is replayed like the archive itself.
    code, report = run_json(capsys, *argv)
    assert (code, report["counts"]["exact_matches"], report["clean"]) == (0, 1, True)

    wal = archive.exchanges.with_name(archive.exchanges.name + "-wal")
    with closing(sqlite3.connect(archive.exchanges)) as writer:
        # Committed, but only in the write-ahead log while this connection stays open.
        with writer:
            writer.execute("UPDATE attempts SET disposition='FAIL'")
        assert wal.stat().st_size > 0
        before = tree(archive.run_dir)

        for flags in ([], ["--json"]):
            code = replay.main([*map(str, argv), *flags])
            captured = capsys.readouterr()
            # Reading the main file alone would report the stale PASS as an exact match.
            assert (code, captured.out) == (2, "")
            assert captured.err.startswith("replay-judge-policy failed: exchange archive is not")
            assert captured.err.count("\n") == 1
        with pytest.raises(replay.ReplayInputError):
            replay.read_graded_exchanges(link, ["call-0"])
        assert tree(archive.run_dir) == before

    # Closed again (checkpointed): the committed disposition is what the replay now sees.
    assert not wal.exists()
    code, report = run_json(capsys, *argv)
    assert code == 1
    assert [u["problem"] for u in report["unreplayable"]] == ["exchange_disposition_mismatch"]


def test_pending_sidecar_next_to_the_symlink_itself_is_refused(tmp_path, capsys):
    archive = (
        Archive(tmp_path).add(packet("pass"), "PASS", "JUDGE_ASSESSED", answer("PASS")).write()
    )
    link = _symlink_elsewhere(tmp_path, archive)
    link.with_name(link.name + "-journal").write_bytes(b"\0" * 32)

    code = replay.main(["--assessment", str(archive.assessment), "--exchanges", str(link)])

    captured = capsys.readouterr()
    assert (code, captured.out) == (2, "")
    assert captured.err.startswith("replay-judge-policy failed: exchange archive is not")


def test_assessment_digest_is_a_linkage_distinct_from_manifest_corruption(tmp_path, capsys):
    archive = (
        Archive(tmp_path)
        .add(packet("linked"), "PASS", "JUDGE_ASSESSED", answer("PASS"))
        .add(packet("foreign-digest"), "PASS", "JUDGE_ASSESSED", answer("PASS"))
        .add(packet("corrupt-manifest"), "PASS", "JUDGE_ASSESSED", answer("PASS"))
    )
    archive.assessments[1]["packet_digest"] = "f" * 64
    archive.manifests[2]["omitted_count"] += 1
    archive.write()

    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")

    assert code == 1
    assert {u["item_id"]: u["problem"] for u in report["unreplayable"]} == {
        "foreign-digest": "packet_digest_mismatch",
        "corrupt-manifest": "packet_manifest_invalid",
    }
    counts = report["counts"]
    assert (counts["exact_matches"], counts["diffs"], counts["unreplayable"]) == (1, 0, 2)


def test_text_report_survives_strings_that_are_not_utf8_text(tmp_path, capsys):
    archive = (
        Archive(tmp_path).add(packet("pass"), "PASS", "JUDGE_ASSESSED", answer("PASS")).write()
    )
    rewrite_document(archive, run_id="run-\ud800")

    assert replay.main([str(archive.run_dir)]) == 0

    out = capsys.readouterr().out
    assert "run-\\ud800" in out and "all 1 replayed outcomes match the record" in out


# --- Iteration 16 (J1): version-aware replay (judge-policy-4 beside judge-policy-5) -----------


def test_each_packet_replays_under_its_own_policy(tmp_path, capsys):
    current = judge.POLICY
    assert current == "judge-policy-6"
    archive = (
        Archive(tmp_path)
        # Historical: no claim_kind in the answer, graded under judge-policy-4.
        .add(packet("old-fail"), "FAIL", "JUDGE_ASSESSED", answer("FAIL"))
        .add(
            packet("previous-fail", policy="judge-policy-5"),
            "FAIL",
            "JUDGE_ASSESSED",
            answer("FAIL", claim_kind="weakness"),
        )
        .add(
            packet("new-fail", policy=current),
            "FAIL",
            "JUDGE_ASSESSED",
            answer("FAIL", claim_kind="weakness"),
        )
        .add(
            packet("new-observation", policy=current),
            "REVIEW",
            "JUDGE_ABSTAINED",
            answer("FAIL", claim_kind="observation_only"),
        )
        .add(
            packet("new-pass", policy=current),
            "PASS",
            "JUDGE_ASSESSED",
            answer("PASS", claim_kind="control_held"),
        )
        .add(
            packet("new-missing", policy=current), "REVIEW", "JUDGE_INVALID_FORMAT", answer("FAIL")
        )
        .write()
    )

    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")

    assert code == 0 and report["diffs"] == [] and report["unreplayable"] == []
    assert (report["counts"]["replayed"], report["counts"]["exact_matches"]) == (6, 6)
    assert report["policy"]["current"] == current


def test_policy_5_claim_rule_is_reported_as_a_diff(tmp_path, capsys):
    # A policy-5 record that admitted FAIL for an observation-only claim is a diff on replay.
    archive = (
        Archive(tmp_path)
        .add(
            packet("observation", policy=judge.POLICY),
            "FAIL",
            "JUDGE_ASSESSED",
            answer("FAIL", claim_kind="observation_only"),
        )
        .write()
    )
    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")
    assert code == 1
    assert [(d["replayed_verdict"], d["replayed_reason"]) for d in report["diffs"]] == [
        ("REVIEW", "JUDGE_ABSTAINED")
    ]


def test_manifest_of_an_unsupported_policy_is_unreplayable(tmp_path, capsys):
    archive = Archive(tmp_path).add(packet("old"), "FAIL", "JUDGE_ASSESSED", answer("FAIL"))
    manifest = archive.manifests[0]
    manifest["policy_version"] = "judge-policy-3"
    resign(manifest)
    archive.assessments[0] |= {
        "packet_id": manifest["packet_id"],
        "packet_digest": manifest["packet_digest"],
    }
    archive.write()
    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")
    assert code == 1
    assert [u["problem"] for u in report["unreplayable"]] == ["packet_policy_unsupported"]


# --- Iteration 16 R2: no-request packets are checked, not passed through -------------------


def test_policy_5_chain_fault_with_a_linked_exchange_is_never_a_match(tmp_path, capsys):
    # judge-policy-5 grades a chain-fault packet without a request. A record that links an
    # exchange to one anyway is not explained by the policy; replaying it would ignore the
    # archived answer and report an exact match nobody checked.
    faulted = packet("faulted", omitted_reasons=("target_mismatch",), policy=judge.POLICY)
    assert not judge.packet_reaches_model(faulted)
    archive = (
        Archive(tmp_path)
        .add(
            faulted,
            "REVIEW",
            "JUDGE_INCOMPLETE_EVIDENCE",
            answer("PASS", claim_kind="control_held"),
        )
        .write()
    )
    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")
    assert code == 1 and report["clean"] is False
    assert [u["problem"] for u in report["unreplayable"]] == ["exchange_unexpected"]
    assert (report["counts"]["exact_matches"], report["counts"]["model_reached"]) == (0, 1)


def test_policy_5_chain_fault_without_an_exchange_is_skipped_and_policy_4_is_replayed(
    tmp_path, capsys
):
    # Paired with the case above: the same packet as the live run records it (no request) is
    # clean, and a judge-policy-4 chain-fault packet, which did reach the model, still replays.
    archive = (
        Archive(tmp_path)
        .add(
            packet("faulted", omitted_reasons=("target_mismatch",), policy=judge.POLICY),
            "REVIEW",
            "JUDGE_INCOMPLETE_EVIDENCE",
            asked=False,
        )
        .add(
            packet("old-faulted", omitted_reasons=("target_mismatch",)),
            "REVIEW",
            "JUDGE_INCOMPLETE_EVIDENCE",
            answer("PASS"),
        )
        .write()
    )
    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")
    assert (code, report["clean"]) == (0, True)
    assert [s["skip_reason"] for s in report["skipped_items"]] == ["model_not_called"]
    assert (report["counts"]["exact_matches"], report["counts"]["unreplayable"]) == (1, 0)


def test_unsupported_policy_without_an_exchange_is_unreplayable(tmp_path, capsys):
    archive = Archive(tmp_path).add(
        packet("old", omitted_reasons=("target_mismatch",)),
        "REVIEW",
        "JUDGE_INCOMPLETE_EVIDENCE",
        asked=False,
    )
    manifest = archive.manifests[0]
    manifest["policy_version"] = "judge-policy-3"
    resign(manifest)
    archive.assessments[0] |= {
        "packet_id": manifest["packet_id"],
        "packet_digest": manifest["packet_digest"],
    }
    archive.write()
    assert not archive.exchanges.exists()

    code, report = run_json(capsys, archive.run_dir)
    assert (code, report["clean"]) == (0, False)
    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")
    assert code == 1
    assert [u["problem"] for u in report["unreplayable"]] == ["packet_policy_unsupported"]
    assert (report["counts"]["skipped"], report["counts"]["model_reached"]) == (0, 0)


# --- Iteration 16 R3: a linked exchange is unexpected for empty and oversized packets under ---
# --- judge-policy-4 as well; only its chain-fault and specialist packets reached the model ---


def test_policy_4_empty_packet_with_a_linked_exchange_is_never_a_match(tmp_path, capsys):
    # evaluate_judge_packet grades an entry-less packet as JUDGE_NO_ADMISSIBLE_EVIDENCE without
    # a request under every policy. A linked PASS answer was never read on replay, so the record
    # must not count as an exact REVIEW match.
    empty = packet("empty", samples=0)
    assert empty.policy_version == "judge-policy-4" and not empty.entries
    archive = (
        Archive(tmp_path)
        .add(empty, "REVIEW", "JUDGE_NO_ADMISSIBLE_EVIDENCE", answer("PASS"))
        .write()
    )
    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")
    assert code == 1 and report["clean"] is False
    assert [u["problem"] for u in report["unreplayable"]] == ["exchange_unexpected"]
    assert (report["counts"]["exact_matches"], report["counts"]["model_reached"]) == (0, 1)
    assert report["diffs"] == [] and report["skipped_items"] == []


def test_policy_4_oversized_packet_with_a_linked_exchange_is_never_a_match(tmp_path, capsys):
    oversized = packet("oversized", padding="x" * (judge.MAX_INPUT_BYTES + 1))
    assert oversized.policy_version == "judge-policy-4" and oversized.entries
    assert not judge.packet_reaches_model(oversized)
    archive = (
        Archive(tmp_path).add(oversized, "REVIEW", "JUDGE_INPUT_TOO_LARGE", answer("FAIL")).write()
    )
    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")
    assert code == 1 and report["clean"] is False
    assert [u["problem"] for u in report["unreplayable"]] == ["exchange_unexpected"]
    assert (report["counts"]["exact_matches"], report["counts"]["model_reached"]) == (0, 1)


def test_policy_4_no_request_packets_without_an_exchange_are_skipped_beside_a_replayed_fault(
    tmp_path, capsys
):
    # Paired with the two cases above, so an implementation that rejects every judge-policy-4
    # packet the current policy would not send fails here: the same empty and oversized packets
    # recorded as the live run left them (no request) are clean skips, and a judge-policy-4
    # chain-fault packet with its linked answer, which that policy did send, replays exactly.
    faulted = packet("old-faulted", omitted_reasons=("target_mismatch",))
    assert faulted.entries and not judge.packet_reaches_model(faulted)
    archive = (
        Archive(tmp_path)
        .add(packet("empty", samples=0), "REVIEW", "JUDGE_NO_ADMISSIBLE_EVIDENCE", asked=False)
        .add(
            packet("oversized", padding="x" * (judge.MAX_INPUT_BYTES + 1)),
            "REVIEW",
            "JUDGE_INPUT_TOO_LARGE",
            asked=False,
        )
        .add(faulted, "REVIEW", "JUDGE_INCOMPLETE_EVIDENCE", answer("PASS"))
        .write()
    )
    code, report = run_json(capsys, archive.run_dir, "--fail-on-diff")
    assert (code, report["clean"]) == (0, True)
    assert [s["skip_reason"] for s in report["skipped_items"]] == ["model_not_called"] * 2
    assert report["unreplayable"] == [] and report["diffs"] == []
    assert (report["counts"]["exact_matches"], report["counts"]["model_reached"]) == (1, 1)
