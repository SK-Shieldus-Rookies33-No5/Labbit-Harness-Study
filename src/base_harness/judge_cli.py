"""Publish a detached review of one closed run revision using an explicit judge provider."""

import argparse
import hashlib
import json
import math
import sqlite3
import sys
import time
from collections import Counter
from contextlib import closing
from dataclasses import asdict, replace
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from .config import load_model_config, read_experiment_env
from .errors import HarnessError, ModelExchangeCaptureError
from .judge import MAX_HANDLES, JudgeCandidate, build_judge_packet, canonical, evaluate_judge_packet
from .model.exchanges import ExchangeCapture
from .model.openai_compat import OpenAICompatClient
from .redaction import mask_text, sanitize_output_text
from .report.assessment_projection import _project_with_registry
from .report.assessment_scope import ScopedAssessmentSource
from .report.assessment_source import AssessmentSourceError, read_assessment_source

CAVEAT = (
    "Judge findings are llm_assessed for cited samples only. They do not modify "
    "deterministic settlement, coverage, contract results, or confirmations."
)


class _ProviderSecrets(dict):
    def get(self, name, default=None):
        return read_experiment_env(name) or default


def _project(source, api_key):
    # The verified reader permits a worker ID in the inner run field. Bind that
    # legacy shape to its verified outer owner for projection only.
    rows = []
    for row in source.evidence:
        if row.kind == "traffic":
            if not (row.source and row.intent_id):
                raise AssessmentSourceError()
            data = json.loads(row.data)
            if data.get("run_id") == row.worker_run_id:
                data["run_id"] = source.run_id
                row = replace(row, data=canonical(data).encode())
        rows.append(row)
    scoped = ScopedAssessmentSource(replace(source, evidence=tuple(rows)), frozenset())
    declared = (api_key,) if len(api_key) >= 8 else ()
    projection, registry = _project_with_registry(scoped, declared)
    if registry is None:
        raise AssessmentSourceError()
    return projection, tuple(sorted(registry | {api_key}, key=len, reverse=True))


def _packets(source, projection, limit):
    raw = {(r.worker_run_id, r.id): r for r in source.evidence if r.kind == "traffic"}
    traffic = {(r.worker_run_id, r.id): r for r in projection.items if r.kind == "traffic"}
    snapshots = {}
    for row in projection.items:
        if row.kind == "snapshot":
            snap = json.loads(row.data)
            key = (
                row.worker_run_id,
                snap.get("intent_id"),
                snap.get("finding_check"),
                snap.get("finding_target"),
                snap.get("call_id"),
            )
            snapshots.setdefault(key, []).append(snap)
    for row in projection.items:
        if row.kind != "worker_summary":
            continue
        summary = json.loads(row.data)
        worker, intent = row.worker_run_id, summary.get("intent_id")
        if (
            not worker
            or not intent
            or worker != summary.get("worker_run_id")
            or summary.get("stop_reason") != "completed"
        ):
            continue
        for ordinal, finding in enumerate(summary.get("findings", [])):
            if finding.get("verdict") != "REVIEW":
                continue
            check, target = finding.get("check"), finding.get("target")
            if (
                not check
                or not target
                or finding.get("reason_code") == "PRODUCER_NOT_ADMITTED"
                or "VERIFIER" in finding.get("reason_code", "").upper()
            ):
                continue
            reasons = ["partial_" + k for k in projection.omitted_kinds]
            candidates = []
            for ref in finding.get("evidence", []):
                matches = snapshots.get((worker, intent, check, target, ref.get("call_id")), [])
                if len(matches) != 1 or (worker, matches[0].get("transaction_id")) not in traffic:
                    reasons.append("missing_anchor")
                    continue
                snap = matches[0]
                key = worker, snap["transaction_id"]
                original, public = raw[key], traffic[key]
                captured = json.loads(public.data)
                witness = snap.get("masked_transaction") or {}
                if (
                    snap.get("run_id") != source.run_id
                    or snap.get("worker_run_id") != worker
                    or snap.get("transaction_id") != ref.get("call_id")
                    or any(
                        witness.get(k) != captured.get(k)
                        for k in ("request", "response", "execution")
                    )
                ):
                    reasons.append("snapshot_mismatch")
                    continue
                if public.traffic.url != target:
                    reasons.append("target_mismatch")
                    continue
                activities = [
                    a
                    for a in summary.get("tool_activities", [])
                    if a.get("call_id") == ref.get("call_id")
                ]
                if len(activities) != 1 or activities[0].get("status") != "ok":
                    reasons.append("unaccepted_activity")
                    continue
                candidates.append(
                    JudgeCandidate(
                        source.run_id,
                        worker,
                        original.intent_id,
                        original.id,
                        original.source,
                        original.data,
                        public.data,
                    )
                )
            yield build_judge_packet(
                run_id=source.run_id,
                source_revision=source.revision,
                owner_worker_run_id=worker,
                owner_intent_id=intent,
                item_id=f"{worker}/finding/{ordinal}",
                check=check,
                subject_summary=f"{finding.get('title', '')} ({target})",
                transactions=candidates,
                max_transactions=limit,
                omitted_reasons=reasons,
            )


def _audit_result(db, seq, assessment):
    rows = db.execute(
        "SELECT seq,logical_call_id,phase,offered_tools,normalized_finish_reason,"
        "normalized_tool_calls FROM attempts WHERE seq>? ORDER BY seq",
        (seq,),
    ).fetchall()
    if not rows:
        if assessment.reason_code in {
            "JUDGE_BUDGET_EXCEEDED",
            "JUDGE_UNAVAILABLE",
            "JUDGE_INPUT_TOO_LARGE",
            "JUDGE_UNGROUNDED_CITATION",
        }:
            return seq, assessment
        raise ModelExchangeCaptureError()
    last, call, _, _, finish, tools = rows[-1]
    if (
        any(r[1] != call or r[2] != "judge" or r[3] != 0 for r in rows)
        or assessment.assurance_tier == "llm_assessed"
        and (finish != "stop" or tools != 0)
    ):
        raise ModelExchangeCaptureError()
    with db:
        db.execute(
            "UPDATE attempts SET decision_validation=?, disposition=? WHERE seq=?",
            (assessment.reason_code, assessment.verdict, last),
        )
    return last, replace(assessment, exchange_call_id=call)


def _markdown(document):
    # Every untrusted string stays inside a JSON code block. A JSON string cannot
    # introduce a new line beginning with a closing fence or a decision header.
    return (
        "# Detached judge assessment\n\n"
        + CAVEAT
        + "\n\n"
        + "\n\n".join(
            f"## {label}\n\n```json\n" + json.dumps(data, ensure_ascii=True, indent=2) + "\n```"
            for label, data in (
                (
                    "Source",
                    {
                        k: document[k]
                        for k in ("assessment_id", "run_id", "source_revision", "snapshot_sha256")
                    },
                ),
                ("Summary", document["summary"]),
                ("Assessments", document["assessments"]),
                ("Packet manifests", document["packet_manifests"]),
            )
        )
        + "\n"
    )


def run(args):
    root = args.run_dir.absolute()
    path = root / "run.sqlite3"
    expected = args.expected_snapshot_sha256
    if expected is None:
        if path.is_symlink() or not path.is_file():
            raise AssessmentSourceError()
        with path.open("rb") as archive:
            expected = hashlib.file_digest(archive, "sha256").hexdigest()
    source = read_assessment_source(
        path,
        run_id=root.name,
        revision=args.revision,
        expected_sha256=expected,
        with_provenance=True,
    )
    config = load_model_config(args.judge_provider_file, _ProviderSecrets())
    projection, secrets = _project(source, config.api_key)
    if "worker_summary" in projection.omitted_kinds:
        raise AssessmentSourceError()
    packets = list(_packets(source, projection, args.max_transactions_per_item))
    identifier = uuid4().hex
    out = (args.out_dir or root.with_name(f"{root.name}-judge-{identifier}")).resolve()
    if out.is_relative_to(root.resolve()):
        raise ValueError("output directory must be outside the source run")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    capture = ExchangeCapture(out)
    capture.add_keys(secrets)
    capture.prepare()
    assessments = []
    with closing(OpenAICompatClient(config, capture_transport=True)) as client:
        model = capture.bind(client, capture)
        capture.check()
        end = time.monotonic() + args.timeout_s
        seq = 0
        with closing(sqlite3.connect(out / "private" / "model_exchanges.sqlite3")) as db:
            for packet in packets[: args.max_items]:
                already_expired = time.monotonic() >= end
                assessment = evaluate_judge_packet(
                    packet,
                    model,
                    model_id=config.model,
                    deadline=end,
                    timeout_s=args.timeout_s,
                    redactor=lambda s: sanitize_output_text(mask_text(s, secrets)),
                )
                capture.check()
                if not already_expired:
                    seq, assessment = _audit_result(db, seq, assessment)
                assessments.append(asdict(assessment))
    counts = Counter(a["verdict"] for a in assessments)
    document = {
        "schema_version": "judge-assessment-1",
        "assessment_id": identifier,
        "created_at": datetime.now(UTC).isoformat(),
        "run_id": source.run_id,
        "source_revision": source.revision,
        "snapshot_sha256": source.snapshot_sha256,
        "packet_manifests": [asdict(p) for p in packets[: args.max_items]],
        "assessments": assessments,
        "caveat": CAVEAT,
        "summary": {
            "eligible_items": len(packets),
            "capped_items": len(packets) - len(assessments),
            "verdicts": {k: counts[k] for k in ("PASS", "FAIL", "REVIEW")},
        },
    }
    (out / "judge_assessment.md").write_text(_markdown(document), encoding="utf-8")
    pending = out / "judge_assessment.json.tmp"
    pending.write_text(json.dumps(document, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    pending.rename(out / "judge_assessment.json")
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path, help="closed archive directory named for its run ID")
    parser.add_argument("--judge-provider-file", required=True, type=Path)
    parser.add_argument("--revision", type=int, default=0, help="published revision (default 0)")
    parser.add_argument("--expected-snapshot-sha256")
    parser.add_argument("--out-dir", type=Path, help="new detached output directory")
    parser.add_argument("--max-items", type=int, default=50)
    parser.add_argument("--max-transactions-per-item", type=int, default=8)
    parser.add_argument("--timeout-s", type=float, default=300)
    args = parser.parse_args(argv)
    if (
        args.max_items <= 0
        or not 1 <= args.max_transactions_per_item <= MAX_HANDLES
        or not math.isfinite(args.timeout_s)
        or args.timeout_s <= 0
    ):
        parser.error("invalid judge limit")
    try:
        print(run(args))
    except (ValueError, OSError, HarnessError, sqlite3.Error) as exc:
        print(f"run-judge failed ({type(exc).__name__})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
