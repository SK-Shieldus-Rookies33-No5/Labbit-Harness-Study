"""Publish a detached review of one closed run revision using an explicit judge provider."""

import argparse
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
from urllib.parse import urlsplit
from uuid import uuid4

from .check_families import specialist_check
from .config import load_model_config, read_experiment_env
from .errors import HarnessError
from .judge import MAX_HANDLES, JudgeCandidate, build_judge_packet, canonical, evaluate_judge_packet
from .model.exchanges import ExchangeCapture
from .model.openai_compat import OpenAICompatClient
from .redaction import mask_text, sanitize_output_text
from .report.assessment_projection import harvest_selected_secrets, project_selected_evidence
from .report.assessment_source import AssessmentSourceError, read_assessment_source

CAVEAT = (
    "Judge findings are llm_assessed for cited samples only. They do not modify "
    "deterministic settlement, coverage, contract results, or confirmations."
)


class JudgeSummaryUnavailable(ValueError):
    """Selected worker summaries are missing or exceed the public projection limit after pruning."""


class _ProviderSecrets(dict):
    def get(self, name, default=None):
        return read_experiment_env(name) or default


VERIFIER_REASONS = {
    "INCOMPLETE_TEST",
    "NOT_OBSERVABLE",
    "CONFLICTING",
    "SUSPECTED_UNCONFIRMED",
    "BOOLEAN_BLIND_SQLI_INSUFFICIENT_OR_CONFLICTING_EVIDENCE",
    "PRODUCER_NOT_ADMITTED",
}


def _summary_slice(data):
    summary = {
        k: data[k] for k in ("worker_run_id", "intent_id", "intent", "stop_reason") if k in data
    }
    summary["findings"] = []
    calls = set()
    for f in data.get("findings", []):
        finding = {
            k: f[k] for k in ("verdict", "check", "target", "title", "reason_code") if k in f
        }
        finding["evidence"] = [{"call_id": r.get("call_id")} for r in f.get("evidence", [])]
        calls.update(r["call_id"] for r in finding["evidence"])
        summary["findings"].append(finding)
    summary["tool_activities"] = [
        {"call_id": a["call_id"], "status": a.get("status")}
        for a in data.get("tool_activities", [])
        if a.get("call_id") in calls
    ]
    return summary


# Rows projected per call. A judged item needs a handful; a wider selection is
# split so that no run size reaches the projection's whole-selection cap.
_SLICE = 64


class _ItemProjection:
    """Project one item's evidence at a time, masked with the secrets of the whole run."""

    def __init__(self, source, rows, declared):
        self._source = replace(source, evidence=())
        self._declared = declared
        self._observed = harvest_selected_secrets(
            replace(source, evidence=rows), declared_secrets=declared
        )
        if self._observed is None:
            raise AssessmentSourceError()
        self.rows = rows
        self.registry = self._project(())[1]
        # (private row, public copy) of each summary that survives its own projection.
        self.summaries = tuple(
            (row, copy)
            for row in rows
            if row.kind == "worker_summary"
            for copy in self.items((row,))
        )

    def _project(self, rows):
        projection, registry = project_selected_evidence(
            replace(self._source, evidence=tuple(rows)),
            declared_secrets=self._declared,
            observed_secrets=self._observed,
        )
        if registry is None:
            raise AssessmentSourceError()
        return projection.items, registry

    def items(self, rows):
        rows = list(rows)
        return [
            copy
            for start in range(0, len(rows), _SLICE)
            for copy in self._project(rows[start : start + _SLICE])[0]
        ]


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
        elif row.kind == "worker_summary":
            row = replace(row, data=canonical(_summary_slice(json.loads(row.data))).encode())
        rows.append(row)
    declared = (api_key,) if len(api_key) >= 8 else ()
    projection = _ItemProjection(source, tuple(rows), declared)
    return projection, tuple(sorted(projection.registry | {api_key}, key=len, reverse=True))


def _request_url(row):
    data = json.loads(row.data)
    request = data.get("request") if isinstance(data, dict) else None
    return request.get("url") if isinstance(request, dict) else None


def _packets(source, projection, limit):
    if source.contract_run:
        return
    raw = {(r.worker_run_id, r.id): r for r in source.evidence if r.kind == "traffic"}
    owned, anchors = {}, {}
    for row in projection.rows:
        if row.kind == "traffic":
            owned.setdefault(row.worker_run_id, []).append(row)
        elif row.kind == "snapshot":
            snap = json.loads(row.data)
            if isinstance(snap, dict) and isinstance(snap.get("call_id"), str):
                anchors.setdefault((row.worker_run_id, snap["call_id"]), []).append(
                    (row, snap.get("transaction_id"))
                )
    for private, row in projection.summaries:
        summary = json.loads(row.data)
        cited = [
            {ref["call_id"] for ref in finding["evidence"]}
            for finding in json.loads(private.data)["findings"]
        ]
        worker, intent = row.worker_run_id, summary.get("intent_id")
        # The engine persists its assigned intent in the execution summary. If
        # planner history survives, require a single consistent host assignment.
        assignments = [
            (label, profile) for iid, label, profile in source.intent_assignments if iid == intent
        ]
        if assignments and (
            len(assignments) != 1
            or assignments[0][0] != summary.get("intent")
            or specialist_check(assignments[0][1])
        ):
            continue
        if (
            not worker
            or not intent
            or not isinstance(summary.get("intent"), str)
            or not summary["intent"].strip()
            or "[masked]" in summary["intent"].casefold()
            or specialist_check(summary["intent"])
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
                or specialist_check(check)
                or finding.get("reason_code", "").upper() in VERIFIER_REASONS
                or "VERIFIER" in finding.get("reason_code", "").upper()
            ):
                continue
            # Project only this finding's rows: the snapshots its references name,
            # their transactions, and the owner's other traffic to the same target.
            calls = cited[ordinal] if ordinal < len(cited) else set()
            pinned = [entry for call in calls for entry in anchors.get((worker, call), [])]
            wanted = calls | {transaction for _, transaction in pinned}
            same_target = {
                r.id
                for r in owned.get(worker, [])
                if r.intent_id == intent and _request_url(raw[worker, r.id]) == target
            }
            public = projection.items(
                [r for r, _ in pinned]
                + [r for r in owned.get(worker, []) if r.id in wanted or r.id in same_target]
            )
            traffic = {(r.worker_run_id, r.id): r for r in public if r.kind == "traffic"}
            snapshots = {}
            for copy in public:
                if copy.kind == "snapshot":
                    snap = json.loads(copy.data)
                    key = (
                        copy.worker_run_id,
                        snap.get("intent_id"),
                        snap.get("finding_check"),
                        snap.get("finding_target"),
                        snap.get("call_id"),
                    )
                    snapshots.setdefault(key, []).append(snap)
            # Unknown archive omissions (including historical cutoff) remain global.
            # A known projection loss is relevant only to the same owner and target.
            reasons = ["partial_" + k for k in source.omitted_kinds]
            reasons += [
                "partial_item_traffic"
                for transaction in same_target
                if (worker, transaction) not in traffic
            ]
            candidates = []
            for ref in finding.get("evidence", []):
                matches = snapshots.get((worker, intent, check, target, ref.get("call_id")), [])
                if len(matches) != 1 or (worker, matches[0].get("transaction_id")) not in traffic:
                    reasons.append("missing_anchor")
                    continue
                snap = matches[0]
                key = worker, snap["transaction_id"]
                original, public_copy = raw[key], traffic[key]
                captured = json.loads(public_copy.data)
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
                if public_copy.traffic.url != target:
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
                        public_copy.data,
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
                ("Provider and binding", document["provider"]),
                ("Summary", document["summary"]),
                ("Unavailable worker summaries", document["unavailable_worker_summaries"]),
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
    source = read_assessment_source(
        path,
        run_id=root.name,
        revision=args.revision,
        expected_sha256=expected,
        with_provenance=True,
    )
    config = load_model_config(args.judge_provider_file, _ProviderSecrets())
    projection, secrets = _project(source, config.api_key)
    if "worker_summary" in source.omitted_kinds and not source.contract_run:
        raise JudgeSummaryUnavailable()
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
        end = time.monotonic() + args.timeout_s
        for packet in packets[: args.max_items]:
            call_id = uuid4().hex
            model = capture.bind(client, capture, logical_call_id=call_id)
            capture.check()
            assessment = evaluate_judge_packet(
                packet,
                model,
                model_id=config.model,
                deadline=end,
                timeout_s=args.item_timeout_s,
                redactor=lambda s: sanitize_output_text(mask_text(s, secrets)),
            )
            linked = capture.finish_judge(
                call_id,
                assessment.reason_code,
                assessment.verdict,
                allow_no_attempt=assessment.reason_code
                in {
                    "JUDGE_BUDGET_EXCEEDED",
                    "JUDGE_UNAVAILABLE",
                    "JUDGE_INPUT_TOO_LARGE",
                    "JUDGE_UNGROUNDED_CITATION",
                },
            )
            assessments.append(asdict(replace(assessment, exchange_call_id=linked)))
    endpoint = urlsplit(config.base_url)
    host = endpoint.hostname
    if ":" in host:
        host = f"[{host}]"
    origin = f"{endpoint.scheme}://{host}" + (f":{endpoint.port}" if endpoint.port else "")
    counts = Counter(a["verdict"] for a in assessments)
    projected_summary_ids = {copy.id for _, copy in projection.summaries}
    document = {
        "schema_version": "judge-assessment-2",
        "provider": {
            "file": args.judge_provider_file.name,
            "endpoint_origin": origin,
            "snapshot_binding": "caller_supplied_sha256",
        },
        "assessment_id": identifier,
        "created_at": datetime.now(UTC).isoformat(),
        "run_id": source.run_id,
        "source_revision": source.revision,
        "snapshot_sha256": source.snapshot_sha256,
        "unavailable_worker_summaries": [
            {"source_digest": row.sha256, "reason": "summary_unavailable_after_public_projection"}
            for row in source.evidence
            if row.kind == "worker_summary" and row.id not in projected_summary_ids
        ],
        "packet_manifests": [asdict(p) for p in packets[: args.max_items]],
        "assessments": assessments,
        "caveat": CAVEAT,
        "summary": {
            "eligible_items": len(packets),
            "capped_items": len(packets) - len(assessments),
            "verdicts": {k: counts[k] for k in ("PASS", "FAIL", "REVIEW")},
        },
    }
    outputs = [
        (out / "judge_assessment.json", json.dumps(document, ensure_ascii=True, indent=2) + "\n"),
        (out / "judge_assessment.md", _markdown(document)),
    ]
    try:
        for dest, content in outputs:
            dest.with_suffix(dest.suffix + ".tmp").write_text(content, encoding="utf-8")
        for dest, _ in outputs:
            dest.with_suffix(dest.suffix + ".tmp").replace(dest)
    except OSError:
        for dest, _ in outputs:
            dest.with_suffix(dest.suffix + ".tmp").unlink(missing_ok=True)
            dest.unlink(missing_ok=True)
        raise
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path, help="closed archive directory named for its run ID")
    parser.add_argument("--judge-provider-file", required=True, type=Path)
    parser.add_argument("--revision", type=int, required=True, help="selected published revision")
    parser.add_argument("--expected-snapshot-sha256", required=True)
    parser.add_argument("--out-dir", type=Path, help="new detached output directory")
    parser.add_argument("--max-items", type=int, default=50)
    parser.add_argument("--max-transactions-per-item", type=int, default=8)
    parser.add_argument("--timeout-s", type=float, default=300)
    parser.add_argument("--item-timeout-s", type=float, default=60)
    args = parser.parse_args(argv)
    if (
        args.max_items <= 0
        or not 1 <= args.max_transactions_per_item <= MAX_HANDLES
        or not math.isfinite(args.timeout_s)
        or not math.isfinite(args.item_timeout_s)
        or args.item_timeout_s <= 0
        or args.timeout_s <= 0
    ):
        parser.error("invalid judge limit")
    try:
        print(run(args))
    except JudgeSummaryUnavailable:
        print(
            "run-judge failed because the selected revision lacks complete worker summaries",
            file=sys.stderr,
        )
        return 1
    except (ValueError, OSError, HarnessError, sqlite3.Error) as exc:
        print(f"run-judge failed ({type(exc).__name__})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
