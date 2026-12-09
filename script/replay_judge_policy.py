#!/usr/bin/env python3
"""Replay recorded Layer 3 judge answers against the judge policy of this checkout.

A judge run leaves two files: judge_assessment.json (packet manifests and the graded
assessments) and private/model_exchanges.sqlite3 (what the model actually answered). This tool
rebuilds each packet from its manifest, feeds the recorded answer back through
base_harness.judge.evaluate_judge_packet and compares verdict and reason_code with what was
recorded. It answers "what would today's code do with yesterday's answers" before a live scan
is spent on finding out. No model is called and nothing is written.

Version-aware: each packet is graded under the judge policy its own manifest records
(policy_version and prompt_version, both bound by packet_digest), never re-scored under a newer
answer contract. A judge-policy-4 answer is therefore parsed without claim_kind, exactly as it
was graded live, while a judge-policy-5 answer must carry one. A diff on a judge-policy-4 record
means the policy-4 rules themselves changed. A manifest that names a policy this checkout cannot
grade (base_harness.judge.POLICY_PROMPTS) is unreplayable as packet_policy_unsupported.

Every assessment lands in exactly one group:

- replayed      the recorded answer was graded again: an exact match or a diff
- skipped       nothing to replay, legitimately: the model was never asked (no exchange_call_id,
                e.g. JUDGE_NO_ADMISSIBLE_EVIDENCE; the manifest must still be gradable by this
                checkout) or the recorded outcome came from the host's
                clock or transport and left no usable answer (JUDGE_UNAVAILABLE,
                JUDGE_BUDGET_EXCEEDED, a refusal raised by the provider)
- unreplayable  the two files do not fit together (missing or ungraded exchange row, a
                disposition that is not the recorded one, a manifest that no longer hashes to
                its packet_digest or carries a value of another type than its dataclass
                declares or names a judge policy this checkout does not implement, an
                assessment whose packet_digest is not that of the manifest it
                names, an unreadable recorded answer, an exchange linked to a packet
                that its own policy grades without a request: an empty or oversized packet,
                and under judge-policy-5 also a chain fault or a specialist check); never
                counted as a match

total = replayed + skipped + unreplayable, and replayed = exact matches + diffs.
"model reached" counts assessments that carry an exchange_call_id.

Limits of the comparison: the live run masked provider secrets in rationale and quotes with
keys this tool does not have, so only verdict and reason_code decide a diff. A claim_digest
that differs under an equal verdict and reason is listed as claim drift and never fails the run.
Skipped and unreplayable items keep their recorded verdict in the "replayed" totals.

The exchange archive is opened by base_harness.model.exchanges.open_closed_exchange_db, which
creates no -shm or -wal file and so also works in a read-only directory. An archive with a
non-empty -wal or -journal (a run that is still open) is refused instead of read stale, whether
that file lies next to the path as given or next to the file a symlink leads to. The check is
one stat per sidecar, not a lock. The archive must be closed and must stay unchanged while this
tool runs; a writer that starts afterwards is outside what it can detect.

Usage:

    .venv/bin/python script/replay_judge_policy.py RUN_DIR [--json] [--fail-on-diff]
    .venv/bin/python script/replay_judge_policy.py --assessment FILE --exchanges FILE

RUN_DIR is a run directory holding judge/ or a detached judge output directory itself.

Exit status: 0 the replay ran; 1 with --fail-on-diff when any outcome differs or any item is
unreplayable; 2 the inputs are missing, corrupt or unsupported (one line on stderr, no report).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import asdict, fields
from pathlib import Path
from typing import Any, TextIO, get_type_hints

from base_harness import judge
from base_harness.model.exchanges import (
    ExchangeArchiveNotClosedError,
    ExchangeSchemaError,
    open_closed_exchange_db,
)
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall

REPORT_SCHEMA = "judge-policy-replay-1"
SUPPORTED_ASSESSMENT_SCHEMAS = frozenset({"judge-assessment-2"})
# The tag build_judge_packet hashes a manifest under. A manifest that does not reproduce its
# recorded packet_digest under this tag is not replayed.
PACKET_DIGEST_SCHEMA = "judge-packet-2"
VERDICTS = ("FAIL", "REVIEW", "PASS")
# Outcomes decided by the host's clock, not by the answer: a late answer may sit in the archive,
# but replaying it would grade something the live run never admitted.
_CLOCK_OUTCOMES = frozenset({"JUDGE_UNAVAILABLE", "JUDGE_BUDGET_EXCEEDED"})
# Outcomes that can exist without a normalized answer (the provider call raised).
_NO_ANSWER_OUTCOMES = _CLOCK_OUTCOMES | {"JUDGE_REFUSED"}
_ASSESSMENT_KEYS = (
    "item_id",
    "check",
    "verdict",
    "reason_code",
    "packet_id",
    "packet_digest",
    "claim_digest",
)
_EXIT_DIFF = 1
_EXIT_INPUT = 2


class ReplayInputError(Exception):
    """The inputs cannot be replayed at all; the message is safe to print."""


def _fields(cls) -> set[str]:
    return {f.name for f in fields(cls)}


def _scalar_fields(cls) -> dict[str, tuple[type, ...]]:
    """Fields declared str, int, bool or str | None, with the exact types a value may have."""
    allowed = {str: (str,), int: (int,), bool: (bool,), str | None: (str, type(None))}
    return {name: allowed[hint] for name, hint in get_type_hints(cls).items() if hint in allowed}


# The digest only proves a manifest is self-consistent, and a dataclass does not check types.
# Without this check a re-signed manifest with, say, a numeric subject_summary would be graded.
_SCALAR_FIELDS = {
    cls: _scalar_fields(cls) for cls in (judge.JudgePacketManifest, judge.JudgeEvidenceEntry)
}


def _require_scalars(cls, raw: Mapping[str, Any]) -> None:
    for name, types in _SCALAR_FIELDS[cls].items():
        if type(raw[name]) not in types:  # exact: a bool is not an int here
            raise ValueError(f"{cls.__name__}.{name} has the wrong type")


def _is_text(value) -> bool:
    """A str that UTF-8 can carry (JSON can smuggle in a lone surrogate)."""
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _str_tuple(value) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("expected a list of strings")
    return tuple(value)


def _header_pairs(value) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, list):
        raise ValueError("expected a list of header pairs")
    return tuple((name, text) for name, text in (_str_tuple(pair) for pair in value))


def rebuild_packet(manifest: Mapping[str, Any]) -> judge.JudgePacketManifest:
    """Rebuild a packet from its serialized manifest, field for field.

    Raises ValueError when the manifest has other keys than the current dataclasses, a value
    of another type than they declare, or does not hash to its recorded packet_digest.
    """
    if not isinstance(manifest, dict) or set(manifest) != _fields(judge.JudgePacketManifest):
        raise ValueError("manifest keys differ from JudgePacketManifest")
    _require_scalars(judge.JudgePacketManifest, manifest)
    entries = []
    for raw in manifest["entries"] if isinstance(manifest["entries"], list) else [None]:
        if not isinstance(raw, dict) or set(raw) != _fields(judge.JudgeEvidenceEntry):
            raise ValueError("entry keys differ from JudgeEvidenceEntry")
        _require_scalars(judge.JudgeEvidenceEntry, raw)
        entries.append(
            judge.JudgeEvidenceEntry(
                **raw
                | {
                    "request_headers": _header_pairs(raw["request_headers"]),
                    "response_headers": _header_pairs(raw["response_headers"]),
                    "redacted_fields": _str_tuple(raw["redacted_fields"]),
                    "truncated_fields": _str_tuple(raw["truncated_fields"]),
                }
            )
        )
    packet = judge.JudgePacketManifest(
        **manifest
        | {"omitted_reasons": _str_tuple(manifest["omitted_reasons"]), "entries": tuple(entries)}
    )
    unsigned = asdict(packet) | {"packet_id": "", "packet_digest": ""}
    sha = hashlib.sha256(
        judge.canonical({"schema": PACKET_DIGEST_SCHEMA, "manifest": unsigned}).encode("ascii")
    ).hexdigest()
    if (packet.packet_digest, packet.packet_id) != (sha, f"packet-{sha}"):
        raise ValueError("manifest does not hash to its packet_digest")
    return packet


def recorded_response(raw: bytes) -> ModelResponse:
    """Decode one normalized_response blob as written by the exchange capture."""
    obj = json.loads(raw)
    message = obj["message"]
    role, content = message["role"], message["content"]
    if not isinstance(role, str) or not isinstance(content, str):
        raise ValueError("invalid recorded message")
    calls = tuple(ToolCall(**call) for call in message.get("tool_calls") or ())
    return ModelResponse(
        Message(role, content, calls, message.get("tool_call_id"), message.get("name")),
        FinishReason(obj["finish_reason"]),
        model=str(obj.get("model") or ""),
    )


class _RecordedAnswer:
    """A JudgeClient that returns the archived answer instead of calling a provider."""

    def __init__(self, response: ModelResponse) -> None:
        self._response = response

    def complete_phase(self, phase, messages, tools) -> ModelResponse:
        return self._response


class _RequestProbe:
    """A JudgeClient that only notes that the host sent a request; it answers none."""

    def __init__(self) -> None:
        self.asked = False

    def complete_phase(self, phase, messages, tools) -> ModelResponse:
        self.asked = True
        raise OSError("replay probe: no provider")  # graded JUDGE_UNAVAILABLE and discarded


def _host_requests_model(packet) -> bool:
    """Whether evaluate_judge_packet sends this packet to the model under its own policy.

    The host pipeline itself is asked, with a client that never answers, so this tool keeps no
    copy of which packets are graded without a request: an empty or oversized packet under
    every policy, and under judge-policy-5 also a chain fault or a specialist check (which
    judge-policy-4 still sent). Like packet_reaches_model, the size test sees no worker_notes.
    """
    probe = _RequestProbe()
    judge.evaluate_judge_packet(packet, probe, model_id="", timeout_s=3600.0)
    return probe.asked


def load_assessment(path: Path) -> dict:
    try:
        document = json.loads(path.read_bytes())
    except FileNotFoundError:
        raise ReplayInputError(f"assessment file not found: {path}") from None
    except OSError as exc:
        raise ReplayInputError(
            f"cannot read assessment file {path} ({type(exc).__name__})"
        ) from None
    except (ValueError, RecursionError):
        raise ReplayInputError(f"assessment file is not valid JSON: {path}") from None
    if not isinstance(document, dict):
        raise ReplayInputError(f"assessment file is not a JSON object: {path}")
    schema = document.get("schema_version")
    # isinstance first: a JSON array or object here is unhashable.
    if not isinstance(schema, str) or schema not in SUPPORTED_ASSESSMENT_SCHEMAS:
        shown = repr(schema) if isinstance(schema, str) else f"a {type(schema).__name__}"
        raise ReplayInputError(f"unsupported assessment schema_version: {shown}")
    manifests, assessments = document.get("packet_manifests"), document.get("assessments")
    if not isinstance(manifests, list) or not isinstance(assessments, list):
        raise ReplayInputError("assessment file lacks packet_manifests or assessments")
    for row in assessments:
        if not isinstance(row, dict) or not all(
            isinstance(row.get(k), str) for k in _ASSESSMENT_KEYS
        ):
            raise ReplayInputError("assessment entry lacks a required string field")
        if not row["packet_digest"]:
            raise ReplayInputError("assessment entry has an empty packet_digest")
        # The key is required: null says "the model was never asked", absence says nothing.
        if "exchange_call_id" not in row:
            raise ReplayInputError("assessment entry lacks exchange_call_id")
        if row["exchange_call_id"] is not None and not _is_text(row["exchange_call_id"]):
            raise ReplayInputError("assessment entry has an invalid exchange_call_id")
    return document


def read_graded_exchanges(path: Path, call_ids: Sequence[str]) -> dict[str, list[tuple]]:
    """Per call ID, the attempts that carry a judge disposition, read without any write.

    Each row is (decision_validation, disposition, normalized_response). The archive must be
    closed and stable; see open_closed_exchange_db for what its sidecar check does and does
    not cover.
    """
    graded: dict[str, list[tuple]] = {}
    try:
        with closing(open_closed_exchange_db(path)) as db:
            for call_id in call_ids:
                graded[call_id] = db.execute(
                    "SELECT decision_validation, disposition, normalized_response FROM attempts "
                    "WHERE logical_call_id=? AND phase='judge' AND disposition IS NOT NULL "
                    "ORDER BY seq",
                    (call_id,),
                ).fetchall()
    except ExchangeArchiveNotClosedError as exc:
        raise ReplayInputError(f"{exc}: {path}") from None
    except ExchangeSchemaError:
        raise ReplayInputError(f"unknown exchange archive schema: {path}") from None
    except sqlite3.Error as exc:
        raise ReplayInputError(
            f"cannot read exchange archive {path} ({type(exc).__name__})"
        ) from None
    except (OSError, RuntimeError):
        raise ReplayInputError(f"exchange archive not found: {path}") from None
    return graded


def _row(assessment: Mapping[str, Any], **extra) -> dict:
    return {
        "item_id": assessment["item_id"],
        "check": assessment["check"],
        "recorded_verdict": assessment["verdict"],
        "recorded_reason": assessment["reason_code"],
    } | extra


def _packet_of(assessment, manifests):
    """Return the packet an assessment names, or the reason it cannot be graded."""
    matching = manifests.get(assessment["packet_id"], [])
    if len(matching) != 1:
        return None, "packet_manifest_missing" if not matching else "packet_ambiguous"
    try:
        packet = rebuild_packet(matching[0])
    except (ValueError, TypeError):
        return None, "packet_manifest_invalid"
    # The packet's own policy decides the grading rules (see the module docstring).
    try:
        judge.claim_kind_required(packet)
    except ValueError:
        return None, "packet_policy_unsupported"
    # packet_id already pins the digest; an assessment that states another one was not
    # written for this manifest, whatever grading it would get.
    if assessment["packet_digest"] != packet.packet_digest:
        return None, "packet_digest_mismatch"
    if (packet.item_id, packet.check) != (assessment["item_id"], assessment["check"]):
        return None, "packet_subject_mismatch"
    return packet, None


def _replay_one(assessment, manifests, graded):
    """Return ("skipped" | "unreplayable", why) or ("replayed", JudgeAssessment)."""
    call_id = assessment["exchange_call_id"]
    recorded = assessment["reason_code"], assessment["verdict"]
    # The packet is resolved first, with or without a linked exchange: a record that names a
    # manifest this checkout cannot grade (an unknown policy above all) never passes as clean.
    packet, problem = _packet_of(assessment, manifests)
    if problem:
        return "unreplayable", problem
    if call_id is None:
        return "skipped", "model_not_called"
    # A packet its own policy grades without a request (empty or oversized under any policy;
    # also a chain fault or specialist check under judge-policy-5) cannot have a linked
    # exchange. Replaying would ignore the archived answer and so report an exact match that
    # was never checked.
    if not _host_requests_model(packet):
        return "unreplayable", "exchange_unexpected"
    rows = graded[call_id]
    if len(rows) != 1:
        return "unreplayable", "exchange_missing" if not rows else "exchange_ambiguous"
    validation, disposition, blob = rows[0]
    if (validation, disposition) != recorded:
        return "unreplayable", "exchange_disposition_mismatch"
    if recorded[0] in _CLOCK_OUTCOMES or (blob is None and recorded[0] in _NO_ANSWER_OUTCOMES):
        return "skipped", "host_outcome_without_admitted_answer"
    if blob is None:
        return "unreplayable", "recorded_answer_missing"
    try:
        if not isinstance(blob, bytes | str):  # an INTEGER or REAL cell is not an answer
            raise TypeError("recorded answer is not text")
        response = recorded_response(blob.encode() if isinstance(blob, str) else blob)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return "unreplayable", "recorded_answer_invalid"
    # evaluate_judge_packet is the whole host pipeline (finish reason, tool calls, parser,
    # validate_judge_proposal). Replaying through it keeps this tool free of a copy of that
    # classification. The recorded answer is returned at once, so the timeout never applies.
    return "replayed", judge.evaluate_judge_packet(
        packet,
        _RecordedAnswer(response),
        model_id=str(assessment.get("model_id") or ""),
        timeout_s=3600.0,
    )


def replay(assessment_path: Path, exchanges_path: Path) -> dict:
    """Build the replay report. Raises ReplayInputError when the inputs are unusable."""
    document = load_assessment(assessment_path)
    assessments = document["assessments"]
    manifests: dict[str, list] = {}
    for manifest in document["packet_manifests"]:
        if isinstance(manifest, dict) and isinstance(manifest.get("packet_id"), str):
            manifests.setdefault(manifest["packet_id"], []).append(manifest)
    call_ids = [a["exchange_call_id"] for a in assessments if a["exchange_call_id"] is not None]
    # A report without any model-reached assessment needs no archive; do not demand one.
    graded = read_graded_exchanges(exchanges_path, call_ids) if call_ids else {}
    duplicated = {call_id for call_id, n in Counter(call_ids).items() if n > 1}

    diffs, skipped, unreplayable, drift = [], [], [], []
    matches = 0
    after_verdicts, after_reasons = Counter(), Counter()
    for assessment in assessments:
        if assessment["exchange_call_id"] in duplicated:
            state, result = "unreplayable", "exchange_call_id_reused"
        else:
            state, result = _replay_one(assessment, manifests, graded)
        verdict, reason = assessment["verdict"], assessment["reason_code"]
        if state == "skipped":
            skipped.append(_row(assessment, skip_reason=result))
        elif state == "unreplayable":
            unreplayable.append(_row(assessment, problem=result))
        else:
            verdict, reason = result.verdict, result.reason_code
            if (verdict, reason) != (assessment["verdict"], assessment["reason_code"]):
                diffs.append(_row(assessment, replayed_verdict=verdict, replayed_reason=reason))
            else:
                matches += 1
                if result.claim_digest != assessment["claim_digest"]:
                    drift.append(_row(assessment))
        after_verdicts[verdict] += 1
        after_reasons[reason] += 1

    def versions(key):
        return sorted({str(a.get(key)) for a in assessments})

    def verdict_counts(counter):
        return {name: counter[name] for name in VERDICTS} | {
            name: counter[name] for name in sorted(counter) if name not in VERDICTS
        }

    before_verdicts = Counter(a["verdict"] for a in assessments)
    before_reasons = Counter(a["reason_code"] for a in assessments)
    return {
        "schema_version": REPORT_SCHEMA,
        "assessment_path": str(assessment_path),
        "exchanges_path": str(exchanges_path),
        "run_id": document.get("run_id"),
        "assessment_id": document.get("assessment_id"),
        "policy": {"recorded": versions("policy_version"), "current": judge.POLICY},
        "prompt": {"recorded": versions("prompt_version"), "current": judge.PROMPT},
        "counts": {
            "total_assessments": len(assessments),
            "model_reached": len(call_ids),
            "skipped": len(skipped),
            "replayed": matches + len(diffs),
            "exact_matches": matches,
            "diffs": len(diffs),
            "unreplayable": len(unreplayable),
            "claim_drift": len(drift),
        },
        "skipped_by_reason": dict(sorted(Counter(r["recorded_reason"] for r in skipped).items())),
        "verdicts": {
            "recorded": verdict_counts(before_verdicts),
            "replayed": verdict_counts(after_verdicts),
        },
        "reasons": {
            "recorded": dict(sorted(before_reasons.items())),
            "replayed": dict(sorted(after_reasons.items())),
        },
        "diffs": diffs,
        "unreplayable": unreplayable,
        "skipped_items": skipped,
        "claim_drift": drift,
        "clean": not diffs and not unreplayable,
    }


def _table(header: Sequence[str], rows: Sequence[Sequence[Any]]) -> list[str]:
    cells = [[str(c) for c in row] for row in (header, *rows)]
    widths = [max(len(row[i]) for row in cells) for i in range(len(header))]
    lines = [
        "  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)).rstrip() for row in cells
    ]
    return [lines[0], "  ".join("-" * w for w in widths), *lines[1:]]


def render_text(report: Mapping[str, Any]) -> str:
    counts = report["counts"]
    skipped = ", ".join(f"{k} {v}" for k, v in report["skipped_by_reason"].items())
    lines = [
        "Judge policy replay (offline, read-only)",
        f"assessment  {report['assessment_path']}",
        f"exchanges   {report['exchanges_path']}",
        f"run         {report['run_id']}",
        f"policy      recorded {', '.join(report['policy']['recorded']) or '-'}"
        f" -> current {report['policy']['current']}",
        f"prompt      recorded {', '.join(report['prompt']['recorded']) or '-'}"
        f" -> current {report['prompt']['current']}",
        "",
        *_table(
            ("assessments", "count"),
            [
                ("total", counts["total_assessments"]),
                ("model reached", counts["model_reached"]),
                ("skipped (not replayable by design)", counts["skipped"]),
                ("replayed", counts["replayed"]),
                ("exact matches", counts["exact_matches"]),
                ("diffs", counts["diffs"]),
                ("unreplayable", counts["unreplayable"]),
            ],
        ),
    ]
    if skipped:
        lines.append(f"skipped by recorded reason: {skipped}")
    recorded, replayed = report["verdicts"]["recorded"], report["verdicts"]["replayed"]
    names = list(dict.fromkeys((*recorded, *replayed)))
    lines += [
        "",
        *_table(
            ("verdict", "recorded", "replayed"),
            [(name, recorded.get(name, 0), replayed.get(name, 0)) for name in names],
        ),
    ]
    recorded, replayed = report["reasons"]["recorded"], report["reasons"]["replayed"]
    lines += [
        "",
        *_table(
            ("reason_code", "recorded", "replayed"),
            [
                (name, recorded.get(name, 0), replayed.get(name, 0))
                for name in sorted({*recorded, *replayed})
            ],
        ),
    ]
    if report["diffs"]:
        lines += [
            "",
            f"Diffs ({counts['diffs']}):",
            *_table(
                ("item_id", "check", "recorded", "replayed"),
                [
                    (
                        d["item_id"],
                        d["check"],
                        f"{d['recorded_verdict']}/{d['recorded_reason']}",
                        f"{d['replayed_verdict']}/{d['replayed_reason']}",
                    )
                    for d in report["diffs"]
                ],
            ),
        ]
    if report["unreplayable"]:
        lines += [
            "",
            f"Unreplayable ({counts['unreplayable']}):",
            *_table(
                ("item_id", "check", "recorded", "problem"),
                [
                    (
                        u["item_id"],
                        u["check"],
                        f"{u['recorded_verdict']}/{u['recorded_reason']}",
                        u["problem"],
                    )
                    for u in report["unreplayable"]
                ],
            ),
        ]
    if counts["claim_drift"]:
        lines += [
            "",
            f"Claim drift (same verdict and reason, different claim_digest): "
            f"{counts['claim_drift']}",
        ]
    if report["clean"]:
        verdict = f"all {counts['replayed']} replayed outcomes match the record"
    else:
        verdict = (
            f"{counts['diffs']} outcome(s) differ, {counts['unreplayable']} could not be replayed"
        )
    lines += ["", f"Result: {verdict}."]
    return "\n".join(lines) + "\n"


def resolve_inputs(run_dir: Path | None, assessment: Path | None, exchanges: Path | None):
    """Explicit paths win; otherwise look in RUN_DIR/judge, then in RUN_DIR itself."""
    if run_dir is None and (assessment is None or exchanges is None):
        raise ReplayInputError("give a run directory, or both --assessment and --exchanges")
    if run_dir is not None and (assessment is None or exchanges is None):
        if not run_dir.is_dir():
            raise ReplayInputError(f"run directory not found: {run_dir}")
        nested = run_dir / "judge"
        base = nested if (nested / "judge_assessment.json").is_file() else run_dir
        assessment = assessment or base / "judge_assessment.json"
        exchanges = exchanges or base / "private" / "model_exchanges.sqlite3"
    return assessment, exchanges


def main(argv: Sequence[str] | None = None, out: TextIO | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Replay recorded judge answers against the current judge policy "
        "(offline, read-only).",
    )
    parser.add_argument(
        "run_dir",
        nargs="?",
        type=Path,
        help="run directory holding judge/, or a judge output directory",
    )
    parser.add_argument("--assessment", type=Path, help="path of judge_assessment.json")
    parser.add_argument("--exchanges", type=Path, help="path of model_exchanges.sqlite3")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--fail-on-diff",
        action="store_true",
        help="exit 1 when a replayed outcome differs or an item cannot be replayed",
    )
    args = parser.parse_args(argv)
    out = out or sys.stdout
    try:
        report = replay(*resolve_inputs(args.run_dir, args.assessment, args.exchanges))
    except ReplayInputError as exc:
        print(f"replay-judge-policy failed: {exc}", file=sys.stderr)
        return _EXIT_INPUT
    if args.json:
        out.write(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    else:
        # The report repeats strings from the input; a lone surrogate must not abort the write.
        out.write(render_text(report).encode("utf-8", "backslashreplace").decode("utf-8"))
    return _EXIT_DIFF if args.fail_on_diff and not report["clean"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
