"""Publish a detached review of one closed run revision using an explicit judge provider."""

import argparse
import json
import math
import re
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
from .judge import (
    _CHAIN_FAULTS,
    INPUT_TOO_LARGE,
    MAX_HANDLES,
    NO_ADMISSIBLE_EVIDENCE,
    JudgeCandidate,
    build_judge_packet,
    canonical,
    evaluate_judge_packet,
    packet_reaches_model,
)
from .model import build_model_client
from .model.exchanges import ExchangeCapture
from .redaction import mask_text, sanitize_output_text
from .report.assessment_projection import harvest_selected_secrets, project_selected_evidence
from .report.assessment_source import AssessmentSourceError, read_assessment_source

CAVEAT = (
    "Judge findings are llm_assessed for cited samples only. They do not modify "
    "deterministic settlement, coverage, contract results, or confirmations."
)

# Display order of the top verdict table; anything outside the closed verdict set sorts last.
_VERDICT_ORDER = {"FAIL": 0, "REVIEW": 1, "PASS": 2}
_CELL_LIMIT = 96
_CELL_TOKEN = re.compile(r"[A-Za-z0-9_]{1,64}")
_CELL_MARKUP = re.compile(r"([\\`*_\[\]#|~!])")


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


def _call_id(value):
    """A usable evidence reference: a non-empty string. Anything else names no call."""
    return isinstance(value, str) and bool(value)


def _fault(reason):
    """A chain-fault omission reason, checked against judge.py's closed vocabulary."""
    if reason not in _CHAIN_FAULTS:
        raise ValueError(f"unknown chain fault {reason!r}")
    return reason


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
        # Every reference is kept, a malformed one (not a non-empty string, or not an object)
        # included: _packets turns it into a blocking missing_anchor, so the loss stays visible.
        finding["evidence"] = [
            {"call_id": r.get("call_id") if isinstance(r, dict) else None}
            for r in f.get("evidence", [])
        ]
        calls.update(r["call_id"] for r in finding["evidence"] if _call_id(r["call_id"]))
        summary["findings"].append(finding)
    summary["tool_activities"] = [
        {"call_id": a["call_id"], "status": a.get("status")}
        for a in data.get("tool_activities", [])
        if isinstance(a, dict) and _call_id(a.get("call_id")) and a["call_id"] in calls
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


# An absolute HTTP(S) URL in free text. A worker may write the target as a URL with a
# method, a note, a query or several URLs and paths ("GET https://h/a?x=1 (JSON)").
_URL_IN_TEXT = re.compile(r"https?://[^\s,;<>\"'`()\[\]{}|\\^]+", re.I)
# A bare path in free text, bound only to the single origin the same text names.
_PATH_IN_TEXT = re.compile(r"(?<![\w/:.\-])/[^\s,;<>\"'`()\[\]{}|\\^?#]*")
# A header written in the text ("Origin: https://other.example", 'Referer: "https://x"',
# '"Link": <https://a>; rel="next", <https://b>', X-Forwarded-Host=...): every URL or path inside
# its value, up to the end of the line, a closing parenthesis or bracket, or a semicolon that does
# not start a header parameter (`; rel="next"`), is not a subject; a quoted string inside the
# value (`title="page (2)"`) never ends it. Known single-word URL headers
# and any hyphenated header-like name count, the name quoted or not, the value quoted, bracketed
# or bare.
_HEADER_VALUE = re.compile(
    r"(?<![\w-])[\"']?(?:origin|referr?er|location|link|refresh|host|forwarded|destination"
    r"|[a-z][a-z0-9]*(?:-[a-z0-9]+)+)[\"']?\s*[:=](?:\"[^\"\n]*\"|'[^'\n]*'|[^)\]\n;]|;(?=\s*[\w*-]+\s*=))*",
    re.I,
)
# What may follow a URL or path as written: nothing, whitespace, or closing punctuation up to
# whitespace ("/a, /b", "(GET /a).", '"/a"'). Anything else right after it ("/a;jsessionid=1",
# "/items(1)", "/a,/b", "/a;?x") means the match was cut short at a delimiter inside it: its
# shorter path is not what the text names, so it binds nothing.
_ENDS_AS_WRITTEN = re.compile(r"[)\]}>,.;:!?'\"`]*(?:\s|$)")
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _url_binding(url):
    """(scheme, host, port, path) of an absolute HTTP(S) URL, or None.

    The query and fragment never take part: they vary between captures of one subject.
    Scheme and host compare case-insensitively and a default port equals its absence; the
    path compares exactly ("" is "/")."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if (
        scheme not in _DEFAULT_PORTS
        or not parts.hostname
        or parts.username
        or parts.password
        or port == 0
    ):
        return None
    return scheme, parts.hostname.lower(), port or _DEFAULT_PORTS[scheme], parts.path or "/"


def _target_bindings(target):
    """Every origin+path the free-text finding target names.

    Absolute URLs bind as written (query ignored). A bare path ("/api/b") binds only when
    the text names exactly one origin, and then only to that origin. A URL written as a
    header value is ignored, quoted or not, so a CORS probe's "Origin: https://other.example"
    never names another origin as the subject. A URL or path cut short by a delimiter inside
    it binds nothing, and an explicit port 0 is not a port."""
    if not isinstance(target, str):
        return frozenset()
    bindings, origins = set(), set()
    headers = [match.span() for match in _HEADER_VALUE.finditer(target)]
    urls = list(_URL_IN_TEXT.finditer(target))
    spans = [match.span() for match in urls]
    paths = [
        match for match in _PATH_IN_TEXT.finditer(target)
        if not any(start <= match.start() < end for start, end in spans)
    ]
    # A whitespace-delimited token holding a match that was cut short ("/items(1)/detail",
    # "https://h/a,/b") names one thing the text did not write out; no other match starting in
    # that token ("/detail", "/b") binds either.
    tokens = [token.span() for token in re.finditer(r"\S+", target)]
    tainted = {
        span
        for match in urls + paths
        if not _ENDS_AS_WRITTEN.match(target, match.end())
        for span in tokens
        if span[0] <= match.start() < span[1]
    }

    def excluded(match):
        return any(start <= match.start() < end for start, end in headers) or any(
            start <= match.start() < end for start, end in tainted
        )

    for match in urls:
        if excluded(match):
            continue
        bound = _url_binding(match.group().rstrip(".:!"))
        if bound is not None:
            bindings.add(bound)
            origins.add(bound[:3])
    if len(origins) == 1:
        (origin,) = origins
        for match in paths:
            if excluded(match):
                continue
            path = match.group().rstrip(".:!")
            if len(path) > 1:
                bindings.add((*origin, path))
    return frozenset(bindings)


def _bound(url, bindings):
    """Whether a captured URL has the same origin and path as one the target names."""
    bound = _url_binding(url)
    return bound is not None and bound in bindings


def _snapshot_conflicts(snap, traffic, run_id, worker, call):
    """Whether one snapshot of a reference disagrees with the captured transaction it names.

    Its field, quote, note and snapshot_id are citation metadata, not captured bytes."""
    captured = json.loads(traffic[worker, snap["transaction_id"]].data)
    witness = snap.get("masked_transaction") or {}
    return (
        snap.get("run_id") != run_id
        or snap.get("worker_run_id") != worker
        or snap["transaction_id"] != call
        or not isinstance(witness, dict)
        or any(witness.get(k) != captured.get(k) for k in ("request", "response", "execution"))
    )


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
            if isinstance(snap, dict) and _call_id(snap.get("call_id")):
                anchors.setdefault((row.worker_run_id, snap["call_id"]), []).append(
                    (row, snap.get("transaction_id"))
                )
    for private, row in projection.summaries:
        summary = json.loads(row.data)
        cited = [
            {ref["call_id"] for ref in finding["evidence"] if _call_id(ref["call_id"])}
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
            bindings = _target_bindings(target)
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
                if r.intent_id == intent and _bound(_request_url(raw[worker, r.id]), bindings)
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
                    if not isinstance(snap, dict) or not _call_id(snap.get("call_id")):
                        continue
                    key = (
                        copy.worker_run_id,
                        snap.get("intent_id"),
                        snap.get("finding_check"),
                        snap.get("finding_target"),
                        snap["call_id"],
                    )
                    # A snapshot whose subject fields are not plain strings names no reference.
                    if all(isinstance(part, str | None) for part in key):
                        snapshots.setdefault(key, []).append(snap)
            # Unknown archive omissions (including historical cutoff) remain global.
            # A known projection loss is relevant only to the same owner and target.
            # partial_traffic, partial_snapshot and partial_worker_summary are coverage reasons
            # in judge.py; a kind outside that vocabulary blocks every verdict there.
            reasons = ["partial_" + k for k in source.omitted_kinds]
            reasons += [
                _fault("partial_item_traffic")
                for transaction in same_target
                if (worker, transaction) not in traffic
            ]
            candidates = []
            # One call cited several times (different field, quote or note) is one reference:
            # the first citation admits it, the rest add nothing. Each citation stored its own
            # snapshot, so one reference may have several; every one must name the same
            # captured bytes.
            admitted = set()
            for ref in finding.get("evidence", []):
                call = ref.get("call_id") if isinstance(ref, dict) else None
                if not _call_id(call):
                    reasons.append(_fault("missing_anchor"))
                    continue
                if call in admitted:
                    continue
                admitted.add(call)
                matches = snapshots.get((worker, intent, check, target, call), [])
                if not matches or not all(
                    isinstance(snap.get("transaction_id"), str)
                    and (worker, snap["transaction_id"]) in traffic
                    for snap in matches
                ):
                    reasons.append(_fault("missing_anchor"))
                    continue
                if any(
                    _snapshot_conflicts(snap, traffic, source.run_id, worker, call)
                    for snap in matches
                ):
                    reasons.append(_fault("snapshot_mismatch"))
                    continue
                key = worker, call
                original, public_copy = raw[key], traffic[key]
                if not _bound(public_copy.traffic.url, bindings):
                    reasons.append(_fault("target_mismatch"))
                    continue
                activities = [
                    a
                    for a in summary.get("tool_activities", [])
                    if a.get("call_id") == call
                ]
                if len(activities) != 1 or activities[0].get("status") != "ok":
                    reasons.append(_fault("unaccepted_activity"))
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


# Recorded verbatim in every assessment document (additive key of judge-assessment-2).
SELECTION_POLICY = (
    "judge-selection-2: a packet with no admissible entry, a host-detected chain fault, a "
    "specialist check or evidence above the judge input limit is recorded without a request "
    "and never spends max_items; packets that "
    "reach the model are ordered round-robin across owner workers (each worker's n-th such "
    "finding in source order forms round n, ordered by item_id within a round), and the first "
    "max_items of that order are judged, in that order, under one wall-clock deadline"
)


def _round_robin(packets):
    """Indices of the model-reaching packets in judging order.

    Round n holds the n-th model-reaching packet of every owner worker, in source order;
    within a round, item_id decides and the source index breaks any remaining tie. One
    worker's many findings, or a late round's, therefore never take every slot ahead of
    the others' first findings."""
    seen, keyed = Counter(), []
    for index, packet in enumerate(packets):
        if not packet_reaches_model(packet):
            continue
        keyed.append((seen[packet.owner_worker_run_id], packet.item_id, index))
        seen[packet.owner_worker_run_id] += 1
    return [index for *_, index in sorted(keyed)]


def _selected(packets, max_items):
    """Packets that get an assessment, in source order.

    Every packet that cannot reach the model (no admissible entry, chain fault, specialist
    check, oversized evidence) is kept and spends nothing; of the others, the first max_items
    in round-robin order are kept."""
    packets = list(packets)
    judged = set(_round_robin(packets)[: max(max_items, 0)])
    return [
        packet
        for index, packet in enumerate(packets)
        if index in judged or not packet_reaches_model(packet)
    ]


def _capped(packets, selected):
    """Identity of every packet _selected left out, in source order."""
    kept = Counter(id(packet) for packet in selected)
    capped = []
    for packet in packets:
        if kept[id(packet)]:
            kept[id(packet)] -= 1
            continue
        capped.append(
            {
                "item_id": packet.item_id,
                "check": packet.check,
                "packet_digest": packet.packet_digest,
            }
        )
    return capped


def _limits_error(args):
    """Why a set of judge limits cannot be run, or None when they are coherent."""
    if (
        args.max_items <= 0
        or not 1 <= args.max_transactions_per_item <= MAX_HANDLES
        or not math.isfinite(args.timeout_s)
        or not math.isfinite(args.item_timeout_s)
        or args.item_timeout_s <= 0
        or args.timeout_s <= 0
    ):
        return "invalid judge limit"
    # The pass deadline must leave room for at least one whole item.
    if args.timeout_s < args.item_timeout_s:
        return "invalid judge limit: timeout_s is below item_timeout_s"
    return None


def _cell(value):
    """One inert table cell: no line break, fence, heading, pipe, HTML or credential survives."""
    text = sanitize_output_text("" if value is None else str(value))
    text = "".join(char if char.isprintable() else " " for char in " ".join(text.split()))
    text = " ".join(text.split())
    if len(text) > _CELL_LIMIT:
        text = text[: _CELL_LIMIT - 1] + "…"
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _CELL_MARKUP.sub(r"\\\1", text) or "—"


def _code_cell(value):
    """A host-chosen enumeration (verdict, confidence, reason code) as code; else inert text."""
    if isinstance(value, str) and _CELL_TOKEN.fullmatch(value):
        return f"`{value}`"
    return _cell(value)


def _verdict_summary(document):
    summary = document["summary"]
    verdicts = summary["verdicts"]
    budget = _budget_exceeded(summary)
    return (
        f"- **Judge 판정 요약:** FAIL {int(verdicts['FAIL'])}건 · "
        f"REVIEW {int(verdicts['REVIEW'])}건 · "
        f"PASS {int(verdicts['PASS'])}건 (적격 {int(summary['eligible_items'])}건 · "
        f"상한 제외 {int(summary['capped_items'])}건"
        + (f" · 시간 예산 초과 {budget}건" if budget else "")
        + ")"
    )


def _budget_exceeded(summary):
    """Assessments the wall-clock deadline left unjudged (0 for a document without counts)."""
    codes = summary.get("reason_codes")
    return int(codes.get("JUDGE_BUDGET_EXCEEDED", 0)) if isinstance(codes, dict) else 0


def _verdict_table(assessments):
    if not assessments:
        return "기록된 심사 결과 없음."

    def order(item):
        return (
            _VERDICT_ORDER.get(item.get("verdict"), len(_VERDICT_ORDER)),
            str(item.get("check", "")),
            str(item.get("item_id", "")),
        )

    lines = [
        "| 점검 항목 | 판정 | 신뢰도 | 사유 코드 | 항목 ID | 근거 요약 |",
        "|---|---|---|---|---|---|",
    ]
    lines.extend(
        f"| {_cell(item.get('check'))} | {_code_cell(item.get('verdict'))} "
        f"| {_code_cell(item.get('confidence'))} | {_code_cell(item.get('reason_code'))} "
        f"| {_cell(item.get('item_id'))} | {_cell(item.get('rationale'))} |"
        for item in sorted(assessments, key=order)
    )
    return "\n".join(lines)


def _markdown(document):
    # Every untrusted string either stays inside a JSON code block, where a JSON string
    # cannot introduce a new line beginning with a closing fence or a decision header,
    # or passes through _cell/_code_cell, which keep it on one escaped table-cell line.
    return (
        "# Detached judge assessment\n\n"
        + CAVEAT
        + "\n\n"
        + _verdict_summary(document)
        + "\n\n## 판정 결과 요약\n\n"
        + _verdict_table(document["assessments"])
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
    # judge_post_run calls this without main's argument parsing; the same limits apply.
    if (error := _limits_error(args)) is not None:
        raise ValueError(error)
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
    selected = _selected(packets, args.max_items)
    # Packets graded without a request go first (their outcome does not depend on time);
    # the model-reaching ones follow in round-robin order, so the deadline cuts that order.
    reaching = _round_robin(selected)
    order = [i for i, p in enumerate(selected) if not packet_reaches_model(p)] + reaching
    graded = {}
    with closing(build_model_client(config, capture_transport=True)) as client:
        end = time.monotonic() + args.timeout_s
        for index in order:
            packet = selected[index]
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
                    INPUT_TOO_LARGE,
                    NO_ADMISSIBLE_EVIDENCE,
                }
                # judge-policy-5 grades an undecidable packet without a request. Allowed only
                # when the host itself computed that, never from the reason code alone.
                or (
                    assessment.reason_code == "JUDGE_INCOMPLETE_EVIDENCE"
                    and not packet_reaches_model(packet)
                ),
            )
            graded[index] = asdict(replace(assessment, exchange_call_id=linked))
    # Recorded in source order, index for index with packet_manifests.
    assessments = [graded[index] for index in range(len(selected))]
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
        "selection_policy": SELECTION_POLICY,
        "packet_manifests": [asdict(p) for p in selected],
        "assessments": assessments,
        "capped_item_ids": _capped(packets, selected),
        "caveat": CAVEAT,
        "summary": {
            "eligible_items": len(packets),
            "capped_items": len(packets) - len(assessments),
            "verdicts": {k: counts[k] for k in ("PASS", "FAIL", "REVIEW")},
            "reason_codes": dict(sorted(Counter(a["reason_code"] for a in assessments).items())),
            # Logical calls linked to the exchange capture: one per packet that reached it.
            "model_calls": sum(a["exchange_call_id"] is not None for a in assessments),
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
    parser.add_argument("--timeout-s", type=float, default=900)
    parser.add_argument("--item-timeout-s", type=float, default=60)
    args = parser.parse_args(argv)
    if (error := _limits_error(args)) is not None:
        parser.error(error)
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
