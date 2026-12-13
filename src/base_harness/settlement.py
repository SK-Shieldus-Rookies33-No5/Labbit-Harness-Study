"""Offline settlement of declared CSV/summary deliverables. No worker or planner callbacks."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
import sqlite3
from collections.abc import Mapping, Sequence
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from functools import partial
from itertools import chain
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:  # `types` imports this module at runtime; annotations only here.
    from base_harness.types import ToolActivitySummary

VERSION = "csv-summary-v2"
REVIEWED_EVIDENCE_VERSION = "reviewed-evidence-v1"
XSS_EXECUTION_ARTIFACT = "xss_verified_execution"
XSS_EXECUTION_COLUMNS = ("worker_run_id", "verifier_call_id")
FILE_DOWNLOAD_VERIFICATION_ARTIFACT = "file_download_verified_chain"
FILE_DOWNLOAD_VERIFICATION_COLUMNS = ("worker_run_id", "verifier_call_id")
_XSS_VERIFIER_NAMES = frozenset({
    "xss_verify_reflected", "xss_verify_dom", "xss_verify_stored",
    "xss_verify_stored_generic", "xss_verify_admin_stored", "xss_api_spa_verify",
})
# API/SPA proof, in the exact order xss_api_spa_verify cites it and
# AgentLoop._verified_api_spa_execution attests it: the earlier SPA surface observation, then
# the baseline and probe JSON GETs. Its browser observation is the verifier call itself, which
# is never an evidence ID (BUG-24b).
_XSS_API_SPA_NAME = "xss_api_spa_verify"
_XSS_API_SPA_ROLES = (
    frozenset({"xss_spa_inspect"}),
    frozenset({"http_request", "http_send"}),
    frozenset({"http_request", "http_send"}),
)
# The one-call stored XSS host verifier (worker_profiles.XSS_STORED_FLOW_TOOL). The loop attests
# it as a host verifier (HostVerifierAttestation), not as a VerifiedXssExecution: its evidence
# is the captures that call produced itself, never earlier evidence IDs.
_XSS_STORED_FLOW_NAME = "xss_verify_stored_flow"
_FILE_DOWNLOAD_FLOW_NAME = "file_download_verify_flow"
_XSS_BROWSER_NAMES = frozenset({
    "xss_browser_probe", "xss_browser_observe", "xss_browser_observe_stored_generic",
    "xss_browser_observe_admin_stored",
})
_XSS_ADMIN_STORED_ROLES = (
    frozenset({"http_request"}),
    frozenset({"http_send", "xss_send_png_attachment"}),
    frozenset({"http_request"}),
    frozenset({"xss_browser_observe_admin_stored"}),
)
# Reflected form POST proof, in the exact order `xss_verify_reflected` (form_body) writes
# its evidence and `AgentLoop._verified_xss_execution` attests it: baseline POST, probe
# POST, baseline browser POST, probe browser POST.
_XSS_POST_BROWSER_NAME = "xss_browser_probe_post"
_XSS_POST_REFLECTED_ROLES = (
    frozenset({"http_send", "xss_send_marker_post"}),
    frozenset({"http_send", "xss_send_planned_post"}),
    frozenset({_XSS_POST_BROWSER_NAME}),
    frozenset({_XSS_POST_BROWSER_NAME}),
)


# Rejected before policy/network dispatch: no side effect, so a later OK call of the
# SAME tool proves the worker recovered from a typo. BLOCKED/TIMEOUT/SKIPPED/ERROR are
# never exempt (BLOCKED means missing authority, not a typo). Values of the
# `types.ToolStatus` StrEnum (`types` imports this module, so no runtime import back).
_TOOL_OK = "ok"
_PRE_DISPATCH = frozenset({"invalid_args", "unknown_tool"})


def blocking_tool_activities(
    activities: Sequence[ToolActivitySummary],
) -> tuple[ToolActivitySummary, ...]:
    """Activities that keep a worker from counting as a clean completion."""
    blocking = []
    for i, act in enumerate(activities):
        if act.status == _TOOL_OK:
            continue
        if act.status in _PRE_DISPATCH and any(
            later.tool_name == act.tool_name and later.status == _TOOL_OK
            for later in activities[i + 1:]
        ):
            continue
        blocking.append(act)
    return tuple(blocking)


def clean_tool_activities(activities: Sequence[ToolActivitySummary]) -> bool:
    """All OK, except pre-dispatch rejects recovered by a later OK call of the same tool."""
    for i, act in enumerate(activities):
        if act.status == _TOOL_OK:
            continue
        if act.status not in _PRE_DISPATCH:
            return False  # BLOCKED/TIMEOUT/SKIPPED/ERROR: never exempt
        if not any(
            later.tool_name == act.tool_name and later.status == _TOOL_OK
            for later in activities[i + 1:]
        ):
            return False
    return True


def canonical(value):
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def identity(value):
    return digest(canonical(value).encode())


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate summary field")
    return result


# --- Coverage ledger contract (stage 1a) -------------------------------------------------------
# One ledger CSV per check lists every unit the engine found in the declared scope. The receipt
# is valid only when every row is closed; nothing in this module computes a ledger, so a run that
# declares the rule settles incomplete until an engine supplies one.
COVERAGE_PRODUCER = "coverage_ledger"
COVERAGE_CRITERIA_UNSUPPORTED = (
    "coverage_ledger criteria cannot be declared in an experiment config"
)
COVERAGE_HTTP_UNSUPPORTED = (
    "coverage cannot be declared on a run start request; "
    "declare coverage_checks in an experiment config"
)
COVERAGE_ARTIFACTS = ("coverage_bola", "coverage_file_download", "coverage_sqli", "coverage_xss")
COVERAGE_COLUMNS = ("unit_id", "state", "reason", "worker_run_id", "verifier_call_id")
COVERAGE_SCOPE_METADATA_KEY = "coverage_scope"
COVERAGE_CLOSED_STATES = frozenset({"pass", "fail", "review", "out_of_scope"})
COVERAGE_OPEN_STATES = frozenset({"unassessed", "gap"})
# Reasons under which a `review` row counts as closed. Fixed in code, not configurable: a review
# the verifier never reached (permission denied, budget, worker stopped) is not a closed unit.
COVERAGE_REVIEW_REASONS = {
    "coverage_bola": frozenset({"verifier_review"}),
    "coverage_file_download": frozenset(),
    "coverage_sqli": frozenset(),
    "coverage_xss": frozenset(),
}
COVERAGE_COUNT_KEYS = ("pass", "fail", "review_verifier", "unassessed", "gaps", "out_of_scope")
# Scope grammar accepted so far. BOLA takes one exact value; SQLi has a structured grammar
# (`validate_coverage_scope`).
_COVERAGE_SCOPE_GRAMMAR = {"bola": {"methods": ["GET"]}}
SQLI_SCOPE_LIMITS = {
    "targets": 16, "parameters": 8, "units": 64, "scope_bytes": 4096, "path_bytes": 200,
}
_SQLI_PATH_SEGMENT_RE = re.compile(r"[A-Za-z0-9._~-]+")
_SQLI_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SQLI_PARAMETER_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def sqli_path_segments(path: str) -> tuple[str, ...]:
    """Segments of a declared SQLi target path; raises ValueError outside the path grammar."""
    if (
        type(path) is not str or not path.isascii() or not 1 <= len(path.encode()) <= 200
        or not path.startswith("/")
    ):
        raise ValueError("path must be ASCII, 1 to 200 bytes and start with '/'")
    segments = tuple(path[1:].split("/"))
    names = []
    for index, segment in enumerate(segments):
        match = _SQLI_PLACEHOLDER_RE.fullmatch(segment)
        if match is not None:
            names.append(match.group(1))
        elif segment == "" and index == len(segments) - 1:
            # A trailing '/' (or the root path) is kept as written, never normalised: the
            # empty last segment is compared byte for byte with the request path.
            continue
        elif segment in ("", ".", "..") or not _SQLI_PATH_SEGMENT_RE.fullmatch(segment):
            raise ValueError(
                "path segments must be non-empty, not '.' or '..', and use "
                "[A-Za-z0-9._~-] or {name}"
            )
    if len(set(names)) != len(names):
        raise ValueError("path must not repeat a placeholder name")
    return segments


def sqli_paths_overlap(left: tuple[str, ...], right: tuple[str, ...]) -> bool:
    """Two target templates overlap when some request path could match both."""
    def matches(a: str, b: str) -> bool:
        # A placeholder stands for one non-empty segment, so it never matches a trailing '/'.
        return a == b or (_SQLI_PLACEHOLDER_RE.fullmatch(a) is not None and b != "")

    return len(left) == len(right) and all(
        matches(a, b) or matches(b, a) for a, b in zip(left, right, strict=True)
    )


def normalize_coverage_scope(check: str, value):
    """The canonical (sorted) form of a declared scope value; other shapes pass through.

    SQLi targets are ordered by path and parameters by name. Duplicates are kept so that
    `validate_coverage_scope` can reject them instead of the sort silently dropping them."""
    if check != "sqli" or not isinstance(value, dict):
        return value
    targets = value.get("targets")
    if not isinstance(targets, list) or not all(isinstance(t, dict) for t in targets):
        return value
    try:
        fixed = []
        for target in targets:
            item = dict(target)
            if isinstance(item.get("parameters"), list):
                item["parameters"] = sorted(item["parameters"])
            fixed.append(item)
        return {**value, "targets": sorted(fixed, key=lambda t: t["path"])}
    except (KeyError, TypeError):
        return value


def _validate_sqli_scope(value) -> None:
    if not isinstance(value, dict) or set(value) != {"locations", "verifiers", "targets"}:
        raise ValueError(
            "scope for 'sqli' must have exactly the keys locations, verifiers and targets"
        )
    if value["locations"] != ["query"] or value["verifiers"] != ["sqli_verify"]:
        raise ValueError(
            "sqli scope requires locations [\"query\"] and verifiers [\"sqli_verify\"]"
        )
    targets = value["targets"]
    if not isinstance(targets, list) or not 1 <= len(targets) <= SQLI_SCOPE_LIMITS["targets"]:
        raise ValueError("sqli targets must be a list of 1 to 16 objects")
    units, templates, paths = 0, [], []
    for index, target in enumerate(targets):
        where = f"sqli targets[{index}]"
        if not isinstance(target, dict) or set(target) != {"method", "path", "parameters"}:
            raise ValueError(f"{where} must have exactly the keys method, path and parameters")
        if target["method"] != "GET" or type(target["method"]) is not str:
            raise ValueError(f"{where}.method must be \"GET\"")
        try:
            segments = sqli_path_segments(target["path"])
        except ValueError as exc:
            raise ValueError(f"{where}.path: {exc}") from None
        parameters = target["parameters"]
        if not isinstance(parameters, list) or not 1 <= len(parameters) <= 8:
            raise ValueError(f"{where}.parameters must be a list of 1 to 8 names")
        if any(type(name) is not str or not _SQLI_PARAMETER_RE.fullmatch(name)
               for name in parameters):
            raise ValueError(f"{where}.parameters names must match [A-Za-z0-9_.-]{{1,64}}")
        if len(set(parameters)) != len(parameters):
            raise ValueError(f"{where}.parameters must not repeat a name")
        if parameters != sorted(parameters):
            raise ValueError(f"{where}.parameters must be ordered by name")
        for other_index, other in enumerate(templates):
            if sqli_paths_overlap(segments, other):
                raise ValueError(
                    f"{where}.path overlaps sqli targets[{other_index}]; list one path once"
                )
        templates.append(segments)
        paths.append(target["path"])
        units += len(parameters)
    if paths != sorted(paths):
        raise ValueError("sqli targets must be ordered by path")
    if units > SQLI_SCOPE_LIMITS["units"]:
        raise ValueError("sqli scope may declare at most 64 parameter units")
    if len(canonical(value).encode()) > SQLI_SCOPE_LIMITS["scope_bytes"]:
        raise ValueError("sqli scope must be at most 4096 bytes in canonical form")


def validate_coverage_scope(check: str, value) -> None:
    """Raise ValueError unless `value` is an accepted pinned scope for `check`.

    BOLA accepts one exact value. SQLi accepts the structured grammar in canonical order only;
    callers normalise with `normalize_coverage_scope` before pinning."""
    if check != "sqli" and check not in _COVERAGE_SCOPE_GRAMMAR:
        raise ValueError(f"coverage check {check!r} is not supported yet")
    if check == "sqli":
        _validate_sqli_scope(value)
        return
    if canonical(value) != canonical(_COVERAGE_SCOPE_GRAMMAR[check]):
        raise ValueError(
            f"coverage scope for {check!r} must be exactly "
            f"{canonical(_COVERAGE_SCOPE_GRAMMAR[check])}"
        )


# A check may not be declared both as a coverage ledger and through its verifier producer.
_VERIFIER_PRODUCER_OF_CHECK = {
    "xss": "xss_verifier", "file_download": "file_download_verifier",
}
# Producers whose unverified rule blocks a correction to complete: a rule is verified when the
# settlement's own evaluation validated and selected its receipt (`unverified_guarded_rules`).
# The verifier producers were added by the user decision of 2026-12-03 (design Q3); `settle`
# reads only the coverage artifacts among them, so first settlements do not change.
_CORRECTION_GUARDED_PRODUCERS = frozenset({
    COVERAGE_PRODUCER, "xss_verifier", "file_download_verifier", "contract_ledger",
})
_COVERAGE_ATTEMPT_RE = re.compile(r"scope:[0-9a-f]{64}")
_COVERAGE_GAP_ID_RE = re.compile(r"gap_[a-z_]*[a-z](_[0-9a-f]{16})?")
_COVERAGE_REASON_RE = re.compile(r"[a-z_]*")
_COVERAGE_DETAIL_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,79}")


def coverage_check(artifact: str) -> str:
    """The check a coverage artifact settles: `coverage_bola` -> `bola`."""
    return artifact.removeprefix("coverage_")


def coverage_scope_attempt(scope_text: str) -> str:
    """Receipt attempt name binding a ledger to the canonical scope text it was computed for."""
    return "scope:" + digest(scope_text.encode())


def coverage_unit_id(check: str, key) -> str:
    """Public unit ID. The key (URLs, paths, parameters) is hashed and never written to the
    receipt: the public-output filter rewrites path and token shapes and would void the bytes."""
    return f"{check}_{identity(key)[:16]}"


# --- Contract ledger (contract_checks, Phase 1) --------------------------------------------------
# Two CSV receipts computed by the host evaluator (`contracts.py`) from persisted traffic and bound
# to the frozen catalog by digest. The catalog is never written to objective metadata (which the
# planner sees); the rules' single attempt `catalog:<sha256>` is the only binding. The catalog
# text itself is pinned in `contract_catalogs` at start, and `settle` (like the archive reader)
# recomputes both receipts from that catalog and the run's traffic rows up to the ledger's
# `traffic_hwm`: a closure that cannot be reproduced byte for byte is never accepted.
CONTRACT_PRODUCER = "contract_ledger"
CONTRACT_LEDGER_ARTIFACT = "contract_ledger"
CONTRACT_SAMPLES_ARTIFACT = "contract_samples"
CONTRACT_ARTIFACTS = (CONTRACT_LEDGER_ARTIFACT, CONTRACT_SAMPLES_ARTIFACT)
CONTRACT_INPUT_BASIS = "persisted_masked_v1"
CONTRACT_LEDGER_COLUMNS = (
    "item_id", "verdict", "reason", "closed", "eligible", "pairs", "violating", "excluded",
    "excluded_reasons", "altered_after_baseline", "traffic_hwm", "input_basis",
)
CONTRACT_SAMPLES_COLUMNS = (
    "item_id", "role", "worker_run_id", "transaction_id", "status", "record_sha256", "outcome",
    "exclusion", "input_basis",
)
CONTRACT_COUNT_KEYS = ("total", "pass", "fail", "review", "sampled", "untested", "closed")
CONTRACT_PLANNER_CLAIMS = ("binding", "advisory")
# Exclusions that remove an observation from the graded population without hiding a decision:
# an out-of-scope caller, a response outside the rule's listed statuses, a rejected boundary
# probe, or a baseline that no altered request matched.
CONTRACT_NONBLOCKING_EXCLUSIONS = frozenset({
    "caller_mismatch", "unlisted_status", "not_accepted", "unpaired_baseline",
})
# Exclusions where an in-scope attempt could not be graded or its owner/outcome is unknown: PASS
# is withheld (an observed violation still decides FAIL).
CONTRACT_BLOCKING_EXCLUSIONS = frozenset({
    "body_unreadable", "body_truncated", "body_not_json", "body_replacement_char",
    "response_not_object", "request_not_wire_exact", "request_body_unreadable",
    "caller_has_context", "header_masked", "response_unclassified", "source_not_tool",
    "url_masked", "response_incomplete", "unpaired_altered", "cross_worker",
})
CONTRACT_EXCLUSIONS = CONTRACT_NONBLOCKING_EXCLUSIONS | CONTRACT_BLOCKING_EXCLUSIONS
# Closed reason vocabulary per verdict ([a-z_]+ only; never a URL, path or title).
CONTRACT_REASONS_BY_VERDICT = {
    "PASS": frozenset({"all_samples_pass", "altered_request_not_accepted"}),
    "FAIL": frozenset({"violating_sample", "altered_request_accepted"}),
    "REVIEW": frozenset({
        "no_sample", "no_baseline", "no_altered_request", "no_pair", "unmatched_response",
        "manual_review", "non_http_item", "observed_sequence", *CONTRACT_BLOCKING_EXCLUSIONS,
    }),
}
CONTRACT_OUTCOMES = frozenset({"pass", "fail", "unmatched", "manual"})
# The samples receipt is kept well below the 1 MiB intake limit even at the item maximum.
CONTRACT_SAMPLES_MAX_BYTES = 900_000
CONTRACT_CRITERIA_UNSUPPORTED = (
    "contract_ledger criteria cannot be declared directly; declare contract_checks"
)
CONTRACT_HTTP_UNSUPPORTED = (
    "contract checks cannot be declared on a run start request; "
    "declare contract_checks in an experiment config"
)
CONTRACT_CATALOG_TABLE = (
    "CREATE TABLE IF NOT EXISTS main.contract_catalogs("
    "run TEXT PRIMARY KEY, sha256 TEXT NOT NULL, catalog TEXT NOT NULL)"
)
# The DDL text SQLite keeps for that table (public-archive table check).
CONTRACT_CATALOG_SQL = (
    "CREATE TABLE contract_catalogs("
    "run TEXT PRIMARY KEY, sha256 TEXT NOT NULL, catalog TEXT NOT NULL)"
)
# The run's traffic high-water mark at the moment each contract receipt was received.
CONTRACT_SNAPSHOT_TABLE = (
    "CREATE TABLE IF NOT EXISTS main.contract_snapshots("
    "run TEXT NOT NULL, seq INTEGER NOT NULL, traffic_hwm INTEGER NOT NULL, "
    "PRIMARY KEY(run,seq))"
)
CONTRACT_SNAPSHOT_SQL = (
    "CREATE TABLE contract_snapshots("
    "run TEXT NOT NULL, seq INTEGER NOT NULL, traffic_hwm INTEGER NOT NULL, "
    "PRIMARY KEY(run,seq))"
)
_CONTRACT_ATTEMPT_RE = re.compile(r"catalog:[0-9a-f]{64}")
_CONTRACT_ITEM_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_CONTRACT_OWNER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_CONTRACT_ROLES = frozenset({"sample", "baseline", "altered", "excluded"})
_CONTRACT_COUNT_RE = re.compile(r"0|[1-9][0-9]{0,8}")
_CONTRACT_HWM_RE = re.compile(r"0|[1-9][0-9]{0,17}")


def contract_catalog_attempt(catalog_sha256: str) -> str:
    """Receipt attempt name binding both contract receipts to one frozen catalog."""
    return "catalog:" + catalog_sha256


def contract_rules(catalog_sha256: str) -> tuple[Rule, Rule]:
    attempt = contract_catalog_attempt(catalog_sha256)
    return (
        Rule(
            artifact=CONTRACT_LEDGER_ARTIFACT, kind="csv", required=True, allow_empty=False,
            columns=CONTRACT_LEDGER_COLUMNS, producer=CONTRACT_PRODUCER, attempts=(attempt,),
        ),
        Rule(
            artifact=CONTRACT_SAMPLES_ARTIFACT, kind="csv", required=True, allow_empty=True,
            columns=CONTRACT_SAMPLES_COLUMNS, producer=CONTRACT_PRODUCER, attempts=(attempt,),
        ),
    )


def check_contract_declaration(criteria) -> None:
    """Both contract receipts or neither, bound to the same catalog digest."""
    rules = [r for r in criteria.rules if r.producer == CONTRACT_PRODUCER]
    if not rules:
        return
    if sorted(r.artifact for r in rules) != sorted(CONTRACT_ARTIFACTS):
        raise ValueError("contract_ledger criteria need both contract receipts")
    if len({r.attempts for r in rules}) != 1:
        raise ValueError("contract receipts must name the same catalog hash")


def _contract_excluded(text: str) -> dict[str, int] | None:
    if text == "":
        return {}
    out: dict[str, int] = {}
    for part in text.split(" "):
        name, _, count = part.partition(":")
        if name not in CONTRACT_EXCLUSIONS or not _CONTRACT_COUNT_RE.fullmatch(count):
            return None
        if out and name <= max(out):
            return None  # sorted and unique
        out[name] = int(count)
    return out


def contract_ledger_status(rule, rows) -> str:
    """`malformed`, `open` or `closed` for the data rows of one contract receipt.

    Structural intake check only; `contract_facts` decides whether the receipts are the
    reproducible result of the frozen catalog. A samples receipt is never open."""
    if rule.artifact == CONTRACT_SAMPLES_ARTIFACT:
        seen = set()
        for row in rows:
            if len(row) != len(CONTRACT_SAMPLES_COLUMNS):
                return "malformed"
            item, role, worker, transaction, status, record, outcome, exclusion, basis = row
            key = (item, role, worker, transaction)
            if (
                key in seen or not _CONTRACT_ITEM_RE.fullmatch(item)
                or role not in _CONTRACT_ROLES
                or not _CONTRACT_OWNER_RE.fullmatch(worker)
                or not _CONTRACT_OWNER_RE.fullmatch(transaction)
                or not (status == "" or re.fullmatch(r"[1-5][0-9][0-9]", status))
                or not re.fullmatch(r"[0-9a-f]{64}", record)
                or (exclusion != "" and exclusion not in CONTRACT_EXCLUSIONS)
                or (role == "excluded") != (exclusion != "")
                or (role in ("sample", "altered")) != (outcome in CONTRACT_OUTCOMES)
                or (role not in ("sample", "altered") and outcome != "")
                or basis != CONTRACT_INPUT_BASIS
            ):
                return "malformed"
            seen.add(key)
        return "closed"
    seen, is_open, marks = set(), False, set()
    for row in rows:
        if len(row) != len(CONTRACT_LEDGER_COLUMNS):
            return "malformed"
        (item, verdict, reason, closed, eligible, pairs, violating, excluded, reasons, chrono,
         hwm, basis) = row
        if (
            item in seen or not _CONTRACT_ITEM_RE.fullmatch(item)
            or verdict not in CONTRACT_REASONS_BY_VERDICT
            or reason not in CONTRACT_REASONS_BY_VERDICT[verdict]
            or closed not in ("0", "1")
            or not all(
                _CONTRACT_COUNT_RE.fullmatch(v) for v in (eligible, pairs, violating, excluded)
            )
            or chrono not in ("", "0", "1", "u")
            or not _CONTRACT_HWM_RE.fullmatch(hwm)
            or basis != CONTRACT_INPUT_BASIS
        ):
            return "malformed"
        names = _contract_excluded(reasons)
        if (
            names is None or sum(names.values()) != int(excluded)
            or (verdict == "FAIL") != (int(violating) > 0)
            or int(violating) > int(eligible)
            or (verdict == "PASS" and (
                not int(eligible) or set(names) & CONTRACT_BLOCKING_EXCLUSIONS
            ))
        ):
            return "malformed"
        seen.add(item)
        marks.add(hwm)
        is_open = is_open or closed == "0"
    if not seen or len(marks) != 1:
        return "malformed"
    return "open" if is_open else "closed"


def _contract_counts(counts) -> dict:
    """Validate the evaluator's summary into the fixed public shape; `{}` when none."""
    if counts is None:
        return {}
    if not isinstance(counts, Mapping) or set(counts) != set(CONTRACT_COUNT_KEYS):
        raise ValueError("contract_counts need exactly the fixed count keys")
    if any(type(counts[key]) is not int or counts[key] < 0 for key in CONTRACT_COUNT_KEYS):
        raise ValueError("contract counts must be nonnegative integers")
    return {key: counts[key] for key in CONTRACT_COUNT_KEYS}


def _has_table(db, name: str) -> bool:
    return db.execute(
        "SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def contract_traffic_high_water(db, run: str) -> int:
    """Highest traffic sequence number of the run (0 without traffic)."""
    if not _has_table(db, "traffic_entries"):
        return 0
    (value,) = db.execute(
        "SELECT coalesce(max(seq),0) FROM main.traffic_entries WHERE run_id=?", (run,)
    ).fetchone()
    return int(value)


def contract_traffic_rows(db, run: str, high_water: int) -> list[dict]:
    """The run's durable traffic rows up to a pinned high-water mark, in sequence order.

    The single reader of contract input: the in-run evaluation, `settle`, the archive reader and
    the offline CLI all grade exactly these rows."""
    if not _has_table(db, "traffic_entries"):
        return []
    rows = db.execute(
        "SELECT seq,run_id,intent_id,worker_run_id,transaction_id,source,record_json "
        "FROM main.traffic_entries WHERE run_id=? AND seq<=? ORDER BY seq",
        (run, high_water),
    ).fetchall()
    return [
        {
            "seq": seq, "run_id": run_id, "intent_id": intent, "worker_run_id": worker,
            "transaction_id": transaction, "source": source, "record": json.loads(record),
        }
        for seq, run_id, intent, worker, transaction, source, record in rows
    ]


def contract_facts(db, run: str, cutoff: int, criteria) -> dict | None:
    """Public verification uses only the persisted receipts."""
    return _contract_facts(db, run, cutoff, criteria, proposed=())


def _contract_facts(db, run: str, cutoff: int, criteria, *, proposed) -> dict | None:
    """Reconstruct a contract run's closure from host evidence at the settlement cutoff.

    Reads the pinned catalog, the single receipt of each contract artifact at or before
    `cutoff`, and the run's traffic up to the ledger's `traffic_hwm`, re-runs the evaluator and
    requires both receipts to be reproduced byte for byte. `None` for runs without contract
    rules. With `ok` False only the unverified-receipt markers are open and there are no counts."""
    rules = [r for r in criteria.rules if r.producer == CONTRACT_PRODUCER]
    if not rules:
        return None
    facts = {
        "ok": False, "problem": "", "planner_claim": None, "counts": {},
        "unfinished": tuple(f"contract:{a}:unverified" for a in CONTRACT_ARTIFACTS),
    }
    if len({r.attempts for r in rules}) != 1 or len(rules[0].attempts) != 1:
        facts["problem"] = "criteria"
        return facts
    (attempt,) = rules[0].attempts
    sha = attempt.removeprefix("catalog:")
    from base_harness.contracts import ContractCatalogError, load_catalog_text, replay_receipts

    row = db.execute(
        "SELECT sha256,catalog FROM main.contract_catalogs WHERE run=?", (run,)
    ).fetchone() if _has_table(db, "contract_catalogs") else None
    if row is None or row[0] != sha or digest(str(row[1]).encode()) != sha:
        facts["problem"] = "catalog_missing"
        return facts
    try:
        catalog = load_catalog_text(row[1])
    except ContractCatalogError:
        catalog = None
    if catalog is None or catalog.sha256 != sha:
        facts["problem"] = "catalog_invalid"
        return facts
    facts["planner_claim"] = catalog.planner_claim
    if not _has_table(db, "contract_snapshots"):
        facts["problem"] = "snapshot_missing"
        return facts
    data, seqs = {}, {}
    for artifact in CONTRACT_ARTIFACTS:
        # A receipt counts only as settlement would select it: this run's own completed
        # submission at or before the cutoff whose bytes hash to the digest it claims.
        existing = db.execute(
            "SELECT seq,origin,claimed,completed,data FROM main.receipts "
            "WHERE run=? AND seq<=? AND artifact=? AND attempt=?",
            (run, cutoff, artifact, attempt),
        )
        preview = (
            (seq, origin, claimed, completed, blob)
            for seq, name, origin, owner, key, claimed, completed, blob in proposed
            if name == artifact and key == attempt and owner == run and seq <= cutoff
        )
        valid = [
            (seq, bytes(blob)) for seq, origin, claimed, completed, blob in chain(existing, preview)
            if origin == run and completed == 1 and isinstance(blob, bytes) and blob
            and type(claimed) is str and digest(blob) == claimed
        ]
        blobs = {blob for _, blob in valid}
        if len(blobs) != 1:
            facts["problem"] = "receipt_missing" if not blobs else "receipt_conflict"
            return facts
        data[artifact] = blobs.pop()
        seqs[artifact] = sorted(seq for seq, _ in valid)
    try:
        ledger = list(csv.reader(
            io.StringIO(data[CONTRACT_LEDGER_ARTIFACT].decode(), newline=""), strict=True,
        ))
        index = CONTRACT_LEDGER_COLUMNS.index("traffic_hwm")
        (mark,) = {r[index] for r in ledger[1:] if len(r) == len(CONTRACT_LEDGER_COLUMNS)}
        if not _CONTRACT_HWM_RE.fullmatch(mark):
            raise ValueError("traffic_hwm")
        high_water = int(mark)
    except (ValueError, csv.Error, UnicodeDecodeError):
        facts["problem"] = "receipt_invalid"
        return facts
    if high_water > contract_traffic_high_water(db, run):
        facts["problem"] = "traffic_missing"
        return facts
    # The traffic mark each receipt was received at (pinned by `receive`): the ledger's mark
    # must be the whole snapshot that existed then, not an earlier, more favorable prefix.
    # Traffic appended after the receipts is outside the mark and never changes the replay.
    pinned = dict(db.execute(
        "SELECT seq,traffic_hwm FROM main.contract_snapshots WHERE run=?", (run,)
    ).fetchall())
    if proposed:
        mark = contract_traffic_high_water(db, run)
        pinned.update((row[0], mark) for row in proposed)
    for artifact in CONTRACT_ARTIFACTS:
        # Only receipts whose own pinned mark is the ledger's mark support the closure; an
        # identical retry received after more traffic (a later mark) is not that snapshot.
        seqs[artifact] = [seq for seq in seqs[artifact] if pinned.get(seq) == high_water]
        if not seqs[artifact]:
            facts["problem"] = "snapshot_mismatch"
            return facts
    try:
        evaluation, expected = replay_receipts(
            catalog, contract_traffic_rows(db, run, high_water), run_id=run,
            high_water=high_water,
        )
    except (ValueError, RecursionError):
        facts["problem"] = "replay_failed"
        return facts
    if expected != data:
        facts["problem"] = "receipts_not_reproducible"
        return facts
    facts.update(
        ok=True, counts=_contract_counts(evaluation.summary()),
        unfinished=tuple(evaluation.unfinished()),
        receipts={a: (digest(data[a]), tuple(seqs[a])) for a in CONTRACT_ARTIFACTS},
    )
    return facts


def check_coverage_declaration(criteria, metadata) -> None:
    """Bind coverage_ledger rules to the scope pinned in the objective metadata."""
    ledger = [r for r in criteria.rules if r.producer == COVERAGE_PRODUCER]
    if not ledger:
        # Both directions: a pinned scope without a ledger rule would publish a scope that
        # nothing settles.
        if COVERAGE_SCOPE_METADATA_KEY in metadata:
            raise ValueError("coverage_scope metadata requires a coverage_ledger criterion")
        return
    text = metadata.get(COVERAGE_SCOPE_METADATA_KEY)
    if not isinstance(text, str):
        raise ValueError("coverage_ledger criteria require coverage_scope metadata")
    try:
        scope = json.loads(text, object_pairs_hook=_unique_fields)
        if not isinstance(scope, dict) or not scope or canonical(scope) != text:
            raise ValueError
    except (ValueError, RecursionError):
        raise ValueError("coverage_scope must be a nonempty canonical JSON object") from None
    for check, value in scope.items():
        validate_coverage_scope(check, value)
    attempt = coverage_scope_attempt(text)
    if any(r.attempts != (attempt,) for r in ledger):
        raise ValueError("coverage_ledger attempts must name the coverage_scope hash")
    if {f"coverage_{check}" for check in scope} != {r.artifact for r in ledger}:
        raise ValueError(
            "coverage_scope checks and coverage_ledger artifacts must match one to one"
        )
    if metadata.get("goal_kind") == "xss_execution":
        raise ValueError("coverage_ledger criteria cannot join an xss_execution goal")
    producers = {r.producer for r in criteria.rules}
    if any(_VERIFIER_PRODUCER_OF_CHECK.get(check) in producers for check in scope):
        raise ValueError("a check cannot be both a coverage ledger and a verifier criterion")


def coverage_ledger_status(rule, rows) -> str:
    """`malformed`, `open` or `closed` for the data rows of one coverage ledger CSV."""
    check = coverage_check(rule.artifact)
    unit_re = re.compile(re.escape(check) + r"_[0-9a-f]{16}")
    review_reasons = COVERAGE_REVIEW_REASONS[rule.artifact]
    seen, is_open = set(), False
    for row in rows:
        if len(row) != len(COVERAGE_COLUMNS):
            return "malformed"
        unit, state, reason, worker, call = row
        if unit in seen or state not in COVERAGE_CLOSED_STATES | COVERAGE_OPEN_STATES:
            return "malformed"
        seen.add(unit)
        if not (_COVERAGE_GAP_ID_RE if state == "gap" else unit_re).fullmatch(unit):
            return "malformed"
        if not _COVERAGE_REASON_RE.fullmatch(reason):
            return "malformed"
        if state == "review" and reason not in review_reasons:
            return "malformed"
        if state in ("pass", "fail", "review") and not (worker.strip() and call.strip()):
            return "malformed"
        is_open = is_open or state in COVERAGE_OPEN_STATES
    if rule.artifact == "coverage_sqli" and not _sqli_ledger_shape_ok(rows):
        return "malformed"
    return "open" if is_open else "closed"


# The only gap an SQLi ledger can hold, and only as the sole row of an unbound-origin ledger.
SQLI_GAP_ORIGIN_UNBOUND = "gap_sqli_origin_unbound"
_SQLI_ROW_REASONS = {
    "pass": frozenset({""}),
    "fail": frozenset({""}),
    "unassessed": frozenset({
        "not_attempted", "verifier_unattested", "evidence_unqualified", "contradicting_review",
    }),
    "out_of_scope": frozenset({"location_out_of_scope"}),
}


def _sqli_ledger_shape_ok(rows) -> bool:
    """The two shapes a coverage_sqli receipt can have (design 4.2).

    Bound scope: at least one declared query unit (`pass`, `fail` or `unassessed`), each
    state with its own reasons, path placeholders as `out_of_scope`, no gap. Unbound scope:
    exactly the one `gap_sqli_origin_unbound` row. A header-only or placeholder-only ledger
    has no assessed query unit and is neither, so it can never close the rule."""
    rows = [tuple(row) for row in rows]
    if any(row[1] == "gap" for row in rows):
        return rows == [(SQLI_GAP_ORIGIN_UNBOUND, "gap", "origin_unbound", "", "")]
    if any(row[2] not in _SQLI_ROW_REASONS[row[1]] for row in rows):
        return False
    return any(row[1] in ("pass", "fail", "unassessed") for row in rows)


def unverified_guarded_rules(frozen_criteria: str, settlement: Mapping) -> list[str]:
    """Guarded rules of the pinned criteria that the given settlement body did not verify."""
    validations = settlement.get("validations") or {}
    selected = settlement.get("selected") or {}
    return [
        rule.artifact
        for rule in Criteria.parse(json.loads(frozen_criteria)).rules
        if rule.producer in _CORRECTION_GUARDED_PRODUCERS
        and (
            validations.get(rule.artifact) not in ("valid", "valid_empty")
            or rule.artifact not in selected
        )
    ]


def _coverage_counts(counts, ledger) -> dict:
    """Validate engine-supplied per-check counts into the fixed public shape."""
    checks = {coverage_check(rule.artifact) for rule in ledger}
    if not isinstance(counts, Mapping) or not set(counts) <= checks:
        raise ValueError("coverage_counts must map declared coverage checks to counts")
    public = {}
    for check, value in counts.items():
        if not isinstance(value, Mapping) or set(value) - {"details"} != set(COVERAGE_COUNT_KEYS):
            raise ValueError("coverage counts need exactly the fixed count keys")
        if any(type(value[key]) is not int or value[key] < 0 for key in COVERAGE_COUNT_KEYS):
            raise ValueError("coverage counts must be nonnegative integers")
        details = value.get("details", ())
        if not isinstance(details, (list, tuple)) or any(
            not isinstance(pair, (list, tuple))
            or len(pair) != 2
            or not isinstance(pair[0], str)
            or not _COVERAGE_DETAIL_NAME_RE.fullmatch(pair[0])
            or type(pair[1]) is not int
            or pair[1] < 0
            for pair in details
        ):
            raise ValueError("coverage count details must be [name, count] pairs")
        public[check] = {
            **{key: value[key] for key in COVERAGE_COUNT_KEYS},
            # Names stay array values: the public-output filter blanks values under object keys
            # that look sensitive, and a reason or evaluation code may look like one.
            "details": [[name, count] for name, count in details],
        }
    return public


@dataclass(frozen=True)
class Rule:
    artifact: str
    kind: str
    required: bool = True
    allow_empty: bool = False
    columns: tuple[str, ...] = ()
    source: str = ""
    attempts: tuple[str, ...] = ()
    producer: str = "receipt"

    def __post_init__(self):
        if not isinstance(self.artifact, str) or not re.fullmatch(
            r"[A-Za-z0-9_.-]{1,80}", self.artifact
        ):
            raise ValueError("invalid artifact id")
        if type(self.required) is not bool or type(self.allow_empty) is not bool:
            raise ValueError("required and allow_empty must be booleans")
        if not isinstance(self.columns, (list, tuple)) or not all(
            isinstance(c, str) and c for c in self.columns
        ):
            raise ValueError("invalid CSV columns")
        object.__setattr__(self, "columns", tuple(self.columns))
        if not isinstance(self.attempts, (tuple, list)) or not all(
            isinstance(a, str) and a.strip() for a in self.attempts
        ):
            raise ValueError("attempts must be an array of nonblank identifiers")
        object.__setattr__(self, "attempts", tuple(sorted(set(self.attempts))))
        if self.producer not in (
            "receipt", "worker_output", "evidence_inventory", "xss_verifier",
            "file_download_verifier", COVERAGE_PRODUCER, "contract_ledger",
        ):
            raise ValueError("unknown public artifact producer")
        if self.producer == "worker_output" and not self.attempts:
            raise ValueError("worker_output requires declared attempts")
        if self.producer == "evidence_inventory" and (
            self.kind != "csv" or self.columns != ("snapshot_id",) or self.allow_empty
        ):
            raise ValueError("evidence_inventory requires nonempty snapshot_id CSV")
        if self.producer == "xss_verifier" and (
            self.artifact != XSS_EXECUTION_ARTIFACT
            or self.kind != "csv"
            or self.columns != XSS_EXECUTION_COLUMNS
            or self.allow_empty
            or not self.required
            or self.attempts
        ):
            raise ValueError("xss_verifier requires a required nonempty verifier CSV")
        if self.producer == "file_download_verifier" and (
            self.artifact != FILE_DOWNLOAD_VERIFICATION_ARTIFACT
            or self.kind != "csv"
            or self.columns != FILE_DOWNLOAD_VERIFICATION_COLUMNS
            or self.allow_empty
            or not self.required
            or self.attempts
        ):
            raise ValueError("file_download_verifier requires a required nonempty verifier CSV")
        if self.producer == COVERAGE_PRODUCER and (
            self.artifact not in COVERAGE_ARTIFACTS
            or self.kind != "csv"
            or self.columns != COVERAGE_COLUMNS
            or not self.allow_empty
            or not self.required
            or self.source != ""
            or len(self.attempts) != 1
            or not _COVERAGE_ATTEMPT_RE.fullmatch(self.attempts[0])
        ):
            raise ValueError(
                "coverage_ledger requires a required coverage CSV bound to one scope hash"
            )
        if self.producer == "contract_ledger" and (
            self.artifact not in ("contract_ledger", "contract_samples")
            or self.kind != "csv"
            or self.columns != (
                CONTRACT_LEDGER_COLUMNS if self.artifact == "contract_ledger"
                else CONTRACT_SAMPLES_COLUMNS
            )
            or self.allow_empty != (self.artifact == "contract_samples")
            or not self.required
            or self.source != ""
            or len(self.attempts) != 1
            or not _CONTRACT_ATTEMPT_RE.fullmatch(self.attempts[0])
        ):
            raise ValueError("contract_ledger requires the two contract CSVs bound to one catalog")
        if (
            self.kind == "csv"
            and self.columns
            and self.source == ""
            and len(set(self.columns)) == len(self.columns)
        ):
            return
        if (
            self.kind == "summary"
            and isinstance(self.source, str)
            and self.source
            and not self.columns
        ):
            return
        raise ValueError("CSV needs distinct columns; a JSON summary needs a CSV source")


@dataclass(frozen=True)
class Criteria:
    rules: tuple[Rule, ...] = ()
    selection: str = "unique"

    def __post_init__(self):
        if not isinstance(self.rules, (tuple, list)):
            raise ValueError("rules must be an array")
        try:
            rules = tuple(r if isinstance(r, Rule) else Rule(**r) for r in self.rules)
        except TypeError as exc:
            raise ValueError("invalid artifact rule") from exc
        object.__setattr__(self, "rules", tuple(sorted(rules, key=lambda r: r.artifact)))
        by_id = {r.artifact: r for r in rules}
        if len(by_id) != len(rules) or self.selection not in ("unique", "lowest_hash"):
            raise ValueError("duplicate artifact or unknown selection")
        for r in rules:
            if r.kind == "summary":
                parent = by_id.get(r.source)
                if not parent or parent.kind != "csv" or (r.required and not parent.required):
                    raise ValueError(
                        "summary requires a declared CSV source of compatible priority"
                    )

    @classmethod
    def parse(cls, value):
        if isinstance(value, cls):
            return value
        try:
            return cls(**value)
        except TypeError as exc:
            raise ValueError("invalid settlement criteria") from exc


def evaluate(criteria, receipts):
    """Select coherent CSV/summary sets; optional receipts never break a required set."""
    by_id = {r.artifact: r for r in criteria.rules}
    candidates = {key: {} for key in by_id}
    checks = []
    for seq, artifact, origin, run, attempt, claimed, completed, data in receipts:
        check = dict(
            seq=seq,
            artifact=artifact,
            attempt=attempt,
            origin=origin,
            performed=bool(completed),
            sha256=claimed,
            validation="invalid",
        )
        checks.append(check)
        rule = by_id.get(artifact)
        if (
            not rule
            or origin != run
            or not attempt.strip()
            or (rule.attempts and attempt not in rule.attempts)
            or not completed
            or digest(data) != claimed
        ):
            continue
        try:
            if rule.kind == "csv":
                reader = csv.reader(io.StringIO(data.decode(), newline=""), strict=True)
                if tuple(next(reader, ())) != rule.columns:
                    continue
                count = 0
                ledger_rows = []
                for count, row in enumerate((r for r in reader if r), start=1):
                    if len(row) != len(rule.columns):
                        raise ValueError(f"wrong width in data row {count}")
                    ledger_rows.append(row)
                if (
                    rule.producer == COVERAGE_PRODUCER
                    and coverage_ledger_status(rule, ledger_rows) != "closed"
                ):
                    continue  # an open or malformed ledger never verifies the rule
                if (
                    rule.producer == CONTRACT_PRODUCER
                    and contract_ledger_status(rule, ledger_rows) != "closed"
                ):
                    continue  # an open or malformed contract ledger never verifies the rule
                source = ""
            else:
                obj = json.loads(data.decode(), object_pairs_hook=_unique_fields)
                if not isinstance(obj, dict) or set(obj) != {"source_sha256", "rows"}:
                    continue
                source, count = obj["source_sha256"], obj["rows"]
                if not isinstance(source, str) or not re.fullmatch("[0-9a-f]{64}", source):
                    continue
                if type(count) is not int or count < 0:
                    continue
            if not count and not rule.allow_empty:
                continue
        except (ValueError, csv.Error, RecursionError):
            continue
        check["validation"] = "valid" if count else "valid_empty"
        candidates[artifact][claimed] = (source, count)

    for r in criteria.rules:
        if r.kind != "summary":
            continue
        for h, (src, count) in list(candidates[r.artifact].items()):
            parent = candidates[r.source].get(src)
            if parent is not None and count != parent[1]:
                del candidates[r.artifact][h]
                for c in checks:
                    if c["artifact"] == r.artifact and c["sha256"] == h:
                        c["validation"] = "invalid"

    validations = {}
    for key, values in candidates.items():
        validations[key] = (
            ("valid" if any(n for _, n in values.values()) else "valid_empty")
            if values
            else ("invalid" if any(c["artifact"] == key for c in checks) else "missing")
        )
    selected = {}
    required = [r for r in criteria.rules if r.required]
    reason = (
        "" if required else ("no_required_artifacts" if criteria.rules else "criteria_unspecified")
    )
    if any(not candidates[r.artifact] for r in required):
        reason = "required_evidence_unverified"
    for root in (r for r in criteria.rules if r.kind == "csv"):
        children = [r for r in criteria.rules if r.source == root.artifact]
        options = []
        for h in sorted(candidates[root.artifact]):
            matches = {
                # Summaries with the same parsed source + row count are equivalent.
                r.artifact: sorted(k for k, (src, _) in candidates[r.artifact].items() if src == h)[
                    :1
                ]
                for r in children
            }
            if all(matches[r.artifact] for r in children if r.required):
                options.append((h, matches))
        if not options:
            if root.required and not reason:
                reason = "inconsistent_set"
            continue
        h, matches = options[0]
        if criteria.selection == "unique" and len(options) > 1:
            if root.required and not reason:
                reason = "conflicting_results"
            continue
        selected[root.artifact] = h
        for r in children:
            hashes = matches[r.artifact]
            if len(hashes) == 1 or (hashes and criteria.selection == "lowest_hash"):
                selected[r.artifact] = hashes[0]
            elif hashes and r.required and not reason:
                reason = "conflicting_results"
    for artifact, h in selected.items():
        validations[artifact] = "valid" if candidates[artifact][h][1] else "valid_empty"
    return dict(
        reason=reason or "verified",
        assessment="incomplete" if reason else "complete",
        validations=validations,
        selected=selected,
        receipts=checks,
    )


_RUNS_COLUMNS = (
    "run TEXT PRIMARY KEY, criteria TEXT NOT NULL, criteria_hash TEXT\n NOT NULL, "
    "version TEXT NOT NULL, cutoff INTEGER, current TEXT"
)
SETTLEMENT_SCHEMA_STATEMENTS = (
    f"CREATE TABLE IF NOT EXISTS main.runs({_RUNS_COLUMNS})",
    "CREATE TABLE IF NOT EXISTS main.receipts("
    """seq INTEGER NOT NULL, run TEXT NOT NULL, artifact TEXT,
 origin TEXT, attempt TEXT, claimed TEXT, completed INTEGER, data BLOB, disposition TEXT,
 PRIMARY KEY(run,seq))""",
    "CREATE TABLE IF NOT EXISTS main.decisions("
    """id TEXT PRIMARY KEY, run TEXT NOT NULL, parent TEXT NOT NULL,
 body TEXT NOT NULL, UNIQUE(run,parent))""",
    "CREATE TABLE IF NOT EXISTS main.alerts(run TEXT, decision TEXT, detail TEXT)",
)
REVIEWED_RUNS_SCHEMA = (
    f"CREATE TABLE main.runs({_RUNS_COLUMNS}, source_terminal_facts TEXT NOT NULL, "
    "evaluation_status TEXT, evaluation_phases TEXT NOT NULL)"
)


class IntegrityError(ValueError):
    pass


def verified_xss_rows(run, workers, snapshots):
    """Select only same-worker deterministic verifier proof, never model prose."""
    return sorted({(worker, call) for worker, call, _index in _xss_proofs(run, workers, snapshots)})


def _xss_proofs(run, workers, snapshots):
    """(worker_run_id, verifier_call_id, finding_index) of every accepted XSS proof."""
    from base_harness.redaction import same_recorded_context
    rows = set()
    for artifact in workers.values():
        result = artifact.result
        summary = artifact.summary
        if (
            summary is None
            or result.run_id != artifact.worker_run_id
            or summary.worker_run_id != artifact.worker_run_id
            or summary.intent_id != artifact.intent_id
        ):
            continue
        ok_activities = [
            item for item in summary.tool_activities if item.status.value == "ok"
        ]
        activities = {item.call_id: item for item in ok_activities}
        positions = {item.call_id: index for index, item in enumerate(ok_activities)}
        evidence_ids = set(summary.evidence_ids)
        for proof in result.verified_xss_executions:
            index = proof.finding_index
            if (
                proof.verifier_tool_name not in _XSS_VERIFIER_NAMES
                or type(index) is not int
                or not 0 <= index < len(result.findings)
                or not proof.verifier_call_id
            ):
                continue
            verifier = activities.get(proof.verifier_call_id)
            if verifier is None or verifier.tool_name != proof.verifier_tool_name:
                continue
            finding = result.findings[index]
            refs = tuple(ref.call_id for ref in finding.evidence)
            if (
                finding.check not in {"xss", "reflected_xss", "dom_xss", "stored_xss"}
                or finding.verdict.value != "FAIL"
                or finding.reason_code != "XSS_BROWSER_EXECUTION"
                or finding.missing_evidence
                or len(refs) < 3
                or refs != proof.evidence_call_ids
                or len(set(refs)) != len(refs)
                or not set(refs).issubset(evidence_ids)
            ):
                continue
            post_reflected = any(
                (activity := activities.get(call_id)) is not None
                and activity.tool_name == _XSS_POST_BROWSER_NAME
                for call_id in refs
            )
            if proof.verifier_tool_name == "xss_verify_admin_stored":
                # Customer POST and administrator GETs have distinct authentication
                # contexts. Keep their roles and order intact in the settlement CSV.
                if (
                    finding.check != "xss"
                    or len(refs) != len(_XSS_ADMIN_STORED_ROLES)
                    or not all(
                        (activity := activities.get(call_id)) is not None
                        and activity.tool_name in allowed
                        for call_id, allowed in zip(
                            refs, _XSS_ADMIN_STORED_ROLES, strict=True,
                        )
                    )
                    or not all(
                        positions[left] < positions[right]
                        for left, right in zip(
                            (*refs, proof.verifier_call_id)[:-1],
                            (*refs, proof.verifier_call_id)[1:], strict=True,
                        )
                    )
                ):
                    continue
                admin_records = tuple(
                    artifact.masked_transactions.get(call_id) for call_id in refs[:3]
                )
                if any(not isinstance(record, Mapping) for record in admin_records):
                    continue
                requests = tuple(record.get("request") for record in admin_records)
                if any(not isinstance(request, Mapping) for request in requests):
                    continue
                before, write, after = requests
                admin_ref = before.get("context_ref")
                customer_ref = write.get("context_ref")
                before_url, write_url, after_url = (
                    before.get("url"), write.get("url"), after.get("url")
                )
                if (
                    tuple(request.get("method") for request in requests)
                    != ("GET", "POST", "GET")
                    or not all(
                        isinstance(url, str) and url.startswith("https://")
                        for url in (before_url, write_url, after_url)
                    )
                    or not isinstance(admin_ref, str) or not admin_ref
                    or not isinstance(customer_ref, str) or not customer_ref
                    or admin_ref == customer_ref
                    or not same_recorded_context(before, after)
                    or same_recorded_context(before, write)
                    or (urlsplit(before_url).scheme, urlsplit(before_url).netloc)
                    != (urlsplit(after_url).scheme, urlsplit(after_url).netloc)
                    or (urlsplit(before_url).scheme, urlsplit(before_url).netloc)
                    == (urlsplit(write_url).scheme, urlsplit(write_url).netloc)
                ):
                    continue
                http_ids = {
                    call_id: allowed
                    for call_id, allowed in zip(
                        refs[:3], _XSS_ADMIN_STORED_ROLES[:3], strict=True,
                    )
                }
                method = None
            elif proof.verifier_tool_name == _XSS_API_SPA_NAME:
                if not _api_spa_proof_holds(
                    run, artifact, proof, finding, refs, activities, positions, snapshots
                ):
                    continue
                http_ids = {refs[1]: _XSS_API_SPA_ROLES[1], refs[2]: _XSS_API_SPA_ROLES[2]}
                method = "GET"
            elif post_reflected:
                # Exactly the verifier's four-call form POST shape, each call in its role
                # and in execution order before the verifier; nothing looser.
                if (
                    proof.verifier_tool_name != "xss_verify_reflected"
                    or len(refs) != len(_XSS_POST_REFLECTED_ROLES)
                    or not all(
                        (activity := activities.get(call_id)) is not None
                        and activity.tool_name in allowed
                        for call_id, allowed in zip(refs, _XSS_POST_REFLECTED_ROLES, strict=True)
                    )
                    or not all(
                        positions[left] < positions[right]
                        for left, right in zip(
                            (*refs, proof.verifier_call_id)[:-1],
                            (*refs, proof.verifier_call_id)[1:],
                            strict=True,
                        )
                    )
                ):
                    continue
                http_ids = {refs[0]: _XSS_POST_REFLECTED_ROLES[0],
                            refs[1]: _XSS_POST_REFLECTED_ROLES[1]}
                method = "POST"
            else:
                browser_ids = [
                    call_id for call_id in refs
                    if (activity := activities.get(call_id)) is not None
                    and activity.tool_name in _XSS_BROWSER_NAMES
                ]
                if len(browser_ids) != 1:
                    continue
                http_ids = {
                    call_id: frozenset({"http_request", "http_send"})
                    for call_id in refs if call_id not in browser_ids
                }
                method = None
            if not all(
                (activity := activities.get(call_id)) is not None
                and activity.tool_name in allowed
                and (record := artifact.masked_transactions.get(call_id)) is not None
                and record.get("run_id") == artifact.worker_run_id
                and record.get("transaction_id") == call_id
                and (
                    method is None
                    or isinstance(request := record.get("request"), Mapping)
                    and request.get("method") == method
                )
                for call_id, allowed in http_ids.items()
            ):
                continue
            if not all(
                any(
                    snap.run_id == run
                    and snap.worker_run_id == artifact.worker_run_id
                    and snap.intent_id == artifact.intent_id
                    and snap.call_id == call_id
                    and snap.finding_check == finding.check
                    and snap.finding_target == finding.target
                    for snap in snapshots
                )
                for call_id in refs
            ):
                continue
            rows.add((artifact.worker_run_id, proof.verifier_call_id, index))
        rows.update(_xss_stored_flow_proofs(run, artifact, ok_activities, snapshots))
    return rows


def _api_spa_proof_holds(run, artifact, proof, finding, refs, activities, positions, snapshots):
    """The xss_api_spa_verify part of an XSS execution proof (BUG-24b), beyond the shared gate.

    - The claim is the one the loop attested: the loop's candidate for this ordinal names this
      worker, ordinal, verifier tool and call, and the canonical claim digest
      (verdict_tiers.claim_digest: check, target, verdict, reason code, ordered evidence) of
      this finding. A finding changed after the loop (another SPA route, say) is no proof,
      as engine finalization makes it ASSESSMENT_BINDING_MISMATCH.
    - The three cited calls hold their roles, in execution order before the verifier.
    - Both GETs are same-worker captures on the origin of the claimed SPA route, and each has a
      built snapshot of this run, worker, intent, check and target that links that exact
      transaction (a real stored GET response of that worker). A snapshot with a cleared or
      foreign link is no proof.
    - A URL that cannot be parsed has no origin, so it fails closed instead of raising."""
    from base_harness.types import FindingAssessment
    from base_harness.verdict_tiers import _origin, claim_digest, owned_http_anchor

    index = proof.finding_index
    worker = artifact.worker_run_id
    candidates = artifact.result.assessments
    candidate = candidates[index] if index < len(candidates) else None
    target_origin = _origin(finding.target)
    if (
        finding.check != "xss"
        or target_origin is None
        or not isinstance(candidate, FindingAssessment)
        or candidate.worker_run_id != worker
        or candidate.finding_index != index
        or candidate.producer_tool != _XSS_API_SPA_NAME
        or candidate.producer_call_id != proof.verifier_call_id
        or candidate.claim_digest != claim_digest(finding)
        or len(refs) != len(_XSS_API_SPA_ROLES)
        or not all(
            (activity := activities.get(call_id)) is not None
            and activity.tool_name in allowed
            for call_id, allowed in zip(refs, _XSS_API_SPA_ROLES, strict=True)
        )
        or not all(
            positions[left] < positions[right]
            for left, right in zip(
                (*refs, proof.verifier_call_id)[:-1],
                (*refs, proof.verifier_call_id)[1:],
                strict=True,
            )
        )
    ):
        return False

    def same_origin_get(record) -> bool:
        return (
            isinstance(record, Mapping)
            and isinstance(request := record.get("request"), Mapping)
            and request.get("method") == "GET"
            and _origin(request.get("url")) == target_origin
        )

    return all(
        same_origin_get(artifact.masked_transactions.get(call_id))
        and any(
            snap.run_id == run
            and snap.worker_run_id == worker
            and snap.intent_id == artifact.intent_id
            and snap.call_id == call_id
            and snap.transaction_id == call_id
            and snap.finding_check == finding.check
            and snap.finding_target == finding.target
            and owned_http_anchor(snap.masked_transaction, call_id=call_id, worker_run_id=worker)
            and same_origin_get(snap.masked_transaction)
            for snap in snapshots
        )
        for call_id in refs[1:]
    )


def _xss_stored_flow_proofs(run, artifact, ok_activities, snapshots):
    """(worker_run_id, verifier_call_id, finding_index) of each host-attested stored flow FAIL.

    xss_verify_stored_flow has no VerifiedXssExecution; its execution proof is the loop's host
    attestation, accepted by the same predicate engine finalization applies
    (verdict_tiers.host_attestation_accepted) against this worker's snapshots of this run. The
    loop's assessment of that ordinal is the bound candidate; a run without one has no row."""
    from base_harness.verdict_tiers import host_attestation_accepted

    result = artifact.result
    findings, candidates = result.findings, result.assessments
    call_tools = {item.call_id: item.tool_name for item in ok_activities}
    worker_snapshots = tuple(
        snap for snap in snapshots
        if snap.run_id == run
        and snap.worker_run_id == artifact.worker_run_id
        and snap.intent_id == artifact.intent_id
    )
    rows = set()
    for proof in result.host_attestations:
        index = proof.finding_index
        if (
            proof.producer_tool != _XSS_STORED_FLOW_NAME
            or type(index) is not int
            or not 0 <= index < min(len(findings), len(candidates))
        ):
            continue
        finding = findings[index]
        if (
            finding.check in {"xss", "stored_xss"}
            and finding.verdict.value == "FAIL"
            and finding.reason_code == "XSS_BROWSER_EXECUTION"
            and host_attestation_accepted(
                artifact, index, candidates[index], worker_snapshots, call_tools, run_id=run,
            )
        ):
            rows.add((artifact.worker_run_id, proof.verifier_call_id, index))
    return rows


def verified_file_download_rows(run, workers, snapshots):
    """Accept only a restored, same-worker HTTP chain attested by the built-in verifier."""
    return sorted({
        (worker, call) for worker, call, _index in _file_download_proofs(run, workers, snapshots)
    })


def _file_download_proofs(run, workers, snapshots):
    """(worker_run_id, verifier_call_id, finding_index) of every accepted download proof."""
    rows = set()
    for artifact in workers.values():
        result, summary = artifact.result, artifact.summary
        if (
            summary is None
            or result.stop_reason.value != "completed"
            or result.run_id != artifact.worker_run_id
            or summary.worker_run_id != artifact.worker_run_id
            or summary.intent_id != artifact.intent_id
        ):
            continue
        activities = [item for item in summary.tool_activities if item.status.value == "ok"]
        positions = {item.call_id: index for index, item in enumerate(activities)}
        by_id = {item.call_id: item for item in activities}
        finder_positions = [
            index for index, item in enumerate(activities)
            if item.tool_name == "file_download_find_candidates"
        ]
        plan_positions = [
            index for index, item in enumerate(activities)
            if item.tool_name == "file_download_plan"
        ]
        evidence_ids = set(summary.evidence_ids)
        for proof in result.verified_file_download_executions:
            index = proof.finding_index
            ids = proof.evidence_call_ids
            verifier = by_id.get(proof.verifier_call_id)
            # ENH-05: a flow call is its own plan; only its first capture (the observed GET)
            # is a worker call, every later one is a GET that very call sent.
            flow = verifier is not None and verifier.tool_name == _FILE_DOWNLOAD_FLOW_NAME
            if (
                type(index) is not int
                or not 0 <= index < len(result.findings)
                or verifier is None
                or verifier.tool_name not in {"file_download_verify", _FILE_DOWNLOAD_FLOW_NAME}
                or len(ids) < 3
                or len(set(ids)) != len(ids)
                or not set(ids[:1] if flow else ids).issubset(evidence_ids)
            ):
                continue
            verifier_position = positions[proof.verifier_call_id]
            if flow:
                ordered = any(
                    positions.get(ids[0], verifier_position) < finder < verifier_position
                    for finder in finder_positions
                )
            else:
                ordered = any(
                    finder < plan < verifier_position
                    and positions.get(ids[0], verifier_position) < finder
                    and all(positions.get(call_id, -1) > plan for call_id in ids[1:])
                    for finder in finder_positions for plan in plan_positions
                )
            if not ordered:
                continue
            finding = result.findings[index]
            if (
                finding.check != "file-download-path-traversal"
                or finding.verdict.value not in {"FAIL", "PASS"}
                or finding.missing_evidence
                or list(dict.fromkeys(ref.call_id for ref in finding.evidence)) != list(ids)
            ):
                continue
            records = [artifact.masked_transactions.get(call_id) for call_id in ids]
            if any(
                (
                    _flow_capture_mismatch(call_id, record, by_id, proof.verifier_call_id)
                    if flow and position > 0
                    else (activity := by_id.get(call_id)) is None
                    or activity.tool_name not in {"http_request", "http_send"}
                    or positions[call_id] >= verifier_position
                )
                or record is None
                or record.get("run_id") != artifact.worker_run_id
                or record.get("transaction_id") != call_id
                or not isinstance(record.get("request"), dict)
                or not isinstance(record["request"].get("url"), str)
                or record.get("response") is None
                or (record.get("execution") or {}).get("error")
                or (record.get("execution") or {}).get("timeout")
                or (flow and not _flow_capture_valid(
                    record, call_id, artifact.worker_run_id, proof.verifier_call_id,
                    position, len(ids),
                ))
                for position, (call_id, record) in enumerate(zip(ids, records, strict=True))
            ):
                continue
            # ENH-05: the disclosure is bound to the one probe the finding cites for its body
            # (`/response/body/text`), never to whichever probe happens to be a 200 with a body.
            disclosed = _flow_cited_probe(finding, ids) if flow else None
            if flow and (
                disclosed is None or not _flow_probe_disclosure(records[disclosed])
            ):
                continue
            urls = [record["request"]["url"] for record in records]
            if urls[0] != urls[-1] or all(url == urls[0] for url in urls[1:-1]):
                continue
            # ENH-05: a flow chain is also checked on the immutable snapshot copies the
            # vulnerability record keeps. run_state keeps one snapshot per evidence reference,
            # so a capture has several copies (status, bytes, body markers). Every copy of a
            # chain capture must be the same capture (worker, transaction, GET of the same URL,
            # the flow call as producer of every later capture, a valid captured body, and the
            # record's own status and body): one conflicting copy rejects the chain instead of
            # being filtered out beside the copies that still agree.
            matching = [
                [
                    snap for snap in snapshots
                    if snap.run_id == run
                    and snap.worker_run_id == artifact.worker_run_id
                    and snap.intent_id == artifact.intent_id
                    and snap.call_id == call_id
                    and snap.finding_check == finding.check
                    and snap.finding_target == finding.target
                ]
                for call_id in ids
            ]
            if not all(matching):
                continue
            if flow and not all(
                _flow_snapshot_copy(snap, records[position], urls[position], call_id, artifact,
                                    proof.verifier_call_id, position, len(ids))
                for position, call_id in enumerate(ids)
                for snap in matching[position]
            ):
                continue
            if flow and not all(
                _flow_probe_disclosure(snap.masked_transaction) for snap in matching[disclosed]
            ):
                continue
            rows.add((artifact.worker_run_id, proof.verifier_call_id, index))
    return rows


def _flow_body_text(record):
    """The captured, untruncated response body text of a flow chain capture, else None."""
    response = record.get("response") if isinstance(record, Mapping) else None
    body = response.get("body") if isinstance(response, Mapping) else None
    if (
        not isinstance(body, Mapping)
        or body.get("state") != "captured"
        or body.get("truncated") is not False
        or not isinstance(body.get("text"), str)
    ):
        return None
    return body["text"]


def _flow_capture_valid(record, call_id, worker, verifier_call_id, position, count):
    """One capture of a file_download_verify_flow chain as file_download_verify grades it: a
    direct live capture of this worker (`owned_http_anchor`), a GET, every capture after the
    observed one produced by the flow call itself, and a captured untruncated body that is
    non-empty for the observed, normal and restoration downloads (positions 0, 1 and last)."""
    from base_harness.verdict_tiers import owned_http_anchor

    if not owned_http_anchor(record, call_id=call_id, worker_run_id=worker):
        return False
    request = record.get("request")
    if not isinstance(request, Mapping) or request.get("method") != "GET":
        return False
    if position > 0 and record.get("producer_call_id") != verifier_call_id:
        return False
    text = _flow_body_text(record)
    if text is None:
        return False
    return bool(text) or position not in {0, 1, count - 1}


def _flow_probe_disclosure(record):
    """Whether one probe capture of a flow chain (between the normal re-request and the
    restoration) is a 200 with a non-empty captured body, as a FAIL's disclosure must be."""
    return (
        isinstance(record, Mapping)
        and isinstance(record.get("response"), Mapping)
        and record["response"].get("status") == 200
        and bool(_flow_body_text(record))
    )


def _flow_cited_probe(finding, ids):
    """The chain position of the one probe a flow FAIL cites for its disclosed body (the
    `/response/body/text` references `_content_observed` writes), or None when the finding
    cites no probe body, several captures, or a capture that is not a probe (the observed,
    normal and restoration downloads are positions 0, 1 and last)."""
    cited = {ref.call_id for ref in finding.evidence if ref.field == "/response/body/text"}
    if len(cited) != 1:
        return None
    (call_id,) = cited
    position = ids.index(call_id) if call_id in ids else -1
    return position if 2 <= position < len(ids) - 1 else None


def _flow_snapshot_copy(snap, record, url, call_id, artifact, verifier_call_id, position,
                        count):
    """Whether one snapshot copy of a flow chain capture is that very capture: its own
    transaction, a valid flow capture of the same URL, and the artifact record's status and
    body, so no copy can trade responses with another capture's copy."""
    kept = snap.masked_transaction
    return (
        snap.transaction_id == call_id
        and _flow_capture_valid(
            kept, call_id, artifact.worker_run_id, verifier_call_id, position, count,
        )
        and kept["request"].get("url") == url
        and _flow_response_fingerprint(kept) == _flow_response_fingerprint(record)
    )


def _flow_response_fingerprint(record):
    """The status and captured body of one flow chain capture, as settlement compares an
    artifact record with its snapshot copy (None for anything unreadable)."""
    response = record.get("response") if isinstance(record, Mapping) else None
    if not isinstance(response, Mapping):
        return None
    body = response.get("body")
    body = body if isinstance(body, Mapping) else {}
    return (
        response.get("status"), body.get("state"), body.get("truncated"), body.get("text"),
    )


def _flow_capture_mismatch(call_id, record, by_id, verifier_call_id):
    """Whether a later capture of a file_download_verify_flow chain is not a GET that flow call
    sent: it must be no tool call of its own and its stored record must name that call as its
    producer (the run, transaction and response checks follow in the caller)."""
    return (
        call_id in by_id
        or not isinstance(record, dict)
        or record.get("producer_call_id") != verifier_call_id
        or not isinstance(record.get("request"), dict)
        or record["request"].get("method") != "GET"
    )


def _sqli_proofs(run, workers, snapshots):
    """(worker_run_id, verifier_call_id, finding_index) of every sqli_verify PASS/FAIL whose
    loop attestation still matches the accepted artifact: the private chain record states the
    same verdict, reason code and captures, the verifier call and each cited capture are
    successful calls of the same worker, every capture is stored under that
    worker with a response, and every reference has a snapshot of this finding."""
    rows = set()
    for artifact in workers.values():
        result, summary = artifact.result, artifact.summary
        if (
            summary is None
            or result.run_id != artifact.worker_run_id
            or summary.worker_run_id != artifact.worker_run_id
            or summary.intent_id != artifact.intent_id
        ):
            continue
        activities = [item for item in summary.tool_activities if item.status.value == "ok"]
        positions = {item.call_id: index for index, item in enumerate(activities)}
        by_id = {item.call_id: item for item in activities}
        # The private chain record must state this very outcome: verdict, reason code and
        # the ordered captures. A chain that recorded PASS never attests a proposed FAIL.
        chains = {
            (record.verifier_call_id, record.verdict, record.reason_code,
             tuple(record.transaction_ids))
            for record in summary.sqli_chain_records
        }
        for proof in result.verified_sqli_executions:
            index, ids = proof.finding_index, proof.evidence_call_ids
            verifier = by_id.get(proof.verifier_call_id)
            if (
                type(index) is not int
                or not 0 <= index < len(result.findings)
                or verifier is None
                or verifier.tool_name != "sqli_verify"
                or not ids
            ):
                continue
            finding = result.findings[index]
            if (
                finding.check != "sqli"
                or finding.verdict.value not in {"FAIL", "PASS"}
                or (proof.verifier_call_id, finding.verdict.value, finding.reason_code,
                    tuple(ids)) not in chains
                or finding.missing_evidence
                or tuple(ref.call_id for ref in finding.evidence) != tuple(ids)
            ):
                continue
            if any(
                (activity := by_id.get(call_id)) is None
                or activity.tool_name not in {"http_request", "http_send"}
                or positions[call_id] >= positions[proof.verifier_call_id]
                or (record := artifact.masked_transactions.get(call_id)) is None
                or record.get("run_id") != artifact.worker_run_id
                or record.get("transaction_id") != call_id
                or record.get("response") is None
                or (record.get("execution") or {}).get("error")
                or (record.get("execution") or {}).get("timeout")
                for call_id in ids
            ):
                continue
            if not all(
                any(
                    snap.run_id == run
                    and snap.worker_run_id == artifact.worker_run_id
                    and snap.intent_id == artifact.intent_id
                    and snap.call_id == call_id
                    and snap.transaction_id == call_id
                    and snap.finding_check == finding.check
                    and snap.finding_target == finding.target
                    for snap in snapshots
                )
                for call_id in ids
            ):
                continue
            rows.add((artifact.worker_run_id, proof.verifier_call_id, index))
    return rows


_BOLA_READ_OUTCOMES = frozenset({
    ("FAIL", "BOLA_CASE_READ_CONFIRMED"),
    ("FAIL", "BOLA_CASE_FILE_READ_CONFIRMED"),
    ("PASS", "BOLA_CASE_DENIED_IN_SCOPE"),
})


def _bola_read_proofs(run, workers, snapshots):
    """(worker_run_id, verifier_call_id, finding_index) of every attested bola_verify_case GET
    read PASS/FAIL whose loop record still matches the accepted artifact.

    Only a run with `bola_read_attestation` (on unless an experiment turns it off) has such
    records. The loop record, the finding
    and the stored captures must agree: one record per finding and per call, the same verdict
    and reason code, the finding's own attestation and matching chain evaluation, and exactly
    the three cited captures. Each capture is an earlier successful HTTP call of the same
    worker with a real response; owner baseline and cross request are one URL, sent under two
    different host context references, and the requester's two requests share one. The cross
    status fits the verdict. Ownership derived without an operator inventory also needs the
    recorded anonymous control: an unauthenticated GET of that URL the target refused. Every
    cited capture has a snapshot of this finding."""
    rows = set()
    for artifact in workers.values():
        result, summary = artifact.result, artifact.summary
        if (
            summary is None
            or result.run_id != artifact.worker_run_id
            or summary.worker_run_id != artifact.worker_run_id
            or summary.intent_id != artifact.intent_id
        ):
            continue
        activities = [item for item in summary.tool_activities if item.status.value == "ok"]
        positions = {item.call_id: index for index, item in enumerate(activities)}
        by_id = {item.call_id: item for item in activities}
        transactions = artifact.masked_transactions
        proofs = tuple(getattr(result, "verified_bola_read_executions", ()))

        def capture(call_id, transactions=transactions, artifact=artifact):
            """(method, url, context reference, status) of a direct capture of this worker."""
            record = transactions.get(call_id)
            if (
                not isinstance(record, Mapping)
                or record.get("run_id") != artifact.worker_run_id
                or record.get("transaction_id") != call_id
            ):
                return None
            request, response = record.get("request"), record.get("response")
            execution = record.get("execution") or {}
            if (
                not isinstance(request, Mapping) or not isinstance(response, Mapping)
                or execution.get("error") or execution.get("timeout")
                or type(response.get("status")) is not int
            ):
                return None
            ref = request.get("context_ref")
            return (
                request.get("method"), request.get("url"),
                ref if isinstance(ref, str) else "", response["status"],
            )

        for proof in proofs:
            index, ids = proof.finding_index, tuple(proof.evidence_call_ids)
            verifier = by_id.get(proof.verifier_call_id)
            if (
                type(index) is not int
                or not 0 <= index < len(result.findings)
                or verifier is None
                or verifier.tool_name != "bola_verify_case"
                or len(ids) != 3
                or len(set(ids)) != 3
                or sum(1 for other in proofs if other.finding_index == index) != 1
                or sum(
                    1 for other in proofs if other.verifier_call_id == proof.verifier_call_id
                ) != 1
            ):
                continue
            finding = result.findings[index]
            collection = finding.collection or {}
            attestation = collection.get("read_attestation") or {}
            if (
                finding.check != "bola"
                or (finding.verdict.value, finding.reason_code) not in _BOLA_READ_OUTCOMES
                or proof.verdict is not finding.verdict
                or proof.reason_code != finding.reason_code
                or finding.missing_evidence
                or tuple(ref.call_id for ref in finding.evidence) != ids
                or collection.get("chain_evaluation") != finding.reason_code
                or not isinstance(attestation, Mapping)
                or attestation.get("status") != "attested"
                or attestation.get("ownership_basis")
                not in ("operator_inventory", "disjoint_authenticated_baselines")
            ):
                continue
            if any(
                (activity := by_id.get(call_id)) is None
                or activity.tool_name not in {"http_request", "http_send"}
                or positions[call_id] >= positions[proof.verifier_call_id]
                for call_id in ids
            ):
                continue
            captures = [capture(call_id) for call_id in ids]
            if any(item is None or item[0] != "GET" for item in captures):
                continue
            owner, requester, cross = captures
            if (
                not all(isinstance(item[1], str) and item[1] for item in captures)
                or owner[1] != cross[1] or owner[1] == requester[1]
                or "" in (owner[2], requester[2])
                or owner[2] == requester[2] or requester[2] != cross[2]
                or owner[3] != 200 or requester[3] != 200
                or (finding.verdict.value == "FAIL" and not 200 <= cross[3] < 300)
                or (finding.verdict.value == "PASS" and cross[3] not in (403, 404))
            ):
                continue
            if attestation.get("ownership_basis") == "disjoint_authenticated_baselines":
                control_id = attestation.get("anonymous_control_transaction_id")
                control = capture(control_id) if isinstance(control_id, str) else None
                if (
                    control is None
                    or control_id in ids
                    or by_id.get(control_id) is None
                    or by_id[control_id].tool_name not in {"http_request", "http_send"}
                    or positions[control_id] >= positions[proof.verifier_call_id]
                    or control[0] != "GET" or control[1] != cross[1]
                    or control[2] != "" or control[3] not in (401, 403)
                    or "context_ref" in transactions[control_id]["request"]
                    or "auth_context_id" in transactions[control_id]["request"]
                ):
                    continue
            if not all(
                any(
                    snap.run_id == run
                    and snap.worker_run_id == artifact.worker_run_id
                    and snap.intent_id == artifact.intent_id
                    and snap.call_id == call_id
                    and snap.transaction_id == call_id
                    and snap.finding_check == finding.check
                    and snap.finding_target == finding.target
                    for snap in snapshots
                )
                for call_id in ids
            ):
                continue
            rows.add((artifact.worker_run_id, proof.verifier_call_id, index))
    return rows


def specialist_proof_accepted(run, artifact, finding_index, verifier_call_id, snapshots):
    """Whether the proof predicate of a specialist verifier accepts this finding occurrence.

    The XSS and file-download predicates are the ones that write the settlement verifier
    receipts (including the file-download call order); SQLi and the attested BOLA GET read
    have the matching per-finding check of their loop attestation. BOLA write and observed
    POST cases and blind SQLi have no per-finding proof yet."""
    workers = {artifact.intent_id: artifact}
    wanted = (artifact.worker_run_id, verifier_call_id, finding_index)
    return any(
        wanted in proofs(run, workers, snapshots)
        for proofs in (_xss_proofs, _file_download_proofs, _sqli_proofs, _bola_read_proofs)
    )


def settled_objective_outcome(status, assessment, stop_reason):
    """The objective outcome a settlement records for its status, assessment and stop reason.

    One rule for `settle` and for every published correction: a run that did not complete keeps
    its status as outcome; a completed run is achieved only when assessed complete and not stopped
    by the planner round budget. `correct` keeps status and stop reason and refuses a complete
    assessment of a planner round budget stop, so its decisions satisfy the same rule.
    """
    from base_harness.types import EngineStopReason

    if status not in ("completed", "cancelled", "failed"):
        raise ValueError("terminal status required")
    if assessment not in ("complete", "incomplete"):
        raise ValueError("assessment must be complete or incomplete")
    if status != "completed":
        return status
    return (
        "achieved"
        if assessment == "complete" and stop_reason != EngineStopReason.PLANNER_ROUND_BUDGET
        else "incomplete"
    )


def _decision_chain(db, run):
    """Validate every edge from the current decision to the one pinned base."""
    row = db.execute(
        "SELECT criteria,criteria_hash,version,cutoff,current FROM runs WHERE run=?", (run,)
    ).fetchone()
    if row is None:
        return {}
    frozen, criteria_hash, version, cutoff, current = row
    if (version != VERSION or not isinstance(frozen, str)
            or digest(frozen.encode()) != criteria_hash):
        raise IntegrityError("invalid pinned settlement criteria or evaluator")
    chain = {}
    key = current
    try:
        while key is not None:
            if not key or key in chain or type(cutoff) is not int or cutoff < 0:
                raise IntegrityError("invalid settlement pointer")
            record = db.execute(
                "SELECT parent,body FROM decisions WHERE run=? AND id=?", (run, key)
            ).fetchone()
            if record is None:
                raise IntegrityError("missing settlement decision")
            parent, raw = record
            body = json.loads(raw, object_pairs_hook=_unique_fields)
            if (
                body["id"] != key or body["run"] != run or body["version"] != version
                or body["criteria_hash"] != criteria_hash or type(body["cutoff"]) is not int
                or body["cutoff"] != cutoff or body.get("parent", "") != parent
                or body["objective_outcome"] != settled_objective_outcome(
                    body["status"], body["assessment"], body["stop_reason"]
                )
            ):
                raise IntegrityError("settlement body does not match pinned run")
            expected = (
                identity([run, parent, version, body["reason"], body["assessment"]])
                if parent else identity([run, criteria_hash, cutoff, version])
            )
            if key != expected:
                raise IntegrityError("invalid settlement decision id")
            if chain:
                child = chain[next(reversed(chain))]
                inherited = {**body, **{k: child[k] for k in (
                    "parent", "id", "reason", "assessment", "objective_outcome",
                )}}
                if canonical(inherited) != canonical(child):
                    raise IntegrityError("correction changed inherited settlement facts")
            chain[key] = body
            key = parent or None
        count, = db.execute("SELECT count(*) FROM decisions WHERE run=?", (run,)).fetchone()
        if len(chain) != count or (current is None) != (cutoff is None):
            raise IntegrityError("disconnected settlement chain")
        if _has_table(db, "archive"):
            report = db.execute(
                "SELECT head,json FROM archive LEFT JOIN public_reports ON revision=head "
                "WHERE run=? AND head IS NOT NULL", (run,),
            ).fetchone()
            if report:
                doc = json.loads(report[1], object_pairs_hook=_unique_fields)
                if not current or doc["run_id"] != run or doc["settlement"]["id"] != current:
                    raise IntegrityError("report and settlement heads disagree")
    except IntegrityError:
        raise
    except (TypeError, ValueError, KeyError, RecursionError) as exc:
        raise IntegrityError("invalid settlement chain") from exc
    return chain


class SettlementStore:
    """One SQLite transaction serializes receipt, cutoff, publication and pointer changes."""

    def __init__(self, path: Path):
        self.path = Path(path)

    @contextmanager
    def _tx(self):
        from base_harness.run_db import RunDB, _require_v2_write, _sqlite_timeout, active_connection

        active = active_connection(self.path)
        if active is not None:
            _require_v2_write(active)
            yield active
            return
        deadline = RunDB(self.path)._check_v2_write_destination()
        with closing(sqlite3.connect(self.path, timeout=_sqlite_timeout(deadline))) as db, db:
            db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
            db.execute("BEGIN IMMEDIATE")
            _require_v2_write(db)
            db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, False)
            yield db

    def start(self, run, criteria: Criteria, *, contract_catalog: str | None = None):
        """Pin the criteria (and, for a contract run, the catalog text the receipts name)."""
        contract = [r for r in criteria.rules if r.producer == CONTRACT_PRODUCER]
        if contract_catalog is not None and (
            not contract or type(contract_catalog) is not str
            or contract_catalog_attempt(digest(contract_catalog.encode()))
            not in contract[0].attempts
        ):
            raise ValueError("contract catalog does not match the declared contract receipts")
        with self._tx() as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='archive'").fetchone():
                from base_harness.run_db import RunDB

                RunDB.identity(db, run)
            for statement in SETTLEMENT_SCHEMA_STATEMENTS:
                db.execute(statement)
            frozen = canonical(asdict(criteria))
            if len(frozen.encode()) > 65536 or len(criteria.rules) > 128:
                raise ValueError("settlement criteria exceed public storage limit")
            db.execute(
                "INSERT OR IGNORE INTO runs(run,criteria,criteria_hash,version) VALUES(?,?,?,?)",
                (run, frozen, digest(frozen.encode()), VERSION),
            )
            if db.execute("SELECT criteria,version FROM runs WHERE run=?", (run,)).fetchone() != (
                frozen,
                VERSION,
            ):
                raise IntegrityError("run criteria or evaluator differs")
            if contract_catalog is not None:
                # Created for contract runs only: every other run's schema stays as it was.
                db.execute(CONTRACT_CATALOG_TABLE)
                db.execute(CONTRACT_SNAPSHOT_TABLE)
                sha = digest(contract_catalog.encode())
                db.execute(
                    "INSERT OR IGNORE INTO contract_catalogs(run,sha256,catalog) VALUES(?,?,?)",
                    (run, sha, contract_catalog),
                )
                if db.execute(
                    "SELECT sha256,catalog FROM contract_catalogs WHERE run=?", (run,)
                ).fetchone() != (sha, contract_catalog):
                    raise IntegrityError("run contract catalog differs")

    def receive(self, run, artifact, *, origin, attempt, sha256, completed, data: bytes):
        """External deliveries always retain their own audit row, including late retries."""
        return self._receive(run, artifact, origin=origin, attempt=attempt, sha256=sha256,
                             completed=completed, data=data, engine=False)

    def _receive(self, run, artifact, *, origin, attempt, sha256, completed, data,
                 engine=True, proposed=None, reserved_seq=None):
        if type(data) is not bytes or type(completed) is not bool:
            raise ValueError("receipt needs immutable bytes and explicit completion")
        if not all(isinstance(s, str) for s in (artifact, origin, attempt, sha256)):
            raise ValueError("invalid receipt identifiers")
        if any(len(s.encode()) > 256 for s in (artifact, origin, attempt, sha256)):
            raise ValueError("receipt identifier exceeds limit")
        with self._tx() as db:
            row = db.execute("SELECT cutoff,criteria FROM runs WHERE run=?", (run,)).fetchone()
            if row is None:
                raise KeyError(run)
            if engine:
                prior = db.execute(
                    "SELECT seq,claimed,data FROM receipts WHERE run=? AND artifact=? "
                    "AND attempt=? AND origin=? AND completed=1 AND disposition='accepted'",
                    (run, artifact, attempt, run),
                ).fetchall()
                if prior:
                    if any(h != sha256 or (blob and blob != data) for _, h, blob in prior):
                        raise IntegrityError("divergent engine receipt")
                    return prior[0][0], "accepted"
                if row[0] is not None:
                    raise IntegrityError("new engine receipt after settlement")
            pending_cutoff = 0
            if _has_table(db, "pending_finalization"):
                pending = db.execute(
                    "SELECT cutoff FROM pending_finalization WHERE run=?", (run,),
                ).fetchone()
                if pending:
                    if engine:
                        raise IntegrityError("finalization already prepared")
                    pending_cutoff = pending[0]
                    row = (pending_cutoff, row[1])
            disposition = "accepted" if row[0] is None else "late_receipt"
            # The shared file is public. Keep audit metadata but never archive arbitrary
            # rejected bytes, wrong-run inputs, transcripts or a credential-bearing CSV.
            from base_harness.redaction import is_sensitive_name, sanitize_output_text

            criteria = Criteria.parse(json.loads(row[1]))
            rule = next((r for r in criteria.rules if r.artifact == artifact), None)
            if (
                not rule
                or not completed
                or origin != run
                or len(data) > 1 << 20
                or digest(data) != sha256
                or (rule.attempts and attempt not in rule.attempts)
                or disposition == "late_receipt"
            ):
                data = b""
            else:
                try:
                    text = data.decode()
                    if sanitize_output_text(text) != text:
                        raise ValueError("non-public input")
                    if rule.kind == "csv":
                        rows = csv.reader(io.StringIO(text, newline=""), strict=True)
                        header, body_rows = tuple(next(rows, ())), [r for r in rows if r]
                        if (
                            header != rule.columns
                            or any(is_sensitive_name(c) for c in rule.columns)
                            or any(len(r) != len(rule.columns) for r in body_rows)
                        ):
                            raise ValueError("not a declared public CSV")
                        if (
                            rule.producer == COVERAGE_PRODUCER
                            and coverage_ledger_status(rule, body_rows) == "malformed"
                        ):
                            # An open ledger is kept as the record of what stayed open; a
                            # malformed one (raw paths as unit IDs, unknown states) is not.
                            raise ValueError("not a coverage ledger")
                        if (
                            rule.producer == CONTRACT_PRODUCER
                            and contract_ledger_status(rule, body_rows) == "malformed"
                        ):
                            # An open contract ledger is the record of which items stayed open.
                            raise ValueError("not a contract receipt")
                    else:
                        value = json.loads(text, object_pairs_hook=_unique_fields)
                        if (
                            not isinstance(value, dict)
                            or set(value) != {"source_sha256", "rows"}
                            or (
                                type(value["rows"]) is not int
                                or not isinstance(value["source_sha256"], str)
                                or not re.fullmatch("[0-9a-f]{64}", value["source_sha256"])
                            )
                        ):
                            raise ValueError("not a public summary")
                except (ValueError, csv.Error, RecursionError):
                    data = b""
            (seq,) = db.execute(
                "SELECT coalesce(max(seq),0)+1 FROM receipts WHERE run=?", (run,)
            ).fetchone()
            if proposed is not None:
                seq += len(proposed)
            if reserved_seq is not None:
                seq = reserved_seq
            seq = max(seq, pending_cutoff + 1)
            if seq > 4096:
                raise ValueError("run receipt limit reached")
            if proposed is not None:
                proposed.append((seq, artifact, origin, run, attempt, sha256, completed, data))
                return seq, disposition
            db.execute(
                "INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?)",
                (seq, run, artifact, origin, attempt, sha256, completed, data, disposition),
            )
            if artifact in CONTRACT_ARTIFACTS and _has_table(db, "contract_snapshots"):
                # Pinned by the host in the receipt's own transaction, never by the producer.
                db.execute(
                    "INSERT INTO contract_snapshots(run,seq,traffic_hwm) VALUES(?,?,?)",
                    (run, seq, contract_traffic_high_water(db, run)),
                )
            return seq, disposition

    def collect_outputs(
        self, run, criteria, workers, snapshots, coverage=None, contract=None,
        evidence_membership=None, *, proposed=None,
    ):
        """Only explicitly declared public producers; never read a worker path or model log.

        `evidence_membership` (tier-aware runs) is the host-pinned list of evidence IDs for the
        evidence_inventory producer: the accepted collection, independent of which findings
        cite it. None keeps the historical path, which lists this run's finding snapshots.

        `coverage` maps a coverage artifact to `(scope_hash, rows)` as computed by the engine.
        A coverage_ledger rule without an entry gets no receipt. `contract` maps a contract
        artifact to `(catalog_sha256, rows)` from the host evaluator, with the same rule."""
        from base_harness.run_db import publication

        with publication(self.path), self._tx() as db:
            _decision_chain(db, run)
            frozen = db.execute("SELECT criteria FROM runs WHERE run=?", (run,)).fetchone()
            if frozen != (canonical(asdict(criteria)),):
                raise IntegrityError("engine criteria mismatch")
            self._collect(
                run, criteria, workers, snapshots, coverage, contract, evidence_membership,
                partial(self._receive, proposed=proposed),
            )

    @staticmethod
    def _collect(run, criteria, workers, snapshots, coverage, contract, evidence_membership,
                 receive):
        coverage = dict(coverage or {})
        declared = {r.artifact for r in criteria.rules if r.producer == COVERAGE_PRODUCER}
        if not set(coverage) <= declared:
            raise ValueError("coverage result without a declared coverage_ledger rule")
        contract = dict(contract or {})
        if not set(contract) <= {
            r.artifact for r in criteria.rules if r.producer == CONTRACT_PRODUCER
        }:
            raise ValueError("contract result without a declared contract_ledger rule")
        for rule in criteria.rules:
            if rule.producer == "worker_output":
                for attempt in rule.attempts:
                    art = workers.get(attempt)
                    if art is None or art.result.stop_reason.value != "completed":
                        continue
                    data = art.result.final_text.encode()
                    receive(
                        run,
                        rule.artifact,
                        origin=run,
                        attempt=attempt,
                        sha256=digest(data),
                        completed=True,
                        data=data,
                    )
            elif rule.producer == "evidence_inventory":
                out = io.StringIO()
                writer = csv.writer(out)
                writer.writerow(rule.columns)
                members = (
                    {s.snapshot_id for s in snapshots if s.run_id == run}
                    if evidence_membership is None else set(evidence_membership)
                )
                for sid in sorted(members):
                    writer.writerow([sid])
                data = out.getvalue().encode()
                receive(
                    run,
                    rule.artifact,
                    origin=run,
                    attempt="inventory",
                    sha256=digest(data),
                    completed=True,
                    data=data,
                )
            elif rule.producer == "xss_verifier":
                out = io.StringIO()
                writer = csv.writer(out)
                writer.writerow(rule.columns)
                writer.writerows(verified_xss_rows(run, workers, snapshots))
                data = out.getvalue().encode()
                receive(
                    run,
                    rule.artifact,
                    origin=run,
                    attempt="verifier",
                    sha256=digest(data),
                    completed=True,
                    data=data,
                )
            elif rule.producer == "file_download_verifier":
                out = io.StringIO()
                writer = csv.writer(out)
                writer.writerow(rule.columns)
                writer.writerows(verified_file_download_rows(run, workers, snapshots))
                data = out.getvalue().encode()
                receive(
                    run, rule.artifact, origin=run, attempt="verifier", sha256=digest(data),
                    completed=True, data=data,
                )
            elif rule.producer == COVERAGE_PRODUCER and rule.artifact in coverage:
                scope_hash, ledger_rows = coverage[rule.artifact]
                out = io.StringIO()
                writer = csv.writer(out)
                writer.writerow(rule.columns)
                writer.writerows(ledger_rows)
                data = out.getvalue().encode()
                # The attempt names the scope the engine applied; a ledger computed for another
                # scope than the pinned one is refused by the rule's declared attempt.
                receive(
                    run, rule.artifact, origin=run, attempt=f"scope:{scope_hash}",
                    sha256=digest(data), completed=True, data=data,
                )
            elif rule.producer == CONTRACT_PRODUCER and rule.artifact in contract:
                catalog_hash, contract_rows = contract[rule.artifact]
                out = io.StringIO()
                writer = csv.writer(out)
                writer.writerow(rule.columns)
                writer.writerows(contract_rows)
                data = out.getvalue().encode()
                # The attempt names the catalog the evaluator graded; another catalog's ledger
                # is refused by the rule's declared attempt.
                receive(
                    run, rule.artifact, origin=run,
                    attempt=contract_catalog_attempt(catalog_hash),
                    sha256=digest(data), completed=True, data=data,
                )

    @contextmanager
    def prepare_finalization(self, run, inputs):
        """Render once, then freeze only the already public projection for crash replay.

        Receipt filtering and evaluation run against proposed rows in memory. Render the
        public report inside a savepoint to retain the hook's exact bytes without advancing
        the head. The short-lived table disappears atomically with publication.
        """
        from base_harness.run_db import RunDB, publication

        with publication(self.path), self._tx() as db:
            if _decision_chain(db, run) or _has_table(db, "pending_finalization"):
                raise IntegrityError("finalization already started")
            archive = _has_table(db, "archive")
            if archive:
                RunDB.identity(db, run)
            previous, = db.execute(
                "SELECT coalesce(max(seq),0) FROM receipts WHERE run=?", (run,),
            ).fetchone()
            pending = {
                "run": run, "inputs": inputs, "previous": previous, "proposed": [],
                "traffic": contract_traffic_high_water(db, run),
            }
            db.execute("SAVEPOINT preview")
            yield pending
            receipts = [
                [seq, artifact, attempt, claimed, base64.b64encode(data).decode()]
                for seq, artifact, _, _, attempt, claimed, _, data in pending.pop("proposed")
            ]
            report = None
            if archive:
                report = db.execute(
                    "SELECT meta,json,markdown FROM public_reports JOIN archive "
                    "ON revision=head WHERE run=?", (run,),
                ).fetchone()
                pending["event_seq"], = db.execute(
                    "SELECT coalesce(max(seq),0) FROM public_events"
                ).fetchone()
            db.execute("ROLLBACK TO preview")
            db.execute("RELEASE preview")
            pending["receipts"] = receipts
            if report:
                doc = json.loads(report[1], object_pairs_hook=_unique_fields)
                if (doc.get("run_id") != run
                        or (doc.get("settlement") or {}).get("id") != pending["decision"]["id"]):
                    raise IntegrityError("prepared report does not match settlement")
                pending["report"] = [report[0], digest(report[1]), digest(report[2])]
            cutoff = pending["decision"]["cutoff"]
            if cutoff != previous + len(receipts):
                raise IntegrityError("unexpected finalization cutoff")
            db.execute(
                "CREATE TABLE pending_finalization(run TEXT PRIMARY KEY, id TEXT, cutoff INTEGER,"
                " body TEXT, doc BLOB, markdown BLOB)"
            )
            db.execute(
                "INSERT INTO pending_finalization VALUES(?,?,?,?,?,?)",
                (run, identity(pending), cutoff, canonical(pending),
                 report[1] if report else None, report[2] if report else None),
            )

    def resume_finalization(self, run, *, emit=None):
        """Finish an interrupted prepared batch without a planner, workers or report hook."""
        from base_harness.run_db import RunDB, publication

        with publication(self.path), self._tx() as db:
            chain = _decision_chain(db, run)
            if not _has_table(db, "pending_finalization"):
                if chain:
                    return next(iter(chain.values()))
                raise IntegrityError("no prepared finalization")
            row = db.execute(
                "SELECT id,cutoff,body,doc,markdown FROM pending_finalization WHERE run=?", (run,),
            ).fetchone()
            if chain or row is None:
                raise IntegrityError("unexpected finalization owner")
            key, cutoff, raw, doc, markdown = row
            try:
                batch = json.loads(raw, object_pairs_hook=_unique_fields)
                if (identity(batch) != key or batch["run"] != run
                        or batch["decision"]["cutoff"] != cutoff
                        or batch["traffic"] != contract_traffic_high_water(db, run)):
                    raise IntegrityError("finalization input mismatch")
                if "report" in batch:
                    meta, doc_hash, md_hash = batch["report"]
                    if digest(doc) != doc_hash or digest(markdown) != md_hash:
                        raise IntegrityError("finalization report mismatch")
            except (TypeError, ValueError, KeyError, RecursionError) as exc:
                raise IntegrityError("invalid prepared finalization") from exc
            archive = RunDB(self.path)
            if "event_seq" in batch:
                archive.identity(db, run)
                last, = db.execute("SELECT coalesce(max(seq),0) FROM public_events").fetchone()
                if batch["event_seq"] != last:
                    raise IntegrityError("finalization event mismatch")
            # No other writer can see the table disappear until the terminal event commits.
            db.execute("DROP TABLE pending_finalization")
            events = batch["events"]

            def deliver(event):
                if emit is not None:
                    emit(event)
                elif "event_seq" in batch:
                    archive.append_events([event])

            for event in events[:-1]:
                deliver(event)
            for expected, receipt in enumerate(batch["receipts"], start=batch["previous"] + 1):
                seq, artifact, attempt, claimed, encoded = receipt
                if seq != expected or seq > cutoff:
                    raise IntegrityError("invalid prepared receipt sequence")
                data = base64.b64decode(encoded, validate=True)
                if db.execute(
                    "SELECT 1 FROM receipts WHERE run=? AND seq=?", (run, seq),
                ).fetchone():
                    raise IntegrityError("occupied engine receipt slot")
                actual, _ = self._receive(
                    run, artifact, origin=run, attempt=attempt, sha256=claimed,
                    completed=True, data=data, reserved_seq=seq,
                )
                if actual != seq:
                    raise IntegrityError("unexpected receipt sequence")
            decision = self.settle(run, **batch["inputs"])
            if canonical(decision) != canonical(batch["decision"]):
                raise IntegrityError("prepared settlement differs")
            if "report" in batch:
                metadata = json.loads(meta)
                archive.publish(run, metadata["revision"], metadata, doc, markdown, previous=None)
            deliver(events[-1])
            return decision

    def settle(
        self, run, status, stop_reason, *, unfinished=(), coverage_unfinished=(),
        file_download_unfinished=(), planner_outcome=None, coverage_counts=None,
        contract_unfinished=None, contract_planner_claim=None, contract_counts=None,
    ):
        """Settle once. `planner_outcome` is the terminal planner's own proposed outcome; an
        explicit "incomplete" can only lower a complete assessment, never raise one.

        `unfinished` holds unconfirmed required_work IDs, `file_download_unfinished` the
        incomplete work of a file-download goal and `coverage_unfinished` unassessed coverage.
        Any of them lowers the assessment; the reason names the first in that order.

        A coverage_ledger rule lowers the assessment on its own: without a verified ledger
        receipt and without an open item of that check in `coverage_unfinished`, the settlement
        adds `coverage:<artifact>:unverified`. No caller has to pass anything for an unverified
        coverage rule to end incomplete with a nonempty `unfinished` list. `coverage_counts`
        are the engine's per-check counts, published as given for such runs only.

        A contract_ledger rule is settled from host evidence only (`contract_facts`): the pinned
        catalog, both receipts and the run's traffic up to the ledger's high-water mark must
        reproduce the receipts byte for byte. Open items then lower the assessment as
        `contract:<id>`; an unreproducible or missing receipt as `contract:<artifact>:unverified`
        (and its validation becomes invalid). The reason comes last in the order above. The
        catalog's own `planner_claim` decides: "binding" keeps the planner's explicit
        "incomplete" lowering a complete assessment; "advisory" records it as `planner_claim` and
        does not apply it, only when the assessment is complete. `contract_unfinished`,
        `contract_planner_claim` and `contract_counts` are the engine's values, checked against
        that reconstruction (a mismatch raises); they never replace it."""
        return self._settle(
            run, status, stop_reason, unfinished=unfinished, planner_outcome=planner_outcome,
            coverage_unfinished=coverage_unfinished, coverage_counts=coverage_counts,
            file_download_unfinished=file_download_unfinished,
            contract_unfinished=contract_unfinished, contract_planner_claim=contract_planner_claim,
            contract_counts=contract_counts, _proposed=None,
        )

    def _settle(
        self, run, status, stop_reason, *, _proposed, unfinished=(), coverage_unfinished=(),
        file_download_unfinished=(), planner_outcome=None, coverage_counts=None,
        contract_unfinished=None, contract_planner_claim=None, contract_counts=None,
    ):
        if planner_outcome not in (None, "achieved", "incomplete"):
            raise ValueError("planner_outcome must be achieved, incomplete or None")
        if status not in ("completed", "cancelled", "failed"):
            raise ValueError("terminal status required")
        with self._tx() as db:
            chain = _decision_chain(db, run)
            if _has_table(db, "pending_finalization"):
                raise IntegrityError("resume prepared finalization first")
            frozen, criteria_hash, version, cutoff = db.execute(
                "SELECT criteria,criteria_hash,version,cutoff FROM runs WHERE run=?", (run,)
            ).fetchone()
            if version != VERSION:
                raise IntegrityError("unsupported pinned evaluator")
            if cutoff is None:
                cutoff = db.execute(
                    "SELECT coalesce(max(seq),0) FROM receipts WHERE run=? "
                    "AND disposition='accepted'", (run,)
                ).fetchone()[0]
            if digest(frozen.encode()) != criteria_hash:
                raise IntegrityError("pinned criteria hash mismatch")
            if _proposed is not None:
                cutoff += len(_proposed)
            key = identity([run, criteria_hash, cutoff, version])
            rows = db.execute(
                "SELECT seq,artifact,origin,run,attempt,claimed,completed,data FROM receipts "
                "WHERE run=? AND seq<=? ORDER BY seq",
                (run, cutoff),
            )
            criteria = Criteria.parse(json.loads(frozen))
            body = evaluate(criteria, rows if not _proposed else [*rows, *_proposed])
            ledger = [r for r in criteria.rules if r.producer == COVERAGE_PRODUCER]
            if coverage_counts is not None and not ledger:
                raise ValueError("coverage_counts requires a coverage_ledger criterion")
            if ledger:
                coverage_unfinished = list(coverage_unfinished)
                for artifact in unverified_guarded_rules(frozen, body):
                    if artifact not in COVERAGE_ARTIFACTS:
                        continue
                    prefix = coverage_check(artifact) + ":"
                    if not any(str(item).startswith(prefix) for item in coverage_unfinished):
                        coverage_unfinished.append(f"coverage:{artifact}:unverified")
                # Per-source subsets of `unfinished`, written only for coverage runs so that
                # the decision bytes of every other run stay as they were.
                body.update(
                    coverage=_coverage_counts(coverage_counts or {}, ledger),
                    coverage_unfinished=sorted(set(coverage_unfinished)),
                    file_download_unfinished=sorted(set(file_download_unfinished)),
                )
            contract = [r for r in criteria.rules if r.producer == CONTRACT_PRODUCER]
            if (
                contract_unfinished or contract_planner_claim is not None
                or contract_counts is not None
            ) and not contract:
                raise ValueError("contract arguments require a contract_ledger criterion")
            if contract_planner_claim not in (None, *CONTRACT_PLANNER_CLAIMS):
                raise ValueError("contract_planner_claim must be binding or advisory")
            planner_claim = "binding"
            if contract:
                facts = _contract_facts(db, run, cutoff, criteria, proposed=_proposed or ())
                if facts["planner_claim"] is not None:
                    planner_claim = facts["planner_claim"]
                    if contract_planner_claim not in (None, planner_claim):
                        raise ValueError("contract_planner_claim differs from the frozen catalog")
                if facts["ok"]:
                    if contract_unfinished is not None and sorted(set(contract_unfinished)) != (
                        sorted(facts["unfinished"])
                    ):
                        raise ValueError("contract_unfinished differs from the receipts")
                    if contract_counts is not None and (
                        _contract_counts(contract_counts) != facts["counts"]
                    ):
                        raise ValueError("contract_counts differ from the receipts")
                else:
                    # Unreproducible or missing receipts never verify a contract rule.
                    for artifact in CONTRACT_ARTIFACTS:
                        body["validations"][artifact] = (
                            "missing" if body["validations"].get(artifact) == "missing"
                            else "invalid"
                        )
                        body["selected"].pop(artifact, None)
                contract_unfinished = list(facts["unfinished"])
                # Written for contract runs only, so every other run's decision bytes stay. The
                # file-download list is written too, so a reader can attribute that reason.
                body.update(
                    contract=facts["counts"],
                    contract_unfinished=sorted(set(contract_unfinished)),
                    file_download_unfinished=sorted(set(file_download_unfinished)),
                )
            else:
                contract_unfinished = []
            if unfinished or file_download_unfinished or coverage_unfinished or contract_unfinished:
                body.update(
                    assessment="incomplete",
                    reason=(
                        "required_work_unfinished" if unfinished
                        else "file_download_unfinished" if file_download_unfinished
                        else "coverage_unfinished" if coverage_unfinished
                        else "contract_unfinished"
                    ),
                    unfinished=sorted(
                        set(unfinished) | set(file_download_unfinished)
                        | set(coverage_unfinished) | set(contract_unfinished)
                    ),
                )
            if (
                status == "completed"
                and planner_outcome == "incomplete"
                and body["assessment"] == "complete"
            ):
                if contract and planner_claim == "advisory":
                    # The operator froze the catalog as the whole objective and every item
                    # closed: the planner's claim is recorded and published, not applied.
                    body.update(planner_claim="incomplete_not_applied")
                else:
                    # The planner gave up or reported a missing deliverable: its COMPLETE ends
                    # the run but does not establish the objective (no mechanical evidence).
                    body.update(assessment="incomplete", reason="planner_reported_incomplete")
            outcome = settled_objective_outcome(status, body["assessment"], stop_reason)
            body.update(
                id=key,
                run=run,
                criteria_hash=criteria_hash,
                cutoff=cutoff,
                version=version,
                status=status,
                stop_reason=stop_reason,
                objective_outcome=outcome,
            )
            if _proposed is not None:
                return body
            encoded = canonical(body)
            old = db.execute("SELECT body FROM decisions WHERE id=?", (key,)).fetchone()
            if old is None:
                db.execute("INSERT INTO decisions VALUES(?,?,?,?)", (key, run, "", encoded))
                db.execute("UPDATE runs SET cutoff=?,current=? WHERE run=?", (cutoff, key, run))
            elif key not in chain:
                raise IntegrityError("settlement id belongs to another run")
            elif old[0] != encoded:
                db.execute("INSERT INTO alerts VALUES(?,?,?)", (run, key, "divergent settlement"))
            else:
                return next(iter(chain.values()))
        if old:
            raise IntegrityError("divergent settlement; original preserved")
        return body

    def _reader(self):
        return closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True))

    def read(self, run, decision=None):
        from base_harness.run_db import RunDB

        with RunDB(self.path).connect() as db:
            if not db.in_transaction:
                db.execute("BEGIN")
            chain = _decision_chain(db, run)
            return chain.get(decision) if decision is not None else next(iter(chain.values()), None)

    def open_receipt(self, run, seq):
        with self._reader() as db:
            row = db.execute(
                "SELECT data,claimed FROM receipts WHERE run=? AND seq=?", (run, seq)
            ).fetchone()
            if row is None:
                raise KeyError(seq)
            if digest(row[0]) != row[1]:
                raise IntegrityError("receipt digest mismatch")
            return row[0]

    def receipt_history(self, run):
        """Metadata only; includes submissions after cutoff without reopening their bytes."""
        with self._reader() as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT seq,artifact,origin,attempt,claimed AS sha256,completed,disposition "
                "FROM receipts WHERE run=? ORDER BY seq",
                (run,),
            )
            return [dict(row) for row in rows]

    def correct(self, run, parent, *, reason, assessment, run_credentials: Sequence[str] = ()):
        """Mask supplied run credentials before deriving the correction ID and publishing."""
        if (
            not isinstance(reason, str)
            or not reason.strip()
            or assessment not in ("complete", "incomplete")
        ):
            raise ValueError("correction requires a reason and assessment")
        from base_harness.redaction import MASK, run_credential_pattern, sanitize_output_text
        from base_harness.types import EngineStopReason

        reason = sanitize_output_text(reason.strip())
        if pattern := run_credential_pattern(run_credentials):
            reason = pattern.sub(MASK, reason)
        if len(reason.encode()) > 4096:
            raise ValueError("correction reason exceeds limit")
        key = identity([run, parent, VERSION, reason, assessment])
        with self._tx() as db:
            chain = _decision_chain(db, run)
            current = next(iter(chain), None)
            if key in chain:
                return {"decision": chain[key], "current": current, "conflict": False}
            if current != parent or not parent:
                return {"decision": None, "current": current, "conflict": True}
            body = chain[parent]
            if assessment == "complete" and body.get("unfinished"):
                raise ValueError("cannot mark unfinished mandatory work complete")
            if assessment == "complete" and unverified_guarded_rules(
                db.execute("SELECT criteria FROM runs WHERE run=?", (run,)).fetchone()[0], body
            ):
                raise ValueError("cannot mark unverified coverage complete")
            if (
                assessment == "complete"
                and body["stop_reason"] == EngineStopReason.PLANNER_ROUND_BUDGET
            ):
                raise ValueError("cannot mark an unfinished planner round complete")
            body.update(id=key, parent=parent, reason=reason, assessment=assessment)
            if body["status"] == "completed":
                body["objective_outcome"] = "achieved" if assessment == "complete" else "incomplete"
            db.execute("INSERT INTO decisions VALUES(?,?,?,?)", (key, run, parent, canonical(body)))
            db.execute("UPDATE runs SET current=? WHERE run=? AND current=?", (key, run, parent))
            from base_harness.run_db import publish_correction

            publish_correction(db, run, body)
            return {"decision": body, "current": key, "conflict": False}
