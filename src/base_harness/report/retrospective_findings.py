"""Passive findings accounting over decoded public report revisions."""

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import parse_qsl, unquote, urlsplit

from base_harness.redaction import MASK, is_sensitive_name, mask_url, sanitize_output_text

from .reporter import DEFAULT_QUOTE_FIELD, PointerError, resolve_revision_pointer
from .revision_view import _PLACEHOLDERS

_THREE = "GET query / SQLite JSON rows / single-quote error + input validation / 3 sets"
_BLIND = (
    "Boolean-only blind SQLi differential: three baseline, true-predicate, "
    "false-predicate, and restoration samples; no timing, UNION, error, stacked, "
    "destructive, or out-of-band probes"
)
_BLIND_CODE = "BOOLEAN_BLIND_SQLI_INSUFFICIENT_OR_CONFLICTING_EVIDENCE"
# Codes written by the plan-scoped general verifier. Each is validated individually below.
_SCOPE_EXCEEDED = "PLAN_SCOPE_EXCEEDED"
_CONTRACT = "PROFILE_CONTRACT_MISMATCH"
_PRIOR_PROBE = "PRIOR_PROBE_OUTSIDE_PLAN"
_PRIOR_PLAN = "CONFLICTING_PRIOR_PLAN"
_SCOPED_CODES = {_SCOPE_EXCEEDED, _CONTRACT, _PRIOR_PROBE, _PRIOR_PLAN}
_CODES = {
    "INCOMPLETE_TEST", "NOT_OBSERVABLE", "CONFLICTING", "SUSPECTED_UNCONFIRMED", _BLIND_CODE,
    *_SCOPED_CODES,
}
_UNKNOWN = "not_derivable_from_public_record"
_INCONSISTENT = "record_evidence_inconsistent"
_MISSING = "missing_error_or_truncated_http_response"
_UNSTABLE = "auth_cache_or_session_instability"
_NON_OBJECT = "non_json_or_non_object_response"
_ROWS = "incompatible_response_contract_missing_rows"
_CONFLICT = "conflicting_or_unconfirmed_behavior"
_COUNT_RATIONALE = "baseline→mutation→restoration 3세트(9건) 필요"
_ROWS_RATIONALE = "정상 업무 기준에 비어 있지 않은 rows 필요"
_BASELINE_RATIONALE = "baseline URL needs exactly one nonempty parameter and no fragment"
_INVALID_URL = "baseline_url_or_parameter_invalid"
# Rationale prefixes duplicated from tools/builtin/sqli (report must not import tools).
_MISMATCH_STABLE = "정상 기준·복원 응답 6건이 모두 이 프로필의 JSON rows 계약과 다름"
_MISMATCH_UNSTABLE = (
    "정상 기준 응답이 이 프로필의 JSON rows 계약과 다르지만 기준·복원 응답 6건의 형태가 섞여 있음"
)
# Fixed public vocabulary for baseline key summaries (mirrors tools/builtin/sqli/scope.py).
# Other key names can be customer-specific or sensitive and are only counted.
_SUMMARY_KEYS = frozenset({
    "code", "count", "data", "engine", "error", "errors", "items", "layer", "message",
    "meta", "next", "ok", "page", "records", "result", "results", "rows", "status",
    "success", "total",
})
_REDACTION_MARKERS = ("[redacted]", "[masked]")
_PREVIEW_CAP = 30  # tools/builtin/sqli/scope.PREVIEW_LIMIT
_SQLITE_ERROR = re.compile(r'(unrecognized token: .+|near ".+": syntax error)')
_UNSTABLE_CONTRACT = "inconsistent_baseline_response_contract"
_PRIOR_PROBE_LINKED = "prior_probe_outside_plan_linked"
_PRIOR_PLAN_LINKED = "candidate_conflict_linked"
_UNRECOGNIZED = "unrecognized_reason_code_shape"
_BASELINES = (0, 2, 3, 5, 6, 8)
_PLAN_ID = re.compile(r"sqli-plan:[A-Za-z0-9_.-]{1,95}")


def _text(value):
    return (isinstance(value, str) and bool(value.strip())
            and all(marker not in value.lower() for marker in (MASK, "[redacted]", "[path]")))


def _label(value):
    return (_text(value) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}", value)
            and not is_sensitive_name(value) and sanitize_output_text(value) == value)


def _rows(doc, key):
    value = doc.get(key)
    return value if isinstance(value, list) else []


def _index(rows, key):
    index = {}
    for row in rows:
        if isinstance(row, dict) and _text(identity := row.get(key)):
            index[identity] = row if identity not in index else None
    return index


def _refs(finding):
    """Match reporter enrichment identity; notes are descriptive."""
    refs = finding.get("evidence") if isinstance(finding, dict) else None
    if not isinstance(refs, list):
        return None
    result = []
    for ref in refs:
        if not isinstance(ref, dict) or not _text(ref.get("call_id")):
            return None
        key = (ref["call_id"], ref.get("field", ""), ref.get("quote", ""))
        if not all(isinstance(part, str) for part in key):
            return None
        result.append(key)
    return result


def _scope_matches(record, row):
    return all(_text(record.get(k)) and record[k] == row.get(k)
               for k in ("run_id", "intent_id", "worker_run_id"))


def _citation_fields(row):
    field, quote = row.get("field", ""), row.get("quote", "")
    if not isinstance(field, str) or not isinstance(quote, str):
        return None
    return field or (DEFAULT_QUOTE_FIELD if quote else ""), quote


def _citation_proof(ref, snapshot, outcome):
    """Return whether an accepted snapshot proves this specific public citation."""
    _, field, quote = ref
    field = field or (DEFAULT_QUOTE_FIELD if quote else "")
    if not field:
        return True
    keys = (_citation_fields(snapshot), _citation_fields(outcome))
    if None in keys:
        return False
    if any(
        (recorded_field and recorded_field != field)
        or (quote and recorded_quote and recorded_quote != quote)
        for recorded_field, recorded_quote in keys
    ):
        return False
    if not any(f == field and (not quote or q == quote) for f, q in keys):
        return None
    try:
        value = resolve_revision_pointer(snapshot["masked_transaction"], field)
    except PointerError:
        return False
    if not quote:
        return True
    if not isinstance(value, str) or not _PLACEHOLDERS.sub("", quote).strip():
        return False
    first = value.find(quote)
    unique = first >= 0 and value.find(quote, first + 1) < 0
    span = snapshot.get("quote_span")
    if span is None:
        return unique
    if not isinstance(span, dict) or span.get("unit") != "codepoint":
        return False
    start, end = span.get("start"), span.get("end")
    return (
        type(start) is int and type(end) is int
        and 0 <= start < end <= len(value) and value[start:end] == quote
        and (unique or span.get("source") == "explicit")
    )


class _Links:
    """Index only snapshots authorized by this record's links in this revision."""

    def __init__(self, record, snapshots, outcomes=()):
        self.bound = {}
        self.accepted = defaultdict(list)
        self.rejected = set()
        self.ambiguous = set()
        self.empty = set()
        self.incomplete_edges = set()
        self.uncertain_transactions = set()
        ids = record.get("snapshot_ids")
        self.complete = isinstance(ids, list)
        if not self.complete:
            self.incomplete_edges.add(None)
        edges = [(sid, None) for sid in ids] if self.complete else []
        for outcome in outcomes:
            if not (_scope_matches(record, outcome) and _text(outcome.get("transaction_id"))):
                continue
            if outcome.get("accepted") is True and _text(outcome.get("snapshot_id")):
                edges.append((outcome["snapshot_id"], outcome))
            elif outcome.get("accepted") is False and (key := _citation_fields(outcome)):
                self.rejected.add((outcome["transaction_id"], *key))

        for sid, outcome in edges:
            accepted_tx = outcome["transaction_id"] if outcome is not None else None
            snap = snapshots.get(sid) if _text(sid) else None
            if snap is None or not _scope_matches(record, snap):
                self.complete = False
                self.incomplete_edges.add(accepted_tx)
                continue
            txid, tx = snap.get("transaction_id"), snap.get("masked_transaction")
            if txid == "" and tx == {} and accepted_tx is None:
                if _text(snap.get("call_id")):
                    self.empty.add(snap["call_id"])
                elif len(ids) == 1:
                    # Older projections omit call_id on the single empty snapshot.
                    refs = _refs(record.get("finding", {}))
                    if refs and len(refs) == 1:
                        self.empty.add(refs[0][0])
                continue
            if not _text(txid) or not isinstance(tx, dict) or not tx:
                self.complete = False
                self.incomplete_edges.add(accepted_tx)
                continue
            if accepted_tx is not None and txid != accepted_tx:
                self.ambiguous.add(accepted_tx)
                continue
            invalid_identity = (
                snap.get("call_id", txid) != txid
                or tx.get("transaction_id", txid) != txid
                or tx.get("run_id", record["run_id"])
                not in (record["run_id"], record["worker_run_id"])
            )
            conflicting = txid in self.bound and self.bound[txid] != tx
            if invalid_identity or conflicting:
                self.ambiguous.add(txid)
            if conflicting or (invalid_identity and outcome is None):
                self.uncertain_transactions.add(txid)
            self.bound[txid] = tx
            if outcome is not None and not invalid_identity:
                self.accepted[txid].append((snap, outcome))

    def resolution_incomplete(self, call):
        # A bad acceptance for this call is known invalid. Missing or unrelated
        # links, conflicting records, and a blocked valid acceptance are uncertain.
        return (
            any(tx != call for tx in self.incomplete_edges)
            or call in self.uncertain_transactions
            or call in self.accepted
        )

    def proves(self, ref):
        call, field, quote = ref
        key = call, field or (DEFAULT_QUOTE_FIELD if quote else ""), quote
        proofs = [_citation_proof(ref, snap, outcome) for snap, outcome in self.accepted[call]]
        if any(proof is True for proof in proofs):
            return True
        if None in proofs and key not in self.rejected:
            return None
        return False

    def resolve(self, call, later):
        if not self.complete or call in self.ambiguous:
            return None, "ambiguous"
        if call in self.bound:
            return self.bound[call], "original"
        if not later.complete or call in later.ambiguous:
            return None, "ambiguous"
        if call in later.bound:
            return later.bound[call], "accepted" if call in later.accepted else "linked"
        return None, "unbound" if call in self.empty else "ambiguous"


def _reference(tx, worker):
    """Return a public reference origin, False for a direct record, None if indeterminate."""
    if "reference" not in tx:
        if not isinstance(tx.get("request"), dict) or tx.get("source") == "reference":
            return None
        return False
    ref = tx["reference"]
    if not isinstance(ref, dict):
        return None
    origin = (ref.get("source_worker_run_id"), ref.get("source_transaction_id"))
    if (all(_text(value) for value in origin) and origin[0] != worker
            and ref.get("kind", "read_only_reference") == "read_only_reference"
            and tx.get("source", "reference") == "reference"):
        return origin
    return None


@dataclass
class _Citations:
    total: int = 0
    unbound: int = 0
    accepted: int = 0
    added_refs: int = 0
    refs_known: bool = True
    bindings_known: bool = True
    resolutions_known: bool = True
    enrichment_known: bool = True
    origins_known: bool = True
    extra_origins_known: bool = True
    origins: dict = field(default_factory=dict)
    extra_origins: dict = field(default_factory=dict)

    def collect(self, original, current, links, later, worker):
        if original is None:
            self.refs_known = self.bindings_known = self.enrichment_known = False
            self.resolutions_known = False
            return None, False
        self.total += len(original)
        txs = []
        genuine_unbound = False
        for ref in original:
            call = ref[0]
            tx, status = links.resolve(call, later)
            if status == "unbound":
                self.unbound += 1
                genuine_unbound = True
            elif status == "ambiguous":
                self.bindings_known = False
                if (
                    not links.complete
                    or call in links.ambiguous
                    or later.resolution_incomplete(call)
                ):
                    self.resolutions_known = False
            elif status == "accepted":
                proof = later.proves(ref)
                if proof is None:
                    self.resolutions_known = False
                elif proof:
                    self.accepted += 1
            if tx is None:
                continue
            origin = _reference(tx, worker)
            key = worker, call
            if origin is None or self.origins.setdefault(key, origin) != origin:
                self.origins_known = False
            txs.append(tx)

        if current is None or Counter(original) - Counter(current or []):
            self.enrichment_known = False
        else:
            extras = Counter(current) - Counter(original)
            self.added_refs += extras.total()
            for call, _, _ in extras:
                tx = later.bound.get(call)
                if tx is None or call in later.ambiguous or not later.complete:
                    self.extra_origins_known = False
                    continue
                origin = _reference(tx, worker)
                key = worker, call
                if origin is None or self.extra_origins.setdefault(key, origin) != origin:
                    self.extra_origins_known = False
        return txs if len(txs) == len(original) else None, genuine_unbound

    def report(self, added, gate):
        def metric(value, known, reason, *, envelope=False):
            if gate:
                return {"value": None, "status": "not_recorded", "reason": gate}
            if not known:
                return {"value": None, "status": "not_derivable", "reason": reason}
            return {"value": value, "status": "observed"} if envelope else value

        return {
            "original_citations": {
                "original_evidence_refs_count": metric(
                    self.total, self.refs_known, "original_citations_unavailable"
                ),
                "original_unbound_citations_count": metric(
                    self.unbound, self.bindings_known, "original_binding_state_unavailable"
                ),
                "resolved_by_later_revision_count": metric(
                    self.accepted, self.resolutions_known, "original_binding_state_unavailable"
                ),
                "original_cited_reference_copy_transactions_unique": metric(
                    sum(bool(v) for v in self.origins.values()),
                    self.bindings_known and not self.unbound and self.origins_known,
                    "original_binding_or_reference_provenance_unavailable",
                    envelope=True,
                ),
            },
            "later_enrichment": {
                "added_snapshots_count": metric(
                    added, added is not None, "revision_snapshot_sets_unavailable"
                ),
                "auto_or_explicit_added_evidence_refs_count": metric(
                    self.added_refs, self.enrichment_known, "original_or_later_citation_set_unavailable"
                ),
                "enrichment_reference_copy_transactions_unique": metric(
                    sum(bool(v) for v in self.extra_origins.values()),
                    self.enrichment_known and self.extra_origins_known,
                    "later_binding_or_reference_provenance_unavailable",
                    envelope=True,
                ),
            },
        }


@dataclass
class _Location:
    endpoint: str
    pairs: list
    fragment: bool


def _location(raw):
    if not _text(raw) or mask_url(raw) != raw or any(c.isspace() for c in raw):
        return None
    try:
        url = urlsplit(raw)
        if url.scheme not in ("http", "https") or not url.hostname or url.username is not None:
            return None
        host = url.hostname.lower()
        host = f"[{host}]" if ":" in host else host
        port = url.port
        if port is not None and port != {"http": 80, "https": 443}[url.scheme]:
            host += f":{port}"
        endpoint = f"{url.scheme}://{host}{url.path or '/'}"
        decoded = unquote(endpoint)
        if (sanitize_output_text(decoded) != decoded or MASK in decoded or mask_url(decoded) != decoded
                or "|" in decoded or any(ord(c) < 32 for c in decoded)):
            return None
        return _Location(endpoint, parse_qsl(url.query, keep_blank_values=True), bool(url.fragment))
    except ValueError:
        return None


def _changed_keys(locations):
    queries = []
    for location in locations:
        query = defaultdict(list)
        for name, value in location.pairs:
            query[name].append(value)
        queries.append(query)
    first = queries[0]
    return {key for query in queries for key in first.keys() | query.keys()
            if first.get(key) != query.get(key)}


def _candidate(finding, requests, vid):
    unknown = {"candidate_key": f"unmerged_unknown:{vid}", "parameter_status": "not_derivable"}
    check = finding.get("check")
    target = _location(finding.get("target"))
    if not requests or not target or not _label(check):
        return unknown
    locations = [_location(request.get("url")) for request in requests]
    method = requests[0].get("method")
    if (not _label(method) or any(request.get("method") != method for request in requests)
            or any(loc is None or loc.endpoint != target.endpoint for loc in locations)):
        return unknown
    keys = _changed_keys(locations)
    status = "observed"
    if not keys:
        keys = {name for name, _ in target.pairs}
        status = "observed_from_target"
    if len(keys) != 1:
        return unknown
    param = keys.pop()
    if not _label(param):
        return unknown
    return {"candidate_key": f"{check}|{method}|{target.endpoint}|param:{param}",
            "parameter_status": status, "method": method, "endpoint": target.endpoint,
            "parameter": param, "check": check}


def _response(tx):
    """Describe only visible response facts. Absent fields differ from explicit HTTP failure."""
    response, execution = tx.get("response"), tx.get("execution")
    if "response" in tx and response is None:
        return _MISSING, None
    if isinstance(execution, dict) and _text(execution.get("error")):
        return _MISSING, None
    if not isinstance(response, dict):
        return _UNKNOWN, None
    body = response.get("body")
    if not isinstance(body, dict):
        return _UNKNOWN, None
    if body.get("truncated") is True:
        return "truncated", None
    if (body.get("truncated") is not False or body.get("state", "captured") != "captured"
            or not isinstance(execution, dict) or "error" not in execution
            or execution["error"] not in (None, "")):
        return _UNKNOWN, None
    status, headers = response.get("status"), response.get("headers")
    if type(status) is not int or not 100 <= status <= 599 or not isinstance(headers, list):
        return _UNKNOWN, None
    normalized = {}
    for h in headers:
        if (not isinstance(h, dict) or not _text(h.get("name")) or not isinstance(h.get("value"), str)
                or h["name"].lower() in normalized):
            return _UNKNOWN, None
        normalized[h["name"].lower()] = h["value"].lower()
    if (status in (401, 403, 407, 429) or 300 <= status < 400
            or "set-cookie" in normalized or "x-intermediary" in normalized):
        return _UNSTABLE, None
    cache, age = normalized.get("cache-control", ""), normalized.get("age", "0")
    if MASK in cache or MASK in age:
        return _UNKNOWN, None
    if "no-store" not in cache or age != "0":
        return _UNSTABLE, None
    body_text = body.get("text")
    if not isinstance(body_text, str) or MASK in body_text:
        return _UNKNOWN, None
    try:
        obj = json.loads(body_text)
    except RecursionError:
        return _UNKNOWN, None
    except ValueError:
        return _NON_OBJECT, None
    return ("object", obj) if isinstance(obj, dict) else (_NON_OBJECT, None)


def _baseline_parameters(target):
    """Names for which the archived target can satisfy the singleton value condition."""
    counts = Counter(key for key, _ in target.pairs)
    return {key for key, value in target.pairs if counts[key] == 1 and value}


def _request_shape(request, target, baseline_headers, *, mutation, parameters):
    """Constrain the possible parameter using only the current archived request."""
    if not isinstance(request, dict) or (loc := _location(request.get("url"))) is None:
        return _UNKNOWN
    headers, body = request.get("headers"), request.get("body")
    if (not isinstance(headers, list) or not isinstance(body, dict)
            or not isinstance(body.get("text"), str) or not _text(request.get("method"))):
        return _UNKNOWN
    if (body.get("truncated", False) is not False or MASK in body["text"]
            or any(not isinstance(h, dict) or not _text(h.get("name"))
                   or not isinstance(h.get("value"), str) or MASK in h["value"]
                   for h in headers)):
        return _UNKNOWN
    if (loc.endpoint != target.endpoint or loc.fragment or request["method"] != "GET"
            or body["text"] or (baseline_headers is not None and headers != baseline_headers)):
        return _CONFLICT
    if not mutation:
        return "consistent" if loc.pairs == target.pairs else _CONFLICT
    if len(loc.pairs) != len(target.pairs):
        return _CONFLICT
    changes = [
        (key, original, actual)
        for (key, original), (actual_key, actual) in zip(target.pairs, loc.pairs, strict=True)
        if key != actual_key or original != actual
    ]
    if len(changes) != 1 or [key for key, _ in loc.pairs] != [key for key, _ in target.pairs]:
        return _CONFLICT
    key, original, actual = changes[0]
    if key not in parameters or not actual.endswith("'") or actual[:-1] != original:
        return _CONFLICT
    parameters.intersection_update({key})
    return "consistent"


def _blind_conflict(txs, rationale):
    """Only a public discrepancy can support the recorded disagreement."""
    signatures = []
    for tx in txs:
        response, execution = tx.get("response"), tx.get("execution")
        if not isinstance(response, dict) or not isinstance(execution, dict):
            return _UNKNOWN
        status, body = response.get("status"), response.get("body")
        if (execution.get("error", True) not in (None, "") or type(status) is not int
                or not isinstance(body, dict) or body.get("truncated") is not False
                or not isinstance(body.get("text"), str) or MASK in body["text"]):
            return _UNKNOWN
        signatures.append((status, body["text"]))
    repeated_disagreement = any(len(set(signatures[i:i + 3])) > 1 for i in range(0, 12, 3))
    if rationale.startswith("Repeated ") and repeated_disagreement:
        return _CONFLICT
    if rationale.startswith("Restoration ") and signatures[:3] != signatures[9:]:
        return _CONFLICT
    if rationale.startswith("True and false predicates ") and signatures[3:6] != signatures[6:9]:
        return _CONFLICT
    return _UNKNOWN


def _samples(txs, target, reason):
    """Walk nine archived samples. Returns (diagnosis, None) on the first gap, else (None, objs)."""
    parameters = _baseline_parameters(target)
    objs, baseline_headers = [], None
    for index, tx in enumerate(txs):
        request = tx.get("request")
        shape = _request_shape(
            request, target, baseline_headers, mutation=index % 3 == 1, parameters=parameters,
        )
        if shape == _UNKNOWN:
            return _UNKNOWN, None
        if shape == _CONFLICT:
            return (shape if reason == "CONFLICTING" else _INCONSISTENT), None
        response, payload = _response(tx)
        if response == "truncated":
            return (_MISSING if reason == "NOT_OBSERVABLE" else _UNKNOWN), None
        if response == _UNKNOWN:
            return _UNKNOWN, None
        if response != "object":
            return (response if reason == "NOT_OBSERVABLE" else _INCONSISTENT), None
        if index == 0:
            baseline_headers = request["headers"]
        objs.append(payload)
    return None, objs


def _id_list(value, worker):
    """A run-qualified ID list written by the verifier, or None when it cannot be linked."""
    if (not isinstance(value, dict) or not _text(worker) or value.get("worker_run_id") != worker
            or type(value.get("count")) is not int
            or not isinstance(value.get("transaction_ids"), list)
            or not all(_text(i) for i in value["transaction_ids"])):
        return None
    return value


def _preview_consistent(value):
    """The verifier's convention: the first min(count, cap) distinct IDs, flagged when capped."""
    shown = value["transaction_ids"]
    count = value["count"]
    return (count >= 0 and len(shown) == min(count, _PREVIEW_CAP)
            and len(set(shown)) == len(shown)
            and (value.get("preview") is True) == (count > _PREVIEW_CAP))


def _baseline_keys(obj):
    known = sorted(k for k in obj if isinstance(k, str) and k in _SUMMARY_KEYS)
    return {"status": "observed", "value": known,
            "out_of_vocabulary_keys_count": len(obj) - len(known)}


def _tx_id(tx):
    value = tx.get("transaction_id") if isinstance(tx, dict) else None
    return value if _text(value) else None


def _sent_at(tx):
    execution = tx.get("execution") if isinstance(tx, dict) else None
    value = execution.get("sent_at") if isinstance(execution, dict) else None
    if not isinstance(value, str) or MASK in value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _assessment(collection):
    value = collection.get("assessment") if isinstance(collection, dict) else None
    verdict = value.get("verdict") if isinstance(value, dict) else None
    return verdict if isinstance(verdict, str) and verdict in ("PASS", "FAIL", "REVIEW") else None


def _plan_ref(collection, worker):
    """(worker_run_id, plan_id) only when the collection is qualified by this record's worker."""
    if not isinstance(collection, dict) or not _text(worker):
        return None
    plan_id = collection.get("plan_id")
    if collection.get("worker_run_id") != worker or not isinstance(plan_id, str):
        return None
    return (worker, plan_id) if _PLAN_ID.fullmatch(plan_id) else None


def _plan_window(collection, worker, window):
    """Plan provenance for the cited window: None when proven, else _UNKNOWN or _INCONSISTENT.

    Requires a run-qualified plan reference and post-plan accounting. Missing provenance is
    unknown; ordered IDs or counts that disagree with the cited records are inconsistent.
    """
    if _plan_ref(collection, worker) is None:
        return _UNKNOWN
    accounting = collection.get("accounting")
    recorded = _id_list(accounting.get("recorded_after_plan"), worker) if isinstance(
        accounting, dict) else None
    if recorded is None:
        return _UNKNOWN
    ids = [_tx_id(tx) for tx in window]
    if None in ids:
        return _UNKNOWN
    if len(set(ids)) != len(ids):
        return _INCONSISTENT  # a repeated citation is not a second transaction
    shown = recorded["transaction_ids"]
    if (not _preview_consistent(recorded) or recorded["count"] != len(ids)
            or ids[:len(shown)] != shown):
        return _INCONSISTENT
    return None


def _canonical_headers(headers):
    """Same normal form as tools/builtin/sqli/scope.canonical_headers; None if unprovable."""
    if not isinstance(headers, list):
        return None
    pairs = []
    for header in headers:
        if not isinstance(header, dict):
            return None
        name, value = header.get("name"), header.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            return None
        if MASK in value or any(marker in value.lower() for marker in _REDACTION_MARKERS):
            return None
        pairs.append((name.lower(), value))
    # Stable sort by name only: repeated values of one field keep their order.
    return sorted(pairs, key=lambda pair: pair[0])


def _comparable_headers(txs, other):
    """Visible first-request headers: False if they differ, None if masked or malformed.

    Equal visible headers are necessary but not sufficient; the verifier's own
    comparable_conditions claim (which also requires attested credential capture) must hold.
    """
    try:
        mine = _canonical_headers(txs[0]["request"]["headers"])
        theirs = _canonical_headers(other[0]["request"]["headers"])
    except (KeyError, IndexError, TypeError):
        return None
    if mine is None or theirs is None:
        return None
    return mine == theirs


def _supports(assessed, window, objs):
    """Whether nine archived samples support a decisive assessment (True/False/None)."""
    try:
        statuses = [tx["response"]["status"] for tx in window]
    except (KeyError, TypeError):
        return None
    rows = objs[0].get("rows")
    if not isinstance(rows, list) or not rows:
        return False
    for start in (0, 3, 6):
        for index in (start, start + 2):
            if statuses[index] != 200 or objs[index] != objs[0]:
                return False
    mutations = [(statuses[i], json.dumps(objs[i], sort_keys=True)) for i in (1, 4, 7)]
    if len(set(mutations)) != 1:
        return False
    status, doc = statuses[1], objs[1]
    if assessed == "FAIL":
        error = doc.get("error")
        if (status == 500 and doc.get("engine") == "sqlite3" and isinstance(error, str)
                and _SQLITE_ERROR.fullmatch(error)):
            return True
        # A DBMS fingerprint FAIL is decided by the verifier's signature table, which the
        # report layer does not import; it cannot be confirmed here. Anything else is generic.
        if status in (400, 500) and any(
                isinstance(doc.get(k), str) and doc[k] for k in ("error", "message")):
            return None
        return False
    if assessed == "PASS":
        if status == 400 and doc.get("layer") == "application_validation":
            return True
        mutated = doc.get("rows")
        return (status == 200 and set(doc) == {"rows"} and isinstance(mutated, list)
                and mutated in (rows, []))
    return None


def _probe_tail(collection, worker, window, tail, target):
    """Cited pre-plan probes: listed, disjoint from the window, sent before it, quote-shaped."""
    probes = _id_list(collection.get("prior_probe_transactions"), worker)
    pre = _id_list(collection.get("pre_plan_transactions"), worker)
    if probes is None or pre is None:
        return _UNKNOWN
    cited = probes.get("cited_in_evidence")
    if type(cited) is not int:
        return _UNKNOWN
    if (cited != len(tail) or cited > probes["count"] or probes["count"] > pre["count"]
            or not _preview_consistent(probes) or not _preview_consistent(pre)):
        return _INCONSISTENT
    window_ids = {_tx_id(tx) for tx in window}
    start = _sent_at(window[0])
    parameters = _baseline_parameters(target)
    listed, listed_pre = set(probes["transaction_ids"]), set(pre["transaction_ids"])
    seen = set()
    for tx in tail:
        tid = _tx_id(tx)
        request = tx.get("request")
        loc = _location(request.get("url")) if isinstance(request, dict) else None
        if tid is None or loc is None:
            return _UNKNOWN
        if tid in window_ids or tid in seen:
            return _INCONSISTENT
        seen.add(tid)
        for ids, full in ((listed, len(listed) == probes["count"]),
                          (listed_pre, len(listed_pre) == pre["count"])):
            if tid not in ids:
                return _INCONSISTENT if full else _UNKNOWN
        if (request.get("method") != "GET" or loc.endpoint != target.endpoint
                or not any(k in parameters and "'" in v for k, v in loc.pairs)):
            return _INCONSISTENT
        sent = _sent_at(tx)
        if sent is None or start is None:
            return _UNKNOWN
        if sent >= start:
            return _INCONSISTENT
    return None


def _claimed_conflicts(collection, assessed):
    """Prior plans the record claims as comparable and contradictory; None if malformed."""
    candidate = collection.get("candidate")
    prior = candidate.get("prior_plans") if isinstance(candidate, dict) else None
    if not isinstance(prior, list):
        return None
    claimed = []
    for entry in prior:
        if not isinstance(entry, dict):
            return None
        if entry.get("comparable_conditions") is not True:
            continue
        ref, assessment = entry.get("plan_ref"), entry.get("assessment")
        verdict = assessment.get("verdict") if isinstance(assessment, dict) else None
        if (not isinstance(ref, dict) or not _text(ref.get("worker_run_id"))
                or not isinstance(ref.get("plan_id"), str)
                or not _PLAN_ID.fullmatch(ref["plan_id"]) or not isinstance(verdict, str)):
            return None
        if verdict in ("PASS", "FAIL") and verdict != assessed:
            claimed.append(((ref["worker_run_id"], ref["plan_id"]), verdict))
    return claimed


def _peer_supports(peer, verdict):
    """Whether a linked peer's own archived records support its asserted assessment."""
    peer_finding, peer_txs, peer_worker = peer
    collection = peer_finding.get("collection")
    if _assessment(collection) != verdict:
        return False
    target = _location(peer_finding.get("target"))
    if not peer_txs or len(peer_txs) < 9 or target is None:
        return None
    if _plan_window(collection, peer_worker, peer_txs[:9]) is not None:
        return None
    diagnosis, objs = _samples(peer_txs[:9], target, "")
    if diagnosis:
        return None
    return _supports(verdict, peer_txs[:9], objs)


def _conflict(finding, window, assessed, peers, links):
    collection = finding["collection"]
    claimed = _claimed_conflicts(collection, assessed)
    if claimed is None:
        return _UNKNOWN
    if not claimed:
        return _INCONSISTENT
    outcome = _UNKNOWN
    for key, verdict in claimed:
        peer = peers.get(key)
        if peer is None:
            continue
        if peer[0].get("target") != finding.get("target"):
            return _INCONSISTENT
        support = _peer_supports(peer, verdict)
        if support is False:
            return _INCONSISTENT
        if support is None:
            continue
        same = _comparable_headers(window, peer[1])
        if same is False:
            return _INCONSISTENT
        if same:
            outcome = _PRIOR_PLAN_LINKED
            links.append(key)
    return outcome


def _scoped(reason, finding, txs, details, worker, peers, links):
    """Validate one plan-scoped reason code against its own archived evidence."""
    target = _location(finding.get("target"))
    collection = finding.get("collection")
    if target is None or not isinstance(collection, dict):
        return _UNKNOWN
    count = len(txs)
    if reason == _SCOPE_EXCEEDED:
        if count <= 9:
            return _INCONSISTENT
        gap = _plan_window(collection, worker, txs)
        if gap:
            return gap
        locations = []
        for tx in txs:
            request = tx.get("request")
            locations.append(_location(request.get("url")) if isinstance(request, dict) else None)
        if any(loc is None for loc in locations):
            return _UNKNOWN
        if any(loc.endpoint != target.endpoint for loc in locations):
            return _INCONSISTENT
        states = [_response(tx)[0] for tx in txs]
        details["incomplete_responses_within_contaminated_set"] = (
            None if _UNKNOWN in states else sum(s in (_MISSING, "truncated") for s in states)
        )
        return "sample_scope_contamination"

    if target.fragment or not _baseline_parameters(target) or count < 9:
        return _INCONSISTENT
    window, tail = txs[:9], txs[9:]
    if reason == _CONTRACT and tail:
        return _INCONSISTENT
    if reason == _PRIOR_PROBE and not tail:
        return _UNKNOWN  # no cited pre-plan record: provenance is absent, not contradicted
    gap = _plan_window(collection, worker, window)
    if gap:
        return gap
    diagnosis, objs = _samples(window, target, reason)
    if diagnosis:
        return diagnosis
    details["observed_baseline_json_keys"] = _baseline_keys(objs[0])
    statuses = [tx["response"]["status"] for tx in window]
    rows = objs[0].get("rows")

    if reason == _CONTRACT:
        if isinstance(rows, list) or statuses[0] != 200:
            return _INCONSISTENT
        stable = all(statuses[i] == 200 and not isinstance(objs[i].get("rows"), list)
                     and set(objs[i]) == set(objs[0]) for i in _BASELINES)
        rationale = finding.get("rationale", "")
        if rationale.startswith(_MISMATCH_STABLE):
            return _ROWS if stable else _INCONSISTENT
        if rationale.startswith(_MISMATCH_UNSTABLE):
            return _INCONSISTENT if stable else _UNSTABLE_CONTRACT
        return _UNKNOWN

    # Both remaining codes downgrade a decisive assessment of a well-formed nine-sample set.
    if not isinstance(rows, list) or not rows:
        return _INCONSISTENT
    assessed = _assessment(collection)
    if assessed is None:
        return _UNKNOWN
    if assessed == "REVIEW":
        return _INCONSISTENT
    support = _supports(assessed, window, objs)
    if support is not True:
        return _UNKNOWN if support is None else _INCONSISTENT
    if tail or reason == _PRIOR_PROBE:
        gap = _probe_tail(collection, worker, window, tail, target)
        if gap:
            return gap
    if reason == _PRIOR_PROBE:
        return _PRIOR_PROBE_LINKED
    return _conflict(finding, window, assessed, peers, links)


def _diagnose(finding, txs, details, worker=None, peers=None, links=None):
    reason = finding.get("reason_code")
    if _text(reason) and reason not in _CODES:
        return _UNRECOGNIZED
    verdict = finding.get("verdict")
    if reason in _SCOPED_CODES and verdict != "REVIEW":
        # All four plan-scoped codes describe REVIEW; any other verdict contradicts the record.
        return _INCONSISTENT
    profile = finding.get("limitations")
    rationale = finding.get("rationale")
    if (txs is None or verdict not in ("REVIEW", "PASS", "FAIL") or not isinstance(profile, list)
            or not all(isinstance(item, str) for item in profile) or not isinstance(reason, str)
            or MASK in reason or not isinstance(rationale, str)):
        return _UNKNOWN
    if any(MASK in item for item in profile) or MASK in rationale:
        return _UNKNOWN
    if reason in _SCOPED_CODES:
        if _THREE not in profile or _BLIND in profile:
            return _INCONSISTENT
        details["expected_profile_sample_count"] = 9
        return _scoped(reason, finding, txs, details, worker, peers or {},
                       links if links is not None else [])
    if verdict != "REVIEW":
        if any(isinstance(resp := tx.get("response"), dict)
               and isinstance(body := resp.get("body"), dict) and body.get("truncated") is True
               for tx in txs):
            return _UNKNOWN
        return "non_review_verdict_shape_not_applicable"
    if _THREE not in profile and _BLIND not in profile:
        return "unmatched_or_non_profile_review_shape"
    if _THREE in profile and _BLIND in profile:
        return _UNKNOWN

    blind = _BLIND in profile
    expected = 12 if blind else 9
    count = len(txs)
    details["expected_profile_sample_count"] = expected
    if count != expected:
        if not blind and rationale in (_ROWS_RATIONALE, _BASELINE_RATIONALE):
            return _INCONSISTENT
        if reason != (_BLIND_CODE if blind else "INCOMPLETE_TEST"):
            return _INCONSISTENT
        if count > expected:
            states = [_response(tx)[0] for tx in txs]
            details["incomplete_responses_within_contaminated_set"] = (
                None if _UNKNOWN in states else sum(s in (_MISSING, "truncated") for s in states)
            )
            return "sample_scope_contamination"
        return "sample_count_shortfall"
    if blind:
        if reason != _BLIND_CODE:
            return _INCONSISTENT
        return _blind_conflict(txs, rationale)

    target = _location(finding.get("target"))
    if target is None:
        return _UNKNOWN
    if rationale == _COUNT_RATIONALE:
        return _INCONSISTENT
    parameters = _baseline_parameters(target)
    if target.fragment or not parameters:
        return (_INVALID_URL if reason == "INCOMPLETE_TEST" and rationale != _ROWS_RATIONALE
                else _INCONSISTENT)
    if rationale == _BASELINE_RATIONALE:
        # The verifier's selected parameter is not archived. A plausible key or
        # matching sample sequence does not prove it selected a valid key.
        return _UNKNOWN

    diagnosis, objs = _samples(txs, target, reason)
    if diagnosis:
        return diagnosis
    obj = objs[0]
    details["observed_baseline_json_keys"] = _baseline_keys(obj)
    rows = obj.get("rows")
    if not isinstance(rows, list) or not rows:
        return _ROWS if reason == "INCOMPLETE_TEST" else _INCONSISTENT
    return _CONFLICT if reason in ("CONFLICTING", "SUSPECTED_UNCONFIRMED") else _INCONSISTENT


def _assessment_status(group_rows, pairs):
    """Candidate-level disagreement from every record, independent of completion order.

    "disputed" and its FAIL list come only from verified comparison pairs (a record whose
    conflict was linked to a peer under comparable conditions). Other differing decisive
    assessments are disclosed without implicating any record.
    """
    decisive = {}
    for row in group_rows:
        value = row["original_assessment"] or row["verdict"]
        if value in ("PASS", "FAIL"):
            decisive.setdefault(value, []).append(row["vulnerability_id"])
    verdicts = {row["vulnerability_id"]: row["verdict"] for row in group_rows}
    if pairs:
        involved = sorted({vid for pair in pairs for vid in pair})
        return {
            "status": "disputed",
            "verified_conflict_pairs": [list(pair) for pair in pairs],
            "decisive_assessments": {k: decisive.get(k, []) for k in ("PASS", "FAIL")},
            "published_fail_records_disputed": [v for v in involved if verdicts.get(v) == "FAIL"],
        }
    if len(decisive) < 2:
        return {"status": "no_disagreement_observed"}
    return {
        "status": "differing_results_comparability_not_established",
        "decisive_assessments": {k: decisive[k] for k in ("PASS", "FAIL")},
        "published_fail_records_disputed": [],
    }


def _verified_pairs(rows):
    """(record, peer record) identities from each verified conflict link."""
    by_ref = {}
    for row in rows:
        ref = row["plan_ref"]
        if ref:
            key = (ref["worker_run_id"], ref["plan_id"])
            by_ref[key] = None if key in by_ref else row
    pairs = []
    for row in rows:
        for key in row.pop("_conflict_links", ()):
            peer = by_ref.get(key)
            if peer is not None and peer["candidate_key"] == row["candidate_key"]:
                pair = tuple(sorted((row["vulnerability_id"], peer["vulnerability_id"])))
                if pair not in pairs:
                    pairs.append(pair)
    return pairs


def _groups(rows, archived):
    pairs = _verified_pairs(rows)
    groups = {}
    members = defaultdict(list)
    unknown = 0
    for row in rows:
        key = row["candidate_key"]
        members[key].append(row)
        group = groups.setdefault(key, {
            k: row[k] for k in ("candidate_key", "check", "method", "endpoint", "parameter", "parameter_status")
            if k in row
        })
        group.setdefault("vulnerability_ids", []).append(row["vulnerability_id"])
        counts = group.setdefault("verdict_counts", dict.fromkeys(("PASS", "REVIEW", "FAIL"), 0))
        if row["verdict"] in counts:
            counts[row["verdict"]] += 1
        group["finding_records_count"] = len(group["vulnerability_ids"])
        diagnoses = group.setdefault("diagnoses", [])
        if row["evidence_shape_diagnosis"] not in diagnoses:
            diagnoses.append(row["evidence_shape_diagnosis"])
        unknown += row["parameter_status"] == "not_derivable"
    for key, group in groups.items():
        group_rows = members[key]
        refs = {(r["plan_ref"]["worker_run_id"], r["plan_ref"]["plan_id"])
                for r in group_rows if r["plan_ref"]}
        unqualified = sum(r["plan_ref"] is None for r in group_rows)
        # Worker runs, plans and finding records are different units; report each.
        group["worker_runs_count"] = len({w for w, _ in refs}) if not unqualified else None
        group["plans_count"] = len(refs) if not unqualified else None
        group["records_without_run_qualified_plan_ref"] = unqualified
        vids = {r["vulnerability_id"] for r in group_rows}
        group["assessment_comparison"] = _assessment_status(
            group_rows, [p for p in pairs if set(p) <= vids]
        )
    return {
        "finding_records_total": len(rows) if archived else None,
        "unique_known_parameter_candidates": len(groups) - unknown if archived else None,
        "unmerged_unknown_parameter_records": unknown if archived else None,
        "duplicate_finding_records_total": len(rows) - len(groups) if archived else None,
        "candidates": list(groups.values()) if archived else [],
    }


def derive_findings(baseline: dict | None, evaluated: dict, *, findings_archived: bool,
                    shape_reason: str | None) -> tuple[dict, set[str]]:
    """Derive candidate and citation summaries; the caller owns the archive completeness gate."""
    base = baseline or {}
    base_rows = _rows(base, "vulnerabilities")
    current_rows = _rows(evaluated, "vulnerabilities")
    originals = _index(base_rows, "vulnerability_id")
    currents = _index(current_rows, "vulnerability_id")
    base_snaps = _index(_rows(base, "evidence_snapshots"), "snapshot_id")
    current_snaps = _index(_rows(evaluated, "evidence_snapshots"), "snapshot_id")
    outcomes = defaultdict(list)
    for out in _rows(evaluated, "binding_outcomes"):
        if isinstance(out, dict) and _text(out.get("vulnerability_id")):
            outcomes[out["vulnerability_id"]].append(out)

    reasons = set()
    rows = []
    citations = _Citations()
    records_complete = (findings_archived and baseline is not None
                        and len(base_rows) == len(originals) and len(current_rows) == len(currents)
                        and originals.keys() == currents.keys()
                        and all(originals.values()) and all(currents.values()))
    if not records_complete:
        citations.refs_known = citations.bindings_known = citations.enrichment_known = False
        citations.resolutions_known = False
        if findings_archived:
            reasons.add("original_finding_records_not_derivable")
    pending = []
    peers = {}
    for index, row in enumerate(current_rows):
        if not isinstance(row, dict) or not isinstance(row.get("finding"), dict):
            continue
        vid = row.get("vulnerability_id")
        matching = (
            originals.get(vid) if findings_archived and _text(vid) and currents.get(vid) is row
            else None
        )
        if matching and (not _scope_matches(matching, row)
                         or row.get("run_id") != evaluated.get("run_id")
                         or matching.get("run_id") != base.get("run_id")):
            matching = None
        source = matching.get("finding") if matching else None
        original = source if isinstance(source, dict) else {}
        safe_vid = vid if _label(vid) and currents.get(vid) is row else f"[record-{index + 1}]"
        current = row["finding"]
        links = _Links(matching or {}, base_snaps)
        later = _Links(row, current_snaps, outcomes.get(vid, []) if _text(vid) else [])
        refs = _refs(original)
        txs, unbound = citations.collect(refs, _refs(current), links, later, row.get("worker_run_id"))
        worker = row.get("worker_run_id")
        plan_ref = _plan_ref(original.get("collection"), worker) if source else None
        if plan_ref is not None:
            # A plan reference shared by two archived records cannot identify either.
            peers[plan_ref] = None if plan_ref in peers else (original, txs, worker)
        pending.append((source, original, safe_vid, current, txs, unbound, worker, plan_ref))

    for source, original, safe_vid, current, txs, unbound, worker, plan_ref in pending:
        requests = [tx["request"] for tx in txs] if txs and all(
            isinstance(tx.get("request"), dict) for tx in txs
        ) else []
        candidate = _candidate(original, requests, safe_vid)
        details = {}
        linked = {key: peer for key, peer in peers.items() if peer is not None and key != plan_ref}
        links = []
        try:
            diagnosis = _diagnose(original, txs, details, worker, linked, links)
        except (AttributeError, KeyError, IndexError, TypeError, ValueError, RecursionError):
            # Malformed nested fields must not make the rest of the report unreadable.
            diagnosis, details, links = _UNKNOWN, {}, []
        # An unrecognized shape was never checked against its evidence: it is not consistent.
        consistency = diagnosis if diagnosis in (_INCONSISTENT, _UNKNOWN) else (
            _UNKNOWN if txs is None or diagnosis == _UNRECOGNIZED else "verified_consistent"
        )
        if (findings_archived and consistency in (_INCONSISTENT, _UNKNOWN) and not unbound
                and diagnosis != _UNRECOGNIZED):
            reasons.add(consistency)
        verdict = current.get("verdict")
        profile_match = diagnosis in {
            "sample_count_shortfall", "sample_scope_contamination", _INVALID_URL,
            _ROWS, _MISSING, _UNSTABLE, _NON_OBJECT, _CONFLICT,
            _UNSTABLE_CONTRACT, _PRIOR_PROBE_LINKED, _PRIOR_PLAN_LINKED,
        }
        profile_name = (
            "blind_sqli_12sample" if _BLIND in original.get("limitations", []) else "sqli_error_3set"
        ) if profile_match else None
        assessed = _assessment(original.get("collection")) if plan_ref else None
        rows.append({
            "vulnerability_id": safe_vid, "verdict": verdict if verdict in ("FAIL", "PASS", "REVIEW") else None,
            **candidate, "producer_attribution": {
                "value": None, "status": "unknown", "source": "public_vulnerability_record",
                "reason": "no_direct_per_finding_call_id_link_in_public_record",
            },
            "diagnosis_evidence_source": "rev0_original_finding_and_bound_snapshots" if source else None,
            "evidence_shape_diagnosis": diagnosis, "snapshot_consistency": consistency, **details,
            # Run-qualified plan identity and the verifier's assessment before any downgrade.
            "plan_ref": (
                {"worker_run_id": plan_ref[0], "plan_id": plan_ref[1]} if plan_ref else None
            ),
            "original_assessment": assessed,
            "_conflict_links": links if diagnosis == _PRIOR_PLAN_LINKED else [],
            **({
                "display_summary": f"프로필 {profile_name}의 분기 조건과 공개 증거 형태가 일치 "
                                   "(생산자 미확인: producer=unknown)"
            } if profile_name else {}),
        })

    if citations.unbound:
        reasons.add(f"original_unbound_citations:{citations.unbound}")
    added = None
    if (isinstance(base.get("evidence_snapshots"), list)
            and isinstance(evaluated.get("evidence_snapshots"), list)
            and len(base_snaps) == len(base["evidence_snapshots"])
            and len(current_snaps) == len(evaluated["evidence_snapshots"])
            and base_snaps.keys() <= current_snaps.keys()):
        added = len(current_snaps) - len(base_snaps)
    if findings_archived:
        if not citations.enrichment_known or not citations.extra_origins_known or added is None:
            reasons.add("later_enrichment_not_derivable")
        if not citations.origins_known:
            reasons.add("original_reference_copy_provenance_not_derivable")
    gate = shape_reason or (None if findings_archived and baseline is not None else "findings_not_archived")
    return {
        "findings_classification": rows,
        "citation_accounting": citations.report(added, gate),
        "candidate_and_scope_accounting": _groups(rows, records_complete),
    }, reasons
