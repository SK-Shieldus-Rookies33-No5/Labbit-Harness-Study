"""Run-wide read-only shared API and JS-bundle inventory cache across workers.

Output version 2 (Iter43 RFC 2.2): one compact page of at most 16,000 UTF-8 bytes with status
before rows, continued by an opaque cursor over one fixed snapshot ("generation"). The executor
checks the masked page with `is_inventory_page_v2` and emits `OVERFLOW_DOCUMENT` otherwise.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import OrderedDict
from threading import Lock
from typing import Any
from urllib.parse import unquote, unquote_plus, urlsplit

from base_harness.redaction import mask_text, mask_url
from base_harness.tools.transactions import TransactionStore
from base_harness.tools.urls import resolve_http_url
from base_harness.types import PublicBound, ToolContext, ToolOutput, ToolSpec

from .api_inventory import (
    _CONTENT_TYPES,
    _JS_TYPES,
    _MAX_BODY_CHARS,
    _STATIC_SUFFIX,
    SECRET_COVERAGE_WITHHELD_HINT,
    _js_candidates,
    _origin,
    _safe_endpoint,
    _Scripts,
    secret_coverage_unverified,
)
from .archive_sources import parameter_names
from .endpoints import _candidates

_PAGE_SIZE = 500
_MAX_SCAN_ENTRIES = 5000
_ORIGIN_WITHHELD = (
    "run_api_inventory withheld: the origin could not be verified free of run secrets"
)

# Page budget (RFC 2.2, J-8). Every size is UTF-8 bytes of compact JSON.
PAGE_BYTES = 16_000
HEAD_BYTES = 8_000
ROW_BYTES = 2_400
ROW_PARAMS = 20
PARAM_BYTES = 64
ROW_STATUSES = 8
SCRIPT_URL_BYTES = 200
# Retention, counted in contents when an entry is built (RFC 2.2 table, J-8).
SNAPSHOT_ENTRIES = 8
SNAPSHOT_ROWS = 5_000
SNAPSHOT_SCRIPTS = 200
SNAPSHOT_BYTES = 2_000_000
PARSE_ENTRIES = 32
PARSE_CANDIDATES = 2_000
PARSE_BYTES = 600_000
RETENTION_ISSUE = (
    "inventory build reached its retention limit; some endpoint rows, scripts or JavaScript "
    "candidates were not kept"
)
EXPIRED_ISSUE = "page cursor expired; call again without after"
AFTER_PATTERN = r"^g[0-9a-f]{12}:[0-9]{1,6}$"
_AFTER = re.compile(AFTER_PATTERN)
OVERFLOW_DOCUMENT = (
    '{"v":2,"analysis_status":"partial","issues":["result exceeded the output bound; repeat '
    'with a smaller max_results or a narrower path_prefix"],'
    '"page":{"next":null,"complete":false,"overflow":true}}'
)
_NOTE = (
    "Read-only run-wide discovery cache across all prior workers. "
    "Do not re-fetch scripts already listed in cached_scripts; "
    "leads are unverified and grant no HTTP approval. "
    "Pass page.next as after to read the next page of the same snapshot."
)
_WITHHELD_NOTE = (
    "Run-wide inventory withheld: secret coverage could not be verified, so "
    "no endpoint or script candidate is released. Leads grant no HTTP approval."
)

# Closed structural keys per document form (RFC 2.2 "Structural keys are closed"). They sit next
# to the code that writes each form; test A-8 (e) holds every form the handler emits to them.
PAGE_TOP_KEYS = (
    "v", "origin", "analysis_status", "issues", "summary", "page", "scan_truncated",
    "cached_scripts", "unfetched_scripts", "endpoints", "note",
)
SCRIPT_ARRAY_KEYS = ("cached_scripts", "unfetched_scripts")  # first page only
SUMMARY_KEYS = (
    "scanned_transactions", "total_endpoints", "visited_endpoints", "unvisited_endpoints",
    "matched_endpoints", "shown", "cached_script_count", "unfetched_script_count",
    "scripts_omitted", "secret_withheld", "oversize_rows_omitted", "truncated",
)
PAGE_KEYS = ("generation", "next", "complete", "superseded")
ROW_KEYS = ("method", "path", "query_params", "observed_statuses", "visited", "sources")
ROW_CUT_KEY = "row_cut"
SCRIPT_ROW_KEYS = ("url", "bytes", "extracted_candidates")
WITHHELD_TOP_KEYS = (
    "v", "origin", "origin_withheld", "analysis_status", "withheld_reason", "summary", "page",
    "scan_truncated", "issues", "cached_scripts", "unfetched_scripts", "endpoints", "note",
)
WITHHELD_SUMMARY_KEYS = (
    "scanned_transactions", "total_endpoints", "visited_endpoints", "unvisited_endpoints",
    "cached_script_count", "unfetched_script_count", "matched_endpoints", "truncated",
)
WITHHELD_PAGE_KEYS = ("next", "complete")
EXPIRED_TOP_KEYS = ("v", "origin", "analysis_status", "issues", "page")
EXPIRED_PAGE_KEYS = ("expired", "next", "complete")
OVERFLOW_TOP_KEYS = ("v", "analysis_status", "issues", "page")
OVERFLOW_PAGE_KEYS = ("next", "complete", "overflow")


def _compact(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _size(value: object) -> int:
    return len(_compact(value).encode("utf-8"))


def _is_str_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _is_int(value: object) -> bool:
    return type(value) is int


def _row_ok(row: object) -> bool:
    if not isinstance(row, dict):
        return False
    keys = list(row)
    if keys == [*ROW_KEYS, ROW_CUT_KEY]:
        if row[ROW_CUT_KEY] is not True:
            return False
    elif keys != list(ROW_KEYS):
        return False
    return (
        isinstance(row["method"], str) and isinstance(row["path"], str)
        and _is_str_list(row["query_params"]) and _is_str_list(row["sources"])
        and isinstance(row["observed_statuses"], list)
        and all(_is_int(status) for status in row["observed_statuses"])
        and isinstance(row["visited"], bool)
    )


def _script_row_ok(row: object) -> bool:
    return (
        isinstance(row, dict) and list(row) == list(SCRIPT_ROW_KEYS)
        and isinstance(row["url"], str) and _is_int(row["bytes"])
        and _is_int(row["extracted_candidates"])
    )


def _next_ok(value: object) -> bool:
    return value is None or (isinstance(value, str) and _AFTER.match(value) is not None)


def is_inventory_page_v2(text: str) -> bool:
    """Shape check of a masked `run_api_inventory` result (RFC 2.2).

    A JSON object with `v == 2`, a known `analysis_status`, an `issues` array and a `page`
    holding `next` and `complete`, in exactly one of four forms with closed key lists: a page
    (`endpoints` required), the withheld document (`withheld_reason`), or one of the two fixed
    documents recognised by a literal flag (`page.expired`, `page.overflow`). Literal masking
    can rename a key or break a number, never create a flag; either damage fails here."""
    try:
        doc = json.loads(text)
    except ValueError:
        return False
    if (
        not isinstance(doc, dict) or not _is_int(doc.get("v")) or doc["v"] != 2
        or doc.get("analysis_status") not in ("completed", "partial")
        or not _is_str_list(doc.get("issues"))
    ):
        return False
    page = doc.get("page")
    if (
        not isinstance(page, dict) or "next" not in page or "complete" not in page
        or not _next_ok(page["next"]) or not isinstance(page["complete"], bool)
    ):
        return False
    keys = list(doc)
    if page.get("overflow") is True:
        return keys == list(OVERFLOW_TOP_KEYS) and list(page) == list(OVERFLOW_PAGE_KEYS) and (
            page["next"] is None
        )
    if page.get("expired") is True:
        return (
            keys == list(EXPIRED_TOP_KEYS) and list(page) == list(EXPIRED_PAGE_KEYS)
            and isinstance(doc["origin"], str) and page["next"] is None
        )
    if "withheld_reason" in doc:
        summary = doc.get("summary")
        return (
            keys == list(WITHHELD_TOP_KEYS) and list(page) == list(WITHHELD_PAGE_KEYS)
            and page["next"] is None
            and (doc["origin"] is None or isinstance(doc["origin"], str))
            and isinstance(doc["origin_withheld"], bool)
            and isinstance(doc["withheld_reason"], str)
            and isinstance(summary, dict) and list(summary) == list(WITHHELD_SUMMARY_KEYS)
            and isinstance(doc["scan_truncated"], bool) and isinstance(doc["note"], str)
            and doc["cached_scripts"] == [] and doc["unfetched_scripts"] == []
            and doc["endpoints"] == []
        )
    expected = list(PAGE_TOP_KEYS)
    if not any(key in doc for key in SCRIPT_ARRAY_KEYS):
        expected = [key for key in expected if key not in SCRIPT_ARRAY_KEYS]
    if keys != expected:
        return False
    summary = doc["summary"]
    if (
        not isinstance(doc["origin"], str) or not isinstance(doc["note"], str)
        or not isinstance(doc["scan_truncated"], bool)
        or not isinstance(summary, dict) or list(summary) != list(SUMMARY_KEYS)
        or list(page) != list(PAGE_KEYS)
        or not (page["generation"] is None or isinstance(page["generation"], str))
        or not isinstance(page["superseded"], bool)
        or not isinstance(doc["endpoints"], list)
        or not all(_row_ok(row) for row in doc["endpoints"])
    ):
        return False
    if "cached_scripts" in doc:
        cached, unfetched = doc["cached_scripts"], doc["unfetched_scripts"]
        if not isinstance(cached, list) or not all(_script_row_ok(row) for row in cached):
            return False
        if not _is_str_list(unfetched):
            return False
    return True


RUN_API_INVENTORY_BOUND = PublicBound(
    max_bytes=PAGE_BYTES, overflow=OVERFLOW_DOCUMENT, validate=is_inventory_page_v2,
)


def _generation(cache_key: tuple[str, str, int, str, int]) -> str:
    """12 hex digits of SHA-256 over the snapshot's cache key: host identifiers only."""
    return "g" + hashlib.sha256(_compact(list(cache_key)).encode("utf-8")).hexdigest()[:12]


def _bounded_row(item: dict[str, Any]) -> dict[str, Any]:
    """Row limits applied at build: 20 parameters of at most 64 bytes, 8 statuses."""
    names = sorted(item["query_params"])
    params = [name for name in names if len(name.encode("utf-8")) <= PARAM_BYTES]
    cut = len(params) != len(names) or len(params) > ROW_PARAMS
    statuses = sorted(item["observed_statuses"])
    cut = cut or len(statuses) > ROW_STATUSES
    row: dict[str, Any] = {
        "method": item["method"],
        "path": item["path"],
        "query_params": params[:ROW_PARAMS],
        "observed_statuses": statuses[:ROW_STATUSES],
        "visited": item["visited"],
        "sources": sorted(item["sources"]),
    }
    if cut:
        row[ROW_CUT_KEY] = True
    return row


def _bounded_candidates(
    found: list[tuple[str, str, str, bool]],
) -> tuple[tuple[tuple[str, str, str], ...], bool]:
    """At most 2,000 candidates in at most 600,000 bytes of compact JSON; (kept, dropped)."""
    kept: list[tuple[str, str, str]] = []
    used = 2
    for method, path, source, _ in found:
        size = _size([method, path, source]) + (1 if kept else 0)
        if len(kept) >= PARSE_CANDIDATES or used + size > PARSE_BYTES:
            return tuple(kept), True
        kept.append((method, path, source))
        used += size
    return tuple(kept), False


class _RunRecords:
    """Records gathered for one inventory build and how complete the durable read was."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self.durable_ok = True
        self.scan_truncated = False


def _iter_run_records(
    store: TransactionStore, context: ToolContext, origin: str
) -> _RunRecords:
    """Collect masked durable run-wide records plus any unpersisted current-worker records."""
    binding = store.get_worker_binding(context.run_id)
    durable_run_id = binding[0] if binding is not None else context.run_id
    sink = store.durable_sink
    result = _RunRecords()
    records = result.records
    seen_keys: set[tuple[str, str]] = set()

    if sink is not None:
        try:
            offset = 0
            while offset < _MAX_SCAN_ENTRIES:
                batch = sink.search(
                    run_id=durable_run_id,
                    url_prefix=origin,
                    limit=min(_PAGE_SIZE, _MAX_SCAN_ENTRIES - offset),
                    offset=offset,
                )
                if not batch:
                    break
                for entry in batch:
                    if entry.source == "reference":
                        continue
                    key = (entry.worker_run_id, entry.transaction_id)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    records.append(dict(entry.masked_record))
                if len(batch) < min(_PAGE_SIZE, _MAX_SCAN_ENTRIES - offset):
                    break
                offset += len(batch)
            else:
                # The cap stopped the scan; report it only when entries remain beyond it.
                result.scan_truncated = bool(
                    sink.search(
                        run_id=durable_run_id, url_prefix=origin, limit=1, offset=offset
                    )
                )
        except Exception:
            # Fall back to current-worker local records; the caller must not cache this.
            result.durable_ok = False

    for tx_id in store.ids(context.run_id):
        key = (context.run_id, tx_id)
        if key in seen_keys:
            continue
        record = store.get(context.run_id, tx_id)
        if record is None:
            continue
        req_url = (record.get("request") or {}).get("url", "")
        resolved = resolve_http_url(req_url)
        if resolved and urlsplit(resolved)[:2] == urlsplit(origin)[:2]:
            seen_keys.add(key)
            records.append(record)

    return result


def _secret_coverage_issues(store: TransactionStore, context: ToolContext) -> list[str]:
    """Same run-wide secret coverage rule as `api_inventory`; empty when verified."""
    issues: list[str] = []
    coverage_unknown, count_failed = secret_coverage_unverified(store, context)
    if count_failed:
        issues.append("durable capture coverage could not be verified")
    if coverage_unknown:
        issues.append(
            "endpoint and script candidates withheld because run-wide secret coverage "
            "is incomplete"
        )
        issues.append(SECRET_COVERAGE_WITHHELD_HINT)
    return issues


class _Caches:
    """Both caches of one tool instance, least recently used, bounded by entries and contents."""

    def __init__(self) -> None:
        self.lock = Lock()
        # Parsed JS bundle candidates by content SHA-256, so a large SPA bundle is parsed at
        # most once across the workers of a run: (candidates, dropped by retention).
        self.parses: OrderedDict[str, tuple[tuple[tuple[str, str, str], ...], bool]] = (
            OrderedDict()
        )
        # Snapshots by (durable_run_id, origin, last_seq, worker slot, local_count). The worker
        # slot is "" only for a durable-only snapshot (no local captures), the one view every
        # worker of the run shares; otherwise it is the worker's own run ID.
        self.snapshots: OrderedDict[tuple[str, str, int, str, int], dict[str, Any]] = (
            OrderedDict()
        )
        self.generations: dict[str, tuple[str, str, int, str, int]] = {}

    def parsed(self, digest: str) -> tuple[tuple[tuple[str, str, str], ...], bool] | None:
        with self.lock:
            entry = self.parses.get(digest)
            if entry is not None:
                self.parses.move_to_end(digest)
            return entry

    def keep_parsed(
        self, digest: str, entry: tuple[tuple[tuple[str, str, str], ...], bool]
    ) -> None:
        with self.lock:
            self.parses[digest] = entry
            self.parses.move_to_end(digest)
            while len(self.parses) > PARSE_ENTRIES:
                self.parses.popitem(last=False)

    def snapshot(self, key: tuple[str, str, int, str, int]) -> dict[str, Any] | None:
        with self.lock:
            entry = self.snapshots.get(key)
            if entry is not None:
                self.snapshots.move_to_end(key)
            return entry

    def generation(
        self, name: str
    ) -> tuple[tuple[str, str, int, str, int], dict[str, Any]] | None:
        with self.lock:
            key = self.generations.get(name)
            entry = self.snapshots.get(key) if key is not None else None
            if key is None or entry is None:
                return None
            self.snapshots.move_to_end(key)
            return key, entry

    def keep_snapshot(self, key: tuple[str, str, int, str, int], entry: dict[str, Any]) -> None:
        with self.lock:
            self.snapshots[key] = entry
            self.snapshots.move_to_end(key)
            self.generations[_generation(key)] = key
            while len(self.snapshots) > SNAPSHOT_ENTRIES:
                old, _ = self.snapshots.popitem(last=False)
                self.generations.pop(_generation(old), None)


def run_api_inventory_tool(store: TransactionStore) -> ToolSpec:
    """Inspect run-wide cached JS bundles and discovered API endpoints without sending HTTP."""

    caches = _Caches()

    def releasable(context: ToolContext, value: str) -> bool:
        """Re-check one emitted string, raw and %/+-decoded, against the live run secret index."""
        return all(
            store.candidate_contains_run_secret(context.run_id, form) is False
            for form in dict.fromkeys((value, unquote(value), unquote_plus(value)))
        )

    def script_releasable(context: ToolContext, url: str) -> bool:
        parts = urlsplit(url)
        raw = parts.path + ("?" + parts.query if parts.query else "")
        return releasable(context, url) and releasable(context, raw)

    def parsed_bundle(digest: str, text: str) -> tuple[tuple[tuple[str, str, str], ...], bool]:
        entry = caches.parsed(digest)
        if entry is None:
            try:
                found = _js_candidates(text)
            except Exception:
                found = []
            entry = _bounded_candidates(found)
            caches.keep_parsed(digest, entry)
        return entry

    def build_snapshot(context: ToolContext, origin: str) -> tuple[dict[str, Any], bool]:
        """One snapshot of the run's records at this origin, and whether it may be cached."""
        gathered = _iter_run_records(store, context, origin)
        records = gathered.records
        cacheable = gathered.durable_ok
        endpoints: dict[tuple[str, str], dict[str, Any]] = {}
        cached_scripts: dict[str, dict[str, Any]] = {}
        referenced_scripts: set[str] = set()
        retention_dropped = False

        def safe_url(raw: str, base: str) -> str | None:
            url = _safe_endpoint(raw, base, origin, set())
            if url is None:
                return None
            return url if releasable(context, urlsplit(url).path) else None

        def safe_script(raw: str, base: str) -> str | None:
            if safe_url(raw, base) is None:
                return None
            url = resolve_http_url(raw, base)
            if url is None or len(url) > 1024 or mask_url(url) != url or mask_text(url) != url:
                return None
            parts = urlsplit(url)
            if "%" in parts.query:
                return None
            raw_target = parts.path + ("?" + parts.query if parts.query else "")
            return url if releasable(context, raw_target) else None

        def add_endpoint(
            method: str,
            raw: str,
            source: str,
            base_url: str,
            *,
            status: int | None = None,
        ) -> None:
            url = safe_url(raw, base_url)
            if url is None:
                return
            parts = urlsplit(url)
            path = parts.path or "/"
            if source == "http" and (path == "/" or _STATIC_SUFFIX.search(path)):
                return
            key = (method, path)
            item = endpoints.setdefault(
                key,
                {
                    "method": method,
                    "path": path,
                    "query_params": set(),
                    "observed_statuses": set(),
                    "visited": False,
                    "sources": set(),
                },
            )
            item["sources"].add(source)
            if source == "http":
                item["visited"] = True
            if status is not None:
                item["observed_statuses"].add(status)
            resolved_full = resolve_http_url(raw, base_url)
            if resolved_full:
                for name in parameter_names(resolved_full):
                    if (
                        mask_text(name) == name
                        and releasable(context, name)
                    ):
                        item["query_params"].add(name)

        for record in records:
            request = record.get("request") or {}
            response = record.get("response") or {}
            document_url = resolve_http_url(request.get("url", ""))
            if not document_url or urlsplit(document_url)[:2] != urlsplit(origin)[:2]:
                continue
            status = response.get("status")
            method = request.get("method")
            if isinstance(method, str) and isinstance(status, int):
                add_endpoint(method.upper(), document_url, "http", origin + "/", status=status)

            body = response.get("body") or {}
            execution = record.get("execution") or {}
            if not isinstance(status, int) or not 200 <= status < 300 or status in {204, 205, 206}:
                continue
            if (
                execution.get("error")
                or execution.get("timeout")
                or body.get("state") != "captured"
                or body.get("truncated") is not False
                or not isinstance(body.get("text"), str)
                or len(body["text"]) > _MAX_BODY_CHARS
            ):
                continue
            types = [
                str(h.get("value", "")).split(";", 1)[0].strip().lower()
                for h in response.get("headers", [])
                if isinstance(h, dict) and str(h.get("name", "")).lower() == "content-type"
            ]
            if len(types) != 1 or types[0] not in _CONTENT_TYPES:
                continue
            text = body["text"]
            if types[0] == "text/html":
                try:
                    parser = _Scripts()
                    parser.feed(text)
                    for src in parser.urls:
                        sp = safe_url(src, document_url)
                        if sp and urlsplit(sp).path.endswith(".js"):
                            su = safe_script(src, document_url)
                            if su:
                                referenced_scripts.add(su)
                    for cand_method, cand_raw, _ in _candidates(text, types[0]):
                        add_endpoint(cand_method, cand_raw, "html", document_url)
                except Exception:
                    continue
            elif types[0] in _JS_TYPES:
                script_url = safe_script(document_url, document_url)
                digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
                parsed_js, parse_dropped = parsed_bundle(digest, text)
                retention_dropped |= parse_dropped
                for cand in parsed_js:
                    add_endpoint(cand[0], cand[1], "js_bundle", origin + "/")
                if script_url and script_url not in cached_scripts:
                    cached_scripts[script_url] = {
                        "url": script_url,
                        "bytes": len(text.encode("utf-8", errors="ignore")),
                        "extracted_candidates": len(parsed_js),
                    }
            else:
                try:
                    for cand_method, cand_raw, _ in _candidates(text, types[0]):
                        add_endpoint(cand_method, cand_raw, "http_body", origin + "/")
                except Exception:
                    continue

        # Merge redundant UNKNOWN-method leads into concrete methods observed on the same path.
        concrete_by_path: dict[str, list[dict[str, Any]]] = {}
        for (ep_method, ep_path), item in endpoints.items():
            if ep_method != "UNKNOWN":
                concrete_by_path.setdefault(ep_path, []).append(item)
        for ep_path, targets in concrete_by_path.items():
            unknown = endpoints.pop(("UNKNOWN", ep_path), None)
            if unknown is not None:
                for target in targets:
                    target["sources"].update(unknown["sources"])
                    target["query_params"].update(unknown["query_params"])

        rows: list[dict[str, Any]] = []
        oversize_rows = 0
        script_rows = sorted(cached_scripts.values(), key=lambda script: script["url"])
        unfetched = sorted(referenced_scripts - set(cached_scripts))
        if len(script_rows) > SNAPSHOT_SCRIPTS or len(unfetched) > SNAPSHOT_SCRIPTS:
            retention_dropped = True
            script_rows = script_rows[:SNAPSHOT_SCRIPTS]
            unfetched = unfetched[:SNAPSHOT_SCRIPTS]
        # Compact JSON of the retained object: scripts first, then rows until the budget.
        used = _size({"cached_scripts": script_rows, "unfetched_scripts": unfetched}) + 16
        ordered = sorted(endpoints.items(), key=lambda pair: (pair[0][1], pair[0][0]))
        for _, item in ordered:
            row = _bounded_row(item)
            size = _size(row)
            if size > ROW_BYTES:
                oversize_rows += 1
                continue
            if len(rows) >= SNAPSHOT_ROWS or used + size + 1 > SNAPSHOT_BYTES:
                retention_dropped = True
                break
            rows.append(row)
            used += size + 1
        return {
            "origin": origin,
            "scanned_transactions": len(records),
            "cached_scripts": script_rows,
            "unfetched_scripts": unfetched,
            "rows": rows,
            "oversize_rows": oversize_rows,
            "retention_dropped": retention_dropped,
            "durable_ok": gathered.durable_ok,
            "scan_truncated": gathered.scan_truncated,
        }, cacheable

    def withheld_document(context: ToolContext, origin: str, issues: list[str]) -> str:
        """Terminal form (b): unchanged in content, compact and versioned."""
        origin_ok = releasable(context, origin)
        return _compact({
            "v": 2,
            "origin": origin if origin_ok else None,
            "origin_withheld": not origin_ok,
            "analysis_status": "partial",
            "withheld_reason": "secret_coverage_incomplete",
            "summary": {
                "scanned_transactions": 0,
                "total_endpoints": 0,
                "visited_endpoints": 0,
                "unvisited_endpoints": 0,
                "cached_script_count": 0,
                "unfetched_script_count": 0,
                "matched_endpoints": 0,
                "truncated": False,
            },
            "page": {"next": None, "complete": False},
            "scan_truncated": False,
            "issues": issues,
            "cached_scripts": [],
            "unfetched_scripts": [],
            "endpoints": [],
            "note": _WITHHELD_NOTE,
        })

    def expired_document(origin: str) -> str:
        """Terminal form (c): one fixed document for every cursor this instance cannot serve."""
        return _compact({
            "v": 2,
            "origin": origin,
            "analysis_status": "partial",
            "issues": [EXPIRED_ISSUE],
            "page": {"expired": True, "next": None, "complete": False},
        })

    def page_document(
        context: ToolContext,
        snapshot: dict[str, Any],
        *,
        generation: str | None,
        start: int,
        superseded: bool,
        path_prefix: str,
        method_filter: str,
        unvisited_only: bool,
        max_results: int,
    ) -> str | None:
        """One page from `start`, fitted to the byte budget; None when it is not releasable."""
        if not releasable(context, snapshot["origin"]):
            return None
        # Re-verify every emitted string against the live index: a secret registered after
        # the snapshot was cached must never be released from it.
        live: list[tuple[int, dict[str, Any]]] = []
        secret_withheld = 0
        for ordinal, row in enumerate(snapshot["rows"]):
            if releasable(context, row["path"]) and releasable(context, row["method"]):
                live.append((ordinal, row))
            else:
                secret_withheld += 1
        cached_items = [
            s for s in snapshot["cached_scripts"] if script_releasable(context, s["url"])
        ]
        unfetched = [u for u in snapshot["unfetched_scripts"] if script_releasable(context, u)]
        secret_withheld += (
            len(snapshot["cached_scripts"]) - len(cached_items)
            + len(snapshot["unfetched_scripts"]) - len(unfetched)
        )
        issues: list[str] = []
        if not snapshot["durable_ok"]:
            issues.append(
                "durable run-wide captures could not be read; only current-worker captures "
                "were scanned"
            )
        if snapshot["scan_truncated"]:
            issues.append(
                f"durable scan stopped at {_MAX_SCAN_ENTRIES} entries; later captures were "
                "not inventoried"
            )
        if secret_withheld:
            issues.append(f"{secret_withheld} candidate(s) withheld by the run secret index")
        if snapshot["retention_dropped"]:
            issues.append(RETENTION_ISSUE)

        matched = [
            (ordinal, row) for ordinal, row in live
            if (not path_prefix or row["path"].startswith(path_prefix))
            and (not method_filter or row["method"] == method_filter)
            and (not unvisited_only or not row["visited"])
        ]
        remaining = [(ordinal, row) for ordinal, row in matched if ordinal >= start]
        visited_count = sum(1 for _, row in live if row["visited"])
        first_page = start == 0
        script_total = len(cached_items) + len(unfetched)
        summary = {
            "scanned_transactions": snapshot["scanned_transactions"],
            "total_endpoints": len(live),
            "visited_endpoints": visited_count,
            "unvisited_endpoints": len(live) - visited_count,
            "matched_endpoints": len(matched),
            # Placeholders at least as wide as the final values; set after the rows are chosen.
            "shown": max_results,
            "cached_script_count": len(cached_items),
            "unfetched_script_count": len(unfetched),
            "scripts_omitted": script_total if first_page else 0,
            "secret_withheld": secret_withheld,
            "oversize_rows_omitted": snapshot["oversize_rows"],
            "truncated": False,
        }
        page = {
            "generation": generation,
            "next": f"{generation}:999999" if generation is not None else None,
            "complete": False,
            "superseded": superseded,
        }
        doc: dict[str, Any] = {
            "v": 2,
            "origin": snapshot["origin"],
            "analysis_status": (
                "partial"
                if not snapshot["durable_ok"] or snapshot["scan_truncated"]
                or snapshot["retention_dropped"]
                else "completed"
            ),
            "issues": issues,
            "summary": summary,
            "page": page,
            "scan_truncated": snapshot["scan_truncated"],
        }
        shown_scripts: list[dict[str, Any]] = []
        shown_unfetched: list[str] = []
        if first_page:
            doc["cached_scripts"] = shown_scripts
            doc["unfetched_scripts"] = shown_unfetched
        doc["note"] = _NOTE
        # 1. Head: every key except endpoints, at most 8,000 bytes.
        head = _size(doc)
        if head > HEAD_BYTES:
            return OVERFLOW_DOCUMENT
        if first_page:
            scripts = sorted(
                [(item["url"], item) for item in cached_items]
                + [(url, url) for url in unfetched],
                key=lambda pair: pair[0],
            )
            for url, item in scripts:
                if len(url.encode("utf-8")) > SCRIPT_URL_BYTES:
                    continue
                target: list[Any] = shown_scripts if isinstance(item, dict) else shown_unfetched
                size = _size(item) + (1 if target else 0)
                if head + size > HEAD_BYTES:
                    break
                target.append(item)
                head += size
            summary["scripts_omitted"] = script_total - len(shown_scripts) - len(shown_unfetched)
        # 2. Rows, in snapshot order, while the page fits 16,000 bytes and max_results.
        doc["endpoints"] = []
        doc["note"] = doc.pop("note")
        used = _size(doc)
        shown: list[tuple[int, dict[str, Any]]] = []
        for ordinal, row in remaining:
            if len(shown) >= max_results:
                break
            params = [name for name in row["query_params"] if releasable(context, name)]
            emitted = {**row, "query_params": params}
            size = _size(emitted) + (1 if shown else 0)
            if used + size > PAGE_BYTES:
                break
            shown.append((ordinal, emitted))
            used += size
        more = len(shown) < len(remaining)
        doc["endpoints"] = [row for _, row in shown]
        summary["shown"] = len(shown)
        summary["truncated"] = more
        # 3. Progress: a page that is not terminal ends after a row it showed.
        page["next"] = (
            f"{generation}:{shown[-1][0] + 1}" if more and generation is not None and shown
            else None
        )
        page["complete"] = not more
        text = _compact(doc)
        return text if len(text.encode("utf-8")) <= PAGE_BYTES else OVERFLOW_DOCUMENT

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        origin = _origin(args["origin"])
        if origin is None:
            return ToolOutput("Expected a bare HTTP(S) origin", is_error=True)
        path_prefix = str(args.get("path_prefix") or "").strip()
        method_filter = str(args.get("method") or "").strip().upper()
        unvisited_only = bool(args.get("unvisited_only", False))
        max_results = int(args.get("max_results", 150))
        after = args.get("after")

        issues = _secret_coverage_issues(store, context)
        if issues:
            # Secret coverage is incomplete or unverifiable: release no candidate at all.
            # An origin that matches a run secret is still refused without echo; one the
            # index cannot verify is omitted from the structured withheld payload.
            if any(
                store.candidate_contains_run_secret(context.run_id, form) is True
                for form in dict.fromkeys((origin, unquote(origin), unquote_plus(origin)))
            ):
                return ToolOutput(_ORIGIN_WITHHELD, is_error=True)
            return ToolOutput(withheld_document(context, origin, issues))
        if not releasable(context, origin):
            return ToolOutput(_ORIGIN_WITHHELD, is_error=True)

        binding = store.get_worker_binding(context.run_id)
        durable_run_id = binding[0] if binding is not None else context.run_id
        sink = store.durable_sink
        last_seq = 0
        cacheable = True
        if sink is not None:
            try:
                last_seq = int(sink.last_seq(durable_run_id))
            except Exception:
                cacheable = False
        local_count = len(store.ids(context.run_id))
        cache_key = (
            durable_run_id, origin, last_seq, context.run_id if local_count else "", local_count,
        )
        filters = {
            "path_prefix": path_prefix,
            "method_filter": method_filter,
            "unvisited_only": unvisited_only,
            "max_results": max_results,
        }

        if isinstance(after, str) and _AFTER.match(after):
            name, _, ordinal_text = after.partition(":")
            found = caches.generation(name)
            ordinal = int(ordinal_text)
            if (
                found is None
                or found[0][0] != durable_run_id
                or found[0][1] != origin
                or found[0][3] not in ("", context.run_id)
                or ordinal > len(found[1]["rows"])
            ):
                return ToolOutput(expired_document(origin))
            key, snapshot = found
            text = page_document(
                context, snapshot, generation=name, start=ordinal,
                superseded=not cacheable or key != cache_key, **filters,
            )
        elif after is not None:
            # The schema pattern refuses this first; a direct handler call quotes nothing.
            return ToolOutput("after must be a page.next value of this tool", is_error=True)
        else:
            snapshot = caches.snapshot(cache_key) if cacheable else None
            if snapshot is None:
                snapshot, built_cacheable = build_snapshot(context, origin)
                if not cacheable:
                    # last_seq could not be read: as before, the page says the durable read failed.
                    snapshot = {**snapshot, "durable_ok": False}
                cacheable = cacheable and built_cacheable
                if cacheable:
                    caches.keep_snapshot(cache_key, snapshot)
            text = page_document(
                context, snapshot, generation=_generation(cache_key) if cacheable else None,
                start=0, superseded=False, **filters,
            )
        if text is None:
            return ToolOutput(_ORIGIN_WITHHELD, is_error=True)
        return ToolOutput(text)

    handler.caches = caches  # type: ignore[attr-defined]  # read by retention tests only

    return ToolSpec(
        name="run_api_inventory",
        description=(
            "Read-only run-wide cache of JavaScript bundles already parsed and API endpoints "
            "discovered across all workers in this run. Call this BEFORE fetching a JS bundle "
            "again so you reuse already-parsed routes, query parameters, and visited statuses "
            "without duplicating large script GETs."
        ),
        parameters={
            "type": "object",
            "properties": {
                "origin": {
                    "type": "string",
                    "description": "Bare HTTP(S) target origin, e.g. https://bank.ctype.cloud",
                },
                "path_prefix": {
                    "type": "string",
                    "description": "Optional path prefix filter, e.g. /api/faqs",
                },
                "method": {
                    "type": "string",
                    "description": "Optional HTTP method filter, e.g. GET or POST",
                },
                "unvisited_only": {
                    "type": "boolean",
                    "description": (
                        "When true, return only discovered leads not yet visited by HTTP."
                    ),
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 300,
                    "default": 150,
                },
                "after": {
                    "type": "string",
                    "pattern": AFTER_PATTERN,
                    "description": "page.next of the previous page, to continue that snapshot",
                },
            },
            "required": ["origin"],
            "additionalProperties": False,
        },
        handler=handler,
        public_bound=RUN_API_INVENTORY_BOUND,
    )
