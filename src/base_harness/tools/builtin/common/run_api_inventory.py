"""Run-wide read-only shared API and JS-bundle inventory cache across workers."""

from __future__ import annotations

import hashlib
import json
from typing import Any
from urllib.parse import unquote, unquote_plus, urlsplit

from base_harness.redaction import mask_text, mask_url
from base_harness.tools.transactions import TransactionStore
from base_harness.tools.urls import resolve_http_url
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .api_inventory import (
    SECRET_COVERAGE_WITHHELD_HINT,
    _CONTENT_TYPES,
    _JS_TYPES,
    _MAX_BODY_CHARS,
    _STATIC_SUFFIX,
    _Scripts,
    _js_candidates,
    _origin,
    _safe_endpoint,
)
from .archive_sources import parameter_names
from .endpoints import _candidates

_PAGE_SIZE = 500
_MAX_SCAN_ENTRIES = 5000
_ORIGIN_WITHHELD = (
    "run_api_inventory withheld: the origin could not be verified free of run secrets"
)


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
    """Same run-wide secret index completeness check as `api_inventory`; empty when verified."""
    issues: list[str] = []
    index_complete, indexed_count = store.run_secret_index_state(context.run_id)
    coverage_unknown = not index_complete
    sink = store.durable_sink
    if sink is not None:
        binding = store.get_worker_binding(context.run_id)
        durable_run_id = binding[0] if binding is not None else context.run_id
        local_count = len(store.ids(context.run_id))
        try:
            total_count = sink.count(run_id=durable_run_id)
            current_count = sink.count(run_id=durable_run_id, worker_run_id=context.run_id)
            reference_count = sink.count(run_id=durable_run_id, source="reference")
            current_reference_count = sink.count(
                run_id=durable_run_id, worker_run_id=context.run_id, source="reference"
            )
            # A proxy-only or otherwise unindexed capture may have contained a secret.
            coverage_unknown |= (
                total_count - reference_count != indexed_count
                or current_count - current_reference_count > local_count
            )
        except Exception:
            coverage_unknown = True
            issues.append("durable capture coverage could not be verified")
    if coverage_unknown:
        issues.append(
            "endpoint and script candidates withheld because run-wide secret coverage "
            "is incomplete"
        )
        issues.append(SECRET_COVERAGE_WITHHELD_HINT)
    return issues


def run_api_inventory_tool(store: TransactionStore) -> ToolSpec:
    """Inspect run-wide cached JS bundles and discovered API endpoints without sending HTTP."""

    # Cache parsed JS bundle candidates by content SHA-256 so large SPA bundles
    # (e.g. 400KB+) are parsed at most once across all workers in the run.
    js_parse_cache: dict[str, tuple[tuple[str, str, str], ...]] = {}
    # Cache aggregated inventory by (durable_run_id, origin, last_seq, worker, local_count).
    # The worker slot is "" only for a durable-only snapshot (no local captures), which is the
    # one view every worker of the run shares; otherwise it is the worker's own run ID.
    snapshot_cache: dict[tuple[str, str, int, str, int], dict[str, Any]] = {}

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

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        origin = _origin(args["origin"])
        if origin is None:
            return ToolOutput("Expected a bare HTTP(S) origin", is_error=True)
        path_prefix = str(args.get("path_prefix") or "").strip()
        method_filter = str(args.get("method") or "").strip().upper()
        unvisited_only = bool(args.get("unvisited_only", False))
        max_results = int(args.get("max_results", 150))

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
            withheld = {
                "origin": origin if releasable(context, origin) else None,
                "origin_withheld": not releasable(context, origin),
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
                "scan_truncated": False,
                "issues": issues,
                "cached_scripts": [],
                "unfetched_scripts": [],
                "endpoints": [],
                "note": (
                    "Run-wide inventory withheld: secret coverage could not be verified, so "
                    "no endpoint or script candidate is released. Leads grant no HTTP approval."
                ),
            }
            return ToolOutput(json.dumps(withheld, ensure_ascii=False, indent=2))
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

        cached = snapshot_cache.get(cache_key) if cacheable else None
        if cached is None:
            gathered = _iter_run_records(store, context, origin)
            records = gathered.records
            cacheable = cacheable and gathered.durable_ok
            endpoints: dict[tuple[str, str], dict[str, Any]] = {}
            cached_scripts: dict[str, dict[str, Any]] = {}
            referenced_scripts: set[str] = set()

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
                    parsed_js = js_parse_cache.get(digest)
                    if parsed_js is None:
                        try:
                            parsed_js = tuple(_js_candidates(text))
                        except Exception:
                            parsed_js = ()
                        js_parse_cache[digest] = parsed_js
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

            all_items = [
                {
                    "method": item["method"],
                    "path": item["path"],
                    "query_params": sorted(item["query_params"]),
                    "observed_statuses": sorted(item["observed_statuses"]),
                    "visited": item["visited"],
                    "sources": sorted(item["sources"]),
                }
                for _, item in sorted(endpoints.items(), key=lambda pair: (pair[0][1], pair[0][0]))
            ]
            cached = {
                "origin": origin,
                "scanned_transactions": len(records),
                "cached_scripts": sorted(cached_scripts.values(), key=lambda s: s["url"]),
                "unfetched_scripts": sorted(referenced_scripts - set(cached_scripts)),
                "all_endpoints": all_items,
                "durable_ok": gathered.durable_ok and cacheable,
                "scan_truncated": gathered.scan_truncated,
            }
            if cacheable:
                snapshot_cache[cache_key] = cached

        # Re-verify every emitted string against the live index: a secret registered after
        # the snapshot was cached must never be released from it.
        all_endpoints = []
        secret_withheld = 0
        for item in cached["all_endpoints"]:
            if not releasable(context, item["path"]) or not releasable(context, item["method"]):
                secret_withheld += 1
                continue
            params = [name for name in item["query_params"] if releasable(context, name)]
            all_endpoints.append({**item, "query_params": params})
        cached_script_items = [
            s for s in cached["cached_scripts"] if script_releasable(context, s["url"])
        ]
        unfetched = [u for u in cached["unfetched_scripts"] if script_releasable(context, u)]
        secret_withheld += (
            len(cached["cached_scripts"]) - len(cached_script_items)
            + len(cached["unfetched_scripts"]) - len(unfetched)
        )
        if not cached["durable_ok"]:
            issues.append(
                "durable run-wide captures could not be read; only current-worker captures "
                "were scanned"
            )
        if cached["scan_truncated"]:
            issues.append(
                f"durable scan stopped at {_MAX_SCAN_ENTRIES} entries; later captures were "
                "not inventoried"
            )
        if secret_withheld:
            issues.append(f"{secret_withheld} candidate(s) withheld by the run secret index")

        if not releasable(context, cached["origin"]):
            return ToolOutput(_ORIGIN_WITHHELD, is_error=True)

        filtered = all_endpoints
        if path_prefix:
            filtered = [e for e in filtered if e["path"].startswith(path_prefix)]
        if method_filter:
            filtered = [e for e in filtered if e["method"] == method_filter]
        if unvisited_only:
            filtered = [e for e in filtered if not e["visited"]]

        truncated = len(filtered) > max_results
        shown = filtered[:max_results]
        visited_count = sum(1 for e in all_endpoints if e["visited"])
        payload = {
            "origin": cached["origin"],
            "analysis_status": (
                "partial"
                if not cached["durable_ok"] or cached["scan_truncated"]
                else "completed"
            ),
            "summary": {
                "scanned_transactions": cached["scanned_transactions"],
                "total_endpoints": len(all_endpoints),
                "visited_endpoints": visited_count,
                "unvisited_endpoints": len(all_endpoints) - visited_count,
                "cached_script_count": len(cached_script_items),
                "unfetched_script_count": len(unfetched),
                "matched_endpoints": len(filtered),
                "truncated": truncated,
            },
            "scan_truncated": cached["scan_truncated"],
            "issues": issues,
            "cached_scripts": cached_script_items,
            "unfetched_scripts": unfetched,
            "endpoints": shown,
            "note": (
                "Read-only run-wide discovery cache across all prior workers. "
                "Do not re-fetch scripts already listed in cached_scripts; "
                "leads are unverified and grant no HTTP approval."
            ),
        }
        return ToolOutput(json.dumps(payload, ensure_ascii=False, indent=2))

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
                    "description": "When true, return only discovered leads not yet visited by HTTP.",
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 300,
                    "default": 150,
                },
            },
            "required": ["origin"],
            "additionalProperties": False,
        },
        handler=handler,
    )
