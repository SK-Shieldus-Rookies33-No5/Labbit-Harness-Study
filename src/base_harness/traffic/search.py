"""Read a bounded page from the run's masked traffic component."""

import json
import sqlite3
from pathlib import Path
from typing import Any

from base_harness.errors import TrafficStoreUnreadable
from base_harness.run_db import NAME
from base_harness.types import to_jsonable

from .page_snapshot import TrafficPageSnapshots
from .store import TrafficSchemaError, TrafficStore

_TEXT_QUERY_MAX_SCAN = 5000
_TEXT_QUERY_MAX_MATCHES = 500


def search_traffic_page(
    snapshots: TrafficPageSnapshots, run_id: str, run_dir: Path, **filters: Any
) -> dict[str, Any]:
    """Describe coverage of a bounded, read-only search over one run."""
    text_query = filters.pop("text_query", None)
    offset = filters.pop("offset", 0)
    limit = filters.pop("limit", None)
    if limit is None:
        limit = _TEXT_QUERY_MAX_MATCHES if text_query else 100
    if type(limit) is not int or not 1 <= limit <= 500 or type(offset) is not int or offset < 0:
        raise ValueError("invalid traffic pagination")
    allowed = {
        "intent_id",
        "worker_run_id",
        "transaction_id",
        "call_id",
        "source",
        "method",
        "url_prefix",
        "target",
        "status_code",
        "as_of_seq",
    }
    if set(filters) - allowed:
        raise ValueError("unsupported search_traffic filter(s)")
    requested_seq = filters.pop("as_of_seq", None)
    if requested_seq is not None and (type(requested_seq) is not int or requested_seq < 0):
        raise ValueError("invalid as_of_seq")
    search = {
        "storage": "not_configured",
        "coverage": "complete",
        "scanned": 0,
        "scan_limit": _TEXT_QUERY_MAX_SCAN if text_query else None,
        "as_of_seq": None,
    }
    missing = {
        "run_id": run_id,
        "entries": (),
        "total": 0,
        "returned_count": 0,
        "matched_total": None,
        "has_more": False,
        "search": search,
    }

    def query(store: TrafficStore) -> dict[str, Any]:
        seq = store.last_seq(run_id)
        if requested_seq is not None:
            seq = min(seq, requested_seq)
        scope = dict(filters, run_id=run_id, as_of_seq=seq)
        page_search = dict(search, storage="available", as_of_seq=seq)
        if not text_query:
            matched = store.count(**scope)
            entries = store.search(**scope, limit=limit, offset=offset) if offset < matched else ()
            page_search["scanned"] = len(entries)
            more = offset + len(entries) < matched
        else:
            needle = str(text_query).lower()
            page_hits = []
            match_count = 0
            scanned = 0
            while scanned < _TEXT_QUERY_MAX_SCAN:
                batch = store.search(**scope, limit=200, offset=scanned)
                scanned += len(batch)
                for entry in batch:
                    record_text = json.dumps(to_jsonable(entry.record), ensure_ascii=False)
                    if needle in record_text.lower():
                        if offset <= match_count < offset + limit:
                            page_hits.append(entry)
                        match_count += 1
                if len(batch) < 200:
                    break
            limited = scanned == _TEXT_QUERY_MAX_SCAN and store.has_after(
                **scope, after_seq=batch[-1].seq
            )
            page_search.update(scanned=scanned, coverage="scan_limited" if limited else "complete")
            entries = tuple(page_hits)
            matched = None if limited else match_count
            more = match_count > offset + limit
            if limited and not more:
                more = None
        store.verify_snapshot()
        return dict(
            missing,
            search=page_search,
            entries=entries,
            total=len(entries),
            returned_count=len(entries),
            matched_total=matched,
            has_more=more,
        )

    try:
        return snapshots.read(run_id, run_dir if run_dir.is_file() else run_dir / NAME, query)
    except FileNotFoundError:
        return missing
    except (sqlite3.Error, TrafficSchemaError, OSError) as exc:
        raise TrafficStoreUnreadable("traffic store is unreadable") from exc
