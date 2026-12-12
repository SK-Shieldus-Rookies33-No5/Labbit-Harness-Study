"""Iter43 slice A (RFC 2.2, 9 A-1 to A-6, A-8 to A-10): run_api_inventory output version 2.

Every assertion about the public shape reads the result of DefaultToolExecutor.execute, where
the masked page is checked. Handler calls are used only for the unmasked bytes (A-8 e) and for
the cache contents (A-10).
"""

from __future__ import annotations

import json
import re
from contextlib import closing

import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin.common import run_api_inventory as module
from base_harness.tools.builtin.common.api_inventory import api_inventory_tool
from base_harness.tools.builtin.common.run_api_inventory import (
    AFTER_PATTERN,
    OVERFLOW_DOCUMENT,
    RETENTION_ISSUE,
    is_inventory_page_v2,
    run_api_inventory_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic.store import TrafficStore
from base_harness.types import ToolCall, ToolContext, ToolStatus
from tests.test_run_api_inventory import _FlakySink, _record

ORIGIN = "https://bank.example"
EXPIRED = (
    '{"v":2,"origin":"https://bank.example","analysis_status":"partial",'
    '"issues":["page cursor expired; call again without after"],'
    '"page":{"expired":true,"next":null,"complete":false}}'
)
# Terminal form (b), stored literally: the v1 withheld content, compact and versioned.
WITHHELD = (
    '{"v":2,"origin":null,"origin_withheld":true,"analysis_status":"partial",'
    '"withheld_reason":"secret_coverage_incomplete","summary":{"scanned_transactions":0,'
    '"total_endpoints":0,"visited_endpoints":0,"unvisited_endpoints":0,"cached_script_count":0,'
    '"unfetched_script_count":0,"matched_endpoints":0,"truncated":false},'
    '"page":{"next":null,"complete":false},"scan_truncated":false,'
    '"issues":["endpoint and script candidates withheld because run-wide secret coverage is '
    'incomplete","[secret_coverage_incomplete] the withheld state is run-wide and does not '
    'clear by calling this tool again; an empty endpoint list here does not mean the target has '
    'no endpoints. Do not repeat the call: read the HTML/JavaScript responses this worker '
    'fetched with http_extract, and report the inventory as unavailable for this reason."],'
    '"cached_scripts":[],"unfetched_scripts":[],"endpoints":[],"note":"Run-wide inventory '
    'withheld: secret coverage could not be verified, so no endpoint or script candidate is '
    'released. Leads grant no HTTP approval."}'
)


def _utf8(text: str) -> int:
    return len(text.encode("utf-8"))


class Inventory:
    """One tool instance behind the real executor, as a worker sees it."""

    def __init__(self, store: TransactionStore, *, secrets: tuple[str, ...] = ()) -> None:
        self.store = store
        self.secrets = secrets
        self.spec = run_api_inventory_tool(store)
        registry = ToolRegistry()
        registry.register(self.spec)
        self.executor = DefaultToolExecutor(
            registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits(),
            extra_secrets=lambda: self.secrets,
        )
        self.calls = 0

    def result(self, worker: str = "w", **args):
        self.calls += 1
        call_id = f"call-{self.calls}"
        return self.executor.execute(
            ToolCall(call_id, "run_api_inventory", {"origin": ORIGIN, **args}),
            ToolContext(worker, call_id),
        )

    def page(self, worker: str = "w", **args) -> dict:
        result = self.result(worker, **args)
        assert result.status is ToolStatus.OK and not result.truncated
        assert _utf8(result.content) <= 16_000 and is_inventory_page_v2(result.content)
        return json.loads(result.content)

    def raw(self, worker: str = "w", **args) -> str:
        """The handler's unmasked text (A-8 e only)."""
        return self.spec.handler({"origin": ORIGIN, **args}, ToolContext(worker, "raw")).content

    def walk(self, worker: str = "w", **args) -> list[dict]:
        pages = [self.page(worker, **args)]
        while pages[-1]["page"]["next"] is not None:
            after = pages[-1]["page"]["next"]
            pages.append(self.page(worker, after=after, **args))
            # A-6: a page that is not terminal never hands back the cursor it was given.
            if pages[-1]["page"]["next"] is not None:
                assert _ordinal(pages[-1]["page"]["next"]) > _ordinal(after)
        return pages


def _ordinal(cursor: str) -> int:
    return int(cursor.rsplit(":", 1)[1])


def _store(urls: list[str], worker: str = "w", run: str = "run") -> TransactionStore:
    store = TransactionStore()
    store.bind_worker(worker, run, "intent")
    for index, url in enumerate(urls):
        store.add(worker, _record(f"tx-{index}", worker, url, "{}"))
    return store


def _paths(pages: list[dict]) -> list[str]:
    return [row["path"] for page in pages for row in page["endpoints"]]


# ------------------------------------------------------------------ A-1, A-6: bounded and complete


EMOJI_PATH = "/api/" + "\U0001F600" * 500  # 2,005 bytes: with 20 parameters over 2,400
LONG_PATH = "/api/" + "x" * 3000  # over the 512-char secret probe: never becomes a row
WIDE = "&".join(f"p{k:02d}=1" for k in range(40)) + "&" + "&".join(
    f"{'n' * 60}{k:02d}=1" for k in range(5)
)


def _a1_urls() -> tuple[list[str], list[str]]:
    paths = [f"/api/r{index:03d}/{'segment' * 8}" for index in range(348)]
    paths += [f"/api/café-{index:02d}/文書" for index in range(30)]
    paths += [f'/api/quote"{index:02d}' for index in range(20)]
    urls = [ORIGIN + path for path in paths]
    urls.append(ORIGIN + "/api/wide?" + WIDE)
    urls.append(ORIGIN + EMOJI_PATH + "?" + WIDE)
    urls.append(ORIGIN + LONG_PATH)
    kept = sorted([*paths, "/api/wide"])
    return urls, kept


def test_a1_pages_are_bounded_valid_and_show_each_kept_row_once_in_order():
    urls, kept = _a1_urls()
    assert len(kept) == 399  # 400 endpoints with the oversize row
    inventory = Inventory(_store(urls))
    pages = inventory.walk()
    assert len(pages) >= 3
    assert _paths(pages) == kept
    first = pages[0]["summary"]
    assert first["oversize_rows_omitted"] == 1 and first["total_endpoints"] == 399
    assert all(page["summary"]["oversize_rows_omitted"] == 1 for page in pages)
    wide = next(row for page in pages for row in page["endpoints"] if row["path"] == "/api/wide")
    assert wide["row_cut"] is True and len(wide["query_params"]) == 20
    assert all(_utf8(name) <= 64 for name in wide["query_params"])
    # Same call twice, same bytes (K6: no timestamp, no counter).
    again = inventory.result(after=pages[0]["page"]["next"])
    assert again.content == inventory.result(after=pages[0]["page"]["next"]).content
    assert inventory.result().content == inventory.result().content


def test_a1_oversize_and_over_long_paths_are_never_shown_under_the_largest_page():
    urls, kept = _a1_urls()
    inventory = Inventory(_store(urls))
    pages = inventory.walk(max_results=300)
    assert _paths(pages) == kept
    for page in pages:
        text = json.dumps(page, ensure_ascii=False)
        assert "\U0001F600" not in text and "x" * 100 not in text
        # The byte bound, not max_results, ended each non-terminal page.
        if page["page"]["next"] is not None:
            assert page["summary"]["shown"] < 300


# ------------------------------------------------------------------------- A-2: recorded shape


def test_a2_a_first_call_sized_like_27b5430f_is_valid_with_status_before_rows():
    bundle = ";".join(f'fetch("/api/v1/resource{index:03d}/items")' for index in range(181))
    bundle += "/*" + "x" * (427_510 - len(bundle) - 4) + "*/"
    assert len(bundle) == 427_510
    store = _store([
        ORIGIN + f"/api/v1/resource{index:03d}/items?page=1&size=20&sort=desc&q=term"
        for index in range(212)
    ])
    store.add("w", _record(
        "bundle", "w", ORIGIN + "/assets/index-x.js", bundle,
        content_type="application/javascript",
    ))
    inventory = Inventory(store)
    result = inventory.result()
    assert not result.truncated and _utf8(result.content) <= 16_000
    text = result.content
    assert text.index('"analysis_status"') < text.index('"endpoints"')
    assert text.index('"issues"') < text.index('"endpoints"')
    page = json.loads(text)
    assert page["v"] == 2 and page["summary"]["total_endpoints"] == 212
    assert page["cached_scripts"] == [{
        "url": ORIGIN + "/assets/index-x.js", "bytes": 427_510, "extracted_candidates": 181,
    }]
    # Version 1 put the same listing in one indented document of more than 20,000 chars,
    # which the executor cut into text that was not JSON.
    rows = [row for page in inventory.walk() for row in page["endpoints"]]
    assert len(rows) == 212
    assert len(json.dumps({"endpoints": rows}, indent=2)) > 20_000


# ---------------------------------------------------------------------------- A-3: scripts


def test_a3_scripts_cannot_crowd_out_rows_and_appear_on_the_first_page_only():
    def script(index: int, kind: str) -> str:
        url = f"{ORIGIN}/assets/{kind}{index:02d}-"
        return url + "s" * (190 - len(url) - 3) + ".js"

    cached = [script(index, "c") for index in range(60)]
    unfetched = [script(index, "u") for index in range(60)]
    assert {len(url) for url in cached + unfetched} == {190}
    html = "".join(f'<script src="{url[len(ORIGIN):]}"></script>' for url in cached + unfetched)
    store = _store([ORIGIN + f"/api/item{index:03d}" for index in range(200)])
    store.add("w", _record("html", "w", ORIGIN + "/", html, content_type="text/html"))
    for index, url in enumerate(cached):
        store.add("w", _record(
            f"js-{index}", "w", url, 'fetch("/api/item000")',
            content_type="application/javascript",
        ))
    inventory = Inventory(store)
    pages = inventory.walk(max_results=40)
    first = pages[0]
    head = {key: value for key, value in first.items() if key != "endpoints"}
    assert _utf8(json.dumps(head, ensure_ascii=False, separators=(",", ":"))) <= 8_000
    summary = first["summary"]
    assert (summary["cached_script_count"], summary["unfetched_script_count"]) == (60, 60)
    shown = len(first["cached_scripts"]) + len(first["unfetched_scripts"])
    assert 0 < shown < 120 and summary["scripts_omitted"] == 120 - shown
    assert [row["url"] for row in first["cached_scripts"]] == cached[:len(first["cached_scripts"])]
    assert first["endpoints"]
    assert len(pages) > 1
    for later in pages[1:]:
        assert "cached_scripts" not in later and "unfetched_scripts" not in later
        assert later["summary"]["scripts_omitted"] == 0
    assert len(_paths(pages)) == 200


# ---------------------------------------------------------------------- A-4: secrets per page


def test_a4_a_secret_registered_between_pages_withholds_only_its_row():
    store = _store([ORIGIN + f"/api/row{index:02d}" for index in range(10)] + [
        ORIGIN + "/api/zq7v4m9late?token=1",
    ])
    inventory = Inventory(store)
    first = inventory.page(max_results=3)
    cursor = first["page"]["next"]
    assert re.fullmatch(AFTER_PATTERN, cursor)
    assert "row" not in cursor and "api" not in cursor and "token" not in cursor
    store.register_run_secrets("w", "zq7v4m9late")
    second = inventory.page(after=cursor, max_results=20)
    paths = [row["path"] for row in second["endpoints"]]
    assert "/api/zq7v4m9late" not in paths and "zq7v4m9late" not in json.dumps(second)
    assert "/api/row09" in paths  # the neighbouring row
    assert second["summary"]["secret_withheld"] == 1
    assert second["page"]["next"] is None and second["page"]["complete"] is True


def test_a4_unverified_coverage_returns_the_stored_withheld_document():
    store = _store([ORIGIN + "/api/row", ORIGIN + "/api/row2"])
    inventory = Inventory(store)
    cursor = inventory.page(max_results=1)["page"]["next"]
    assert cursor is not None
    store.mark_run_secret_coverage_incomplete("w")
    assert inventory.result().content == WITHHELD
    assert inventory.result(after=cursor).content == WITHHELD
    assert json.loads(WITHHELD)["page"]["next"] is None


# ------------------------------------------------------------------------ A-5: generations


def test_a5_an_old_cursor_reads_its_own_generation_and_reports_superseded(tmp_path):
    with closing(TrafficStore(tmp_path / "run.sqlite3")) as sink:
        store = TransactionStore(durable_sink=sink)
        store.bind_worker("w1", "run", "recon")
        store.bind_worker("w2", "run", "reader")
        for index in range(6):
            store.add("w1", _record(f"tx-{index}", "w1", f"{ORIGIN}/api/a{index}", "{}"))
        inventory = Inventory(store)
        first = inventory.page("w2", max_results=2)
        assert first["page"]["superseded"] is False
        store.add("w1", _record("tx-new", "w1", f"{ORIGIN}/api/a2b", "{}"))
        rest = [inventory.page("w2", after=first["page"]["next"], max_results=2)]
        while rest[-1]["page"]["next"]:
            rest.append(inventory.page("w2", after=rest[-1]["page"]["next"], max_results=2))
        assert all(page["page"]["superseded"] is True for page in rest)
        old = _paths([first, *rest])
        assert old == [f"/api/a{index}" for index in range(6)]
        fresh = inventory.page("w2", max_results=10)
        assert "/api/a2b" in _paths([fresh]) and fresh["page"]["superseded"] is False


def test_a5_evicted_foreign_run_and_foreign_worker_cursors_return_the_same_expired_bytes(
    tmp_path,
):
    with closing(TrafficStore(tmp_path / "run.sqlite3")) as sink:
        store = TransactionStore(durable_sink=sink)
        store.bind_worker("w1", "run-1", "recon")
        store.bind_worker("reader", "run-1", "reader")
        store.bind_worker("foreign", "run-2", "other")
        store.bind_worker("w3", "run-1", "local")
        for index in range(3):
            store.add("w1", _record(f"tx-{index}", "w1", f"{ORIGIN}/api/a{index}", "{}"))
        inventory = Inventory(store)
        shared = inventory.page("reader", max_results=1)["page"]["next"]
        # Another run: same origin, same tool instance, a durable-only generation of run-1.
        assert inventory.result("foreign", after=shared).content == EXPIRED
        # Another worker's local captures: w1's generation includes its unpersisted view.
        local = inventory.page("w1", max_results=1)["page"]["next"]
        assert inventory.result("w3", after=local).content == EXPIRED
        assert inventory.page("w1", after=local)["endpoints"]  # its own worker still reads it
        # Evicted: eight newer generations push the first one out.
        for index in range(8):
            store.add("w1", _record(f"more-{index}", "w1", f"{ORIGIN}/api/m{index}", "{}"))
            inventory.page("reader", max_results=1)
        assert inventory.result("reader", after=shared).content == EXPIRED
        # A cursor this instance never issued, and one past the end of its generation.
        assert inventory.result("reader", after="g000000000000:1").content == EXPIRED
        live = inventory.page("reader", max_results=1)["page"]["next"]
        past = live.split(":")[0] + ":999999"
        assert inventory.result("reader", after=past).content == EXPIRED
        assert is_inventory_page_v2(EXPIRED)


@pytest.mark.parametrize("after", ["g1234:5", "G0123456789ab:1", "g0123456789ab:1234567", "x" * 40])
def test_a5_malformed_after_is_refused_without_quoting_it(after):
    inventory = Inventory(_store([ORIGIN + "/api/row"]))
    result = inventory.result(after=after)
    assert result.status is ToolStatus.INVALID_ARGS
    assert result.content == "invalid arguments: after: pattern"
    assert after not in result.content


# --------------------------------------------- A-8: masking after sizing, masking that breaks shape


def test_a8a_masking_that_lengthens_a_fitted_page_gives_the_overflow_document():
    urls = [ORIGIN + "/api/lead"] + [
        f"{ORIGIN}/api/Z{index:03d}/{'segment' * 10}" for index in range(400)
    ]
    inventory = Inventory(_store(urls), secrets=("Z",))
    first = inventory.page(max_results=1)
    cursor = first["page"]["next"]
    raw = json.loads(inventory.raw(after=cursor, max_results=300))
    assert 15_000 < _utf8(inventory.raw(after=cursor, max_results=300)) <= 16_000
    shown = raw["summary"]["shown"]
    assert shown < 300 and raw["page"]["next"] is not None
    overflowed = inventory.result(after=cursor, max_results=300)
    assert overflowed.content == OVERFLOW_DOCUMENT and not overflowed.truncated
    assert _utf8(OVERFLOW_DOCUMENT) == 196 and json.loads(OVERFLOW_DOCUMENT)["page"]["overflow"]
    retry = inventory.page(after=cursor, max_results=shown // 2)
    assert retry["endpoints"][0]["path"] == raw["endpoints"][0]["path"].replace("Z", "[masked]")
    assert retry["summary"]["shown"] == shown // 2


def _rows_page(inventory: Inventory) -> str:
    return inventory.result(max_results=5).content


def test_a8b_a_secret_that_breaks_a_number_gives_the_overflow_document():
    store = _store([ORIGIN + "/api/one", ORIGIN + "/api/two"])
    store.add("w", _record("tx-401", "w", ORIGIN + "/api/one", "{}", status=401))
    assert '"observed_statuses":[200,401]' in Inventory(store).raw()
    assert _rows_page(Inventory(store, secrets=("200",))) == OVERFLOW_DOCUMENT


@pytest.mark.parametrize("secret", ["endpoints", "page", "next", "summary", "method", "endpoint"])
def test_a8cd_a_secret_equal_to_a_structural_key_gives_the_overflow_document(secret):
    store = _store([ORIGIN + "/api/one", ORIGIN + "/api/two"])
    masked = Inventory(store).raw(max_results=5).replace(secret, "[masked]")
    json.loads(masked)  # masking left valid JSON with a renamed key
    assert not is_inventory_page_v2(masked)
    assert _rows_page(Inventory(store, secrets=(secret,))) == OVERFLOW_DOCUMENT


def test_a8c_each_half_of_the_key_check_refuses_alone():
    page = json.loads(Inventory(_store([ORIGIN + "/api/one"])).raw())
    assert is_inventory_page_v2(json.dumps(page))
    missing = {key: value for key, value in page.items() if key != "endpoints"}
    assert not is_inventory_page_v2(json.dumps(missing))  # required key missing, no unknown key
    unknown = {**page, "[masked]": []}
    assert not is_inventory_page_v2(json.dumps(unknown))  # unknown key, required key present
    row = page["endpoints"][0]
    assert not is_inventory_page_v2(json.dumps({**page, "endpoints": [{**row, "x": 1}]}))
    assert not is_inventory_page_v2(json.dumps({**page, "summary": {**page["summary"], "x": 1}}))
    assert not is_inventory_page_v2(json.dumps({**page, "page": {**page["page"], "x": 1}}))


def test_a8e_every_form_the_handler_writes_passes_the_check_and_is_emitted_unchanged(tmp_path):
    inventory = Inventory(_store([ORIGIN + f"/api/r{index}" for index in range(5)]))
    first = inventory.raw(max_results=2)
    later = inventory.raw(max_results=2, after=json.loads(first)["page"]["next"])
    last = inventory.raw(max_results=2, after=json.loads(later)["page"]["next"])
    assert json.loads(last)["page"] == {
        "generation": json.loads(first)["page"]["generation"], "next": None,
        "complete": True, "superseded": False,
    }
    expired = inventory.raw(after="g000000000000:0")
    assert expired == EXPIRED
    with closing(TrafficStore(tmp_path / "run.sqlite3")) as traffic:
        sink = _FlakySink(traffic)
        flaky = TransactionStore(durable_sink=sink)
        flaky.bind_worker("w", "run", "intent")
        flaky.add("w", _record("tx", "w", ORIGIN + "/api/local", "{}"))
        sink.fail_search = True
        uncached_inventory = Inventory(flaky)
        uncached = uncached_inventory.raw()
        assert json.loads(uncached)["page"]["generation"] is None
        assert "durable run-wide captures could not be read" in uncached
        assert uncached_inventory.result().content == uncached
    withheld_store = _store([ORIGIN + "/api/r"])
    withheld_store.mark_run_secret_coverage_incomplete("w")
    withheld = Inventory(withheld_store).raw()
    assert withheld == WITHHELD
    for text in (first, later, last, expired, uncached, withheld, OVERFLOW_DOCUMENT):
        assert is_inventory_page_v2(text), text[:80]
    # Twin: without a secret the executor emits the handler's bytes.
    second = {"max_results": 2, "after": json.loads(first)["page"]["next"]}
    for args in ({"max_results": 2}, second):
        assert inventory.result(**args).content == inventory.raw(**args)
    # A known secret inside a path value only: a valid page with that value masked.
    secret = Inventory(_store([ORIGIN + "/api/hunter2x", ORIGIN + "/api/b"]), secrets=("hunter2x",))
    page = secret.page()
    assert [row["path"] for row in page["endpoints"]] == ["/api/b", "/api/[masked]"]


# ------------------------------------------------------------------------- A-9: request size


BASE_SCHEMA_CHARS = {"run_api_inventory": 968, "api_inventory": 1274}  # measured at 738e023


def test_a9_the_two_inventory_schemas_grow_by_under_400_chars_against_base():
    store = TransactionStore()
    now = {
        spec.name: len(json.dumps(spec.function_schema(), ensure_ascii=False))
        for spec in (run_api_inventory_tool(store), api_inventory_tool(store))
    }
    growth = sum(now.values()) - sum(BASE_SCHEMA_CHARS.values())
    assert 0 < growth < 400


# --------------------------------------------------------------------- A-10: retention by content


def test_a10_at_most_eight_snapshots_are_held_and_evicted_cursors_expire():
    store = _store([ORIGIN + "/api/seed", ORIGIN + "/api/seed2"])
    inventory = Inventory(store)
    caches = inventory.spec.handler.caches
    cursors = []
    for index in range(20):
        store.add("w", _record(f"gen-{index}", "w", f"{ORIGIN}/api/g{index:02d}", "{}"))
        cursors.append(inventory.page(max_results=1)["page"]["next"])
    assert len(caches.snapshots) == 8 and len(caches.generations) == 8
    assert [inventory.result(after=c).content == EXPIRED for c in cursors] == [True] * 12 + [
        False
    ] * 8


def test_a10_a_build_over_the_row_and_byte_limits_keeps_a_bounded_snapshot(monkeypatch):
    query = "&".join(f"param{k:02d}={k}" for k in range(40))
    paths = [f"/api/{'p' * 300}/{index:04d}" for index in range(6000)]
    store = _store([f"{ORIGIN}{path}?{query}" for path in paths])
    inventory = Inventory(store)
    page = inventory.page(max_results=300)
    assert RETENTION_ISSUE in page["issues"] and page["analysis_status"] == "partial"
    (snapshot,) = inventory.spec.handler.caches.snapshots.values()
    rows = snapshot["rows"]
    assert len(rows) <= 5_000 and all(len(row["query_params"]) == 20 for row in rows)
    retained = {key: snapshot[key] for key in ("rows", "cached_scripts", "unfetched_scripts")}
    assert len(json.dumps(retained, ensure_ascii=False, separators=(",", ":")).encode()) <= (
        2_000_000
    )
    assert [row["path"] for row in rows] == sorted(paths)[:len(rows)]


def test_a10_a_bundle_parse_is_bounded_cached_and_evicted_by_count():
    bundle = ";".join(f'x("/api/c{index:05d}")' for index in range(5000))
    store = _store([])
    store.add("w", _record(
        "bundle", "w", ORIGIN + "/assets/app.js", bundle, content_type="application/javascript",
    ))
    inventory = Inventory(store)
    first = inventory.page(max_results=5)
    caches = inventory.spec.handler.caches
    ((kept, dropped),) = caches.parses.values()
    assert len(kept) == 2_000 and dropped is True
    assert len(json.dumps([list(item) for item in kept], separators=(",", ":"))) <= 600_000
    assert RETENTION_ISSUE in first["issues"]
    assert first["cached_scripts"][0]["extracted_candidates"] == 2_000
    # A second worker of the run rebuilds its own snapshot from the cached parse.
    store.bind_worker("w2", "run", "other")
    store.add("w2", _record(
        "copy", "w2", ORIGIN + "/assets/app.js", bundle, content_type="application/javascript",
    ))
    second = inventory.page("w2", max_results=5)
    assert second["endpoints"] == first["endpoints"] and len(caches.parses) == 1
    many = _store([])
    for index in range(40):
        many.add("w", _record(
            f"b{index}", "w", f"{ORIGIN}/assets/b{index:02d}.js", f'x("/api/b{index:02d}")',
            content_type="application/javascript",
        ))
    other = Inventory(many)
    other.page()
    assert len(other.spec.handler.caches.parses) == 32


def test_bound_is_declared_on_the_spec_with_the_v2_check():
    spec = run_api_inventory_tool(TransactionStore())
    assert spec.public_bound.max_bytes == 16_000
    assert spec.public_bound.validate is is_inventory_page_v2
    assert spec.public_bound.overflow == OVERFLOW_DOCUMENT
    assert module.PAGE_BYTES == 16_000 and module.HEAD_BYTES == 8_000
