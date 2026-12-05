"""Baseline resolution: which recorded request the host may rebuild, and what it takes from it.

Contract owner: tools/builtin/oracle/baseline.py (design 5.3). If it breaks, the oracle is
aimed at a request outside the approved scope, or a recorded credential is replayed. Records
are made by the real sending path over a mock transport into a real TransactionStore; the
cross-worker case goes through a real TrafficStore.
"""

from __future__ import annotations

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.report.reporter import url_in_scope
from base_harness.tools.builtin.common.http import send_recorded
from base_harness.tools.builtin.oracle.baseline import (
    BaselineError,
    BaselineRequest,
    in_approved_scope,
    is_replayable,
    resolve_baseline,
)
from base_harness.tools.builtin.oracle.catalog import ORACLE_KINDS
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import TrafficStore
from base_harness.types import ScopeSpec, ToolContext

WORKER = "worker-1"
ORIGIN = "http://127.0.0.1:18080"
APPROVAL = f"{ORIGIN}/shop/*"
SPEC = ORACLE_KINDS["reflection"]


def _respond(request: httpx.Request) -> httpx.Response:
    if request.url.path.endswith("/down"):
        raise httpx.ConnectError("refused")
    return httpx.Response(200, text="<p>ok</p>", headers={"content-type": "text/html"})


def _record(store: TransactionStore, call_id: str, url: str, *, worker: str = WORKER,
            method: str = "GET", headers: dict[str, str] | None = None) -> None:
    send_recorded(
        {"method": method, "url": url, "headers": headers or {}},
        None if method == "GET" else "", ToolContext(worker, call_id, timeout_s=1.0),
        store=store, limits=ToolLimits(), transport=httpx.MockTransport(_respond),
        proxy=None, auth_store=None,
    )


def _resolve(store: TransactionStore, call_id: str = "h1", param: str = "q", *,
             worker: str = WORKER, approval: str = APPROVAL, **arguments):
    return resolve_baseline(
        store, ToolContext(worker, "o1"),
        {"baseline_call_id": call_id, "target_param": param, **arguments},
        SPEC, approval_url=approval,
    )


def test_own_record_becomes_a_baseline_without_its_credentials() -> None:
    store = TransactionStore()
    _record(store, "h1", f"{ORIGIN}/shop/search?lang=ko&q=a%20b&page=2", headers={
        "Accept": "text/html", "accept-language": "ko", "X-Requested-With": "XMLHttpRequest",
        "Cookie": "sid=recorded-cookie", "Authorization": "Bearer recorded-token",
        "X-Api-Key": "recorded-key", "Proxy-Authorization": "Basic cHJveHk=",
        "User-Agent": "recorder/1", "Referer": f"{ORIGIN}/shop/",
    })
    baseline = _resolve(store)
    assert baseline == BaselineRequest(
        call_id="h1", owned=True, method="GET", scheme="http", host="127.0.0.1", port=18080,
        path="/shop/search", query=(("lang", "ko"), ("q", "a b"), ("page", "2")),
        headers=(("Accept", "text/html"), ("Accept-Language", "ko"),
                 ("X-Requested-With", "XMLHttpRequest")),
        status=200, content_type="text/html",
    )
    assert baseline.origin == ORIGIN and baseline.url_without_query == f"{ORIGIN}/shop/search"
    assert baseline.value_of("q") == "a b" and is_replayable(baseline)
    assert "recorded" not in repr(baseline)


def test_errors_name_what_the_model_can_correct() -> None:
    store = TransactionStore()
    _record(store, "h1", f"{ORIGIN}/shop/search?q=1&q=2&page=2")
    _record(store, "post", f"{ORIGIN}/shop/search?q=1", method="POST")
    _record(store, "down", f"{ORIGIN}/shop/down?q=1")
    _record(store, "admin", f"{ORIGIN}/admin/search?q=1")
    cases = {
        ("missing", "q"): "BASELINE_NOT_FOUND",
        ("h1", "q"): "TARGET_PARAM_REPEATED",
        ("h1", "nope"): "TARGET_PARAM_NOT_FOUND",
        ("h1", "page"): None,
        ("post", "q"): "BASELINE_METHOD_UNSUPPORTED",
        ("down", "q"): "BASELINE_NOT_A_REAL_EXCHANGE",
        ("admin", "q"): "BASELINE_OUT_OF_SCOPE",
    }
    for (call_id, param), code in cases.items():
        got = _resolve(store, call_id, param)
        if code is None:
            assert isinstance(got, BaselineRequest)
        else:
            assert isinstance(got, BaselineError) and got.code == code and got.detail
    # A synthetic record is not an exchange with the target.
    store.get(WORKER, "h1")["synthetic"] = True
    assert _resolve(store, "h1", "page").code == "BASELINE_NOT_A_REAL_EXCHANGE"
    # The configured methods narrow what the kind allows.
    got = resolve_baseline(
        store, ToolContext(WORKER, "o1"), {"baseline_call_id": "admin", "target_param": "q"},
        SPEC, approval_url=f"{ORIGIN}/*", methods=("POST",))
    assert got.code == "BASELINE_METHOD_UNSUPPORTED"


@pytest.mark.parametrize(("approval", "url", "inside"), [
    (f"{ORIGIN}/shop/*", f"{ORIGIN}/shop/search", True),
    (f"{ORIGIN}/shop/*", f"{ORIGIN}/shop/a/b", True),
    (f"{ORIGIN}/shop/*", f"{ORIGIN}/shopping", False),
    (f"{ORIGIN}/shop/search", f"{ORIGIN}/shop/search", True),
    (f"{ORIGIN}/shop/search", f"{ORIGIN}/shop/search/x", False),
    (f"{ORIGIN}/*/item", f"{ORIGIN}/a/item", True),
    (f"{ORIGIN}/*/item", f"{ORIGIN}/a/items", False),
    (f"{ORIGIN}/*", "http://127.0.0.1:18081/x", False),          # another port
    (f"{ORIGIN}/*", "https://127.0.0.1:18080/x", False),         # another scheme
    (f"{ORIGIN}/*", "http://localhost:18080/x", False),          # another host
    ("http://shop.example/*", "http://SHOP.example:80/x", True),  # default port, host case
    ("https://shop.example/*", "https://shop.example:8443/x", False),
    ("ftp://shop.example/*", "ftp://shop.example/x", False),
])
def test_approved_scope_is_same_origin_and_a_covered_path(approval, url, inside) -> None:
    assert in_approved_scope(approval, url) is inside


def test_other_workers_record_is_a_masked_reference_that_may_not_be_replayable() -> None:
    """A reference copy hides classified values; the host does not replay around a mask."""
    scope = ScopeSpec(allowed_hosts=("127.0.0.1:18080",))
    store = TransactionStore(durable_sink=TrafficStore(":memory:"))

    def check(url: str):
        return url_in_scope(url, scope)

    with store.worker_binding("wA", "run-1", "intent-a", check):
        _record(store, "plain", f"{ORIGIN}/shop/search?q=books&page=2", worker="wA")
        _record(store, "tokened", f"{ORIGIN}/shop/search?q=books&access_token=tok-9f8e7d6c5b",
                worker="wA")
    store.discard("wA")
    with store.worker_binding("wB", "run-1", "intent-b", check):
        plain = _resolve(store, "plain", worker="wB")
        assert isinstance(plain, BaselineRequest)
        assert (plain.owned, plain.query) == (False, (("q", "books"), ("page", "2")))
        assert is_replayable(plain)
        tokened = _resolve(store, "tokened", worker="wB")
        assert isinstance(tokened, BaselineRequest) and tokened.owned is False
        assert "tok-9f8e7d6c5b" not in repr(tokened)
        assert not is_replayable(tokened)
        assert _resolve(store, "plain", worker="wB", source_worker_run_id="wZ").code == (
            "BASELINE_NOT_FOUND")
    # A worker with no scope bound cannot read other workers' records at all.
    with store.worker_binding("wC", "run-1", "intent-c", None):
        assert _resolve(store, "plain", worker="wC").code == "BASELINE_NOT_FOUND"
