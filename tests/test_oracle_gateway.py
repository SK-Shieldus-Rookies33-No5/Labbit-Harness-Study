"""The oracle gateway: what a child request must look like, and what each side gets to see.

Contract owner: tools/builtin/oracle/gateway.py (design 5.5). If it breaks, a request outside
the approved scope reaches the target, or the evidence is not recorded as this worker's.
Real here: the gateway server, a loopback target, `send_recorded` and the TransactionStore.
Each refusal is checked by what the target received (nothing) beside an admitted request.
"""

from __future__ import annotations

import http.client
import json
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import pytest
from oracle_support import WORKER, Target, page, safe

from base_harness.config import ToolLimits
from base_harness.tools.builtin.common.http import send_recorded
from base_harness.tools.builtin.oracle.baseline import BaselineRequest
from base_harness.tools.builtin.oracle.gateway import GatewayCounters, OracleGateway
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext
from base_harness.verdict_tiers import owned_http_anchor

CALL = "o1"


def _baseline(target: Target, query=(("q", "books"), ("page", "2"))) -> BaselineRequest:
    return BaselineRequest(
        call_id="h1", owned=True, method="GET", scheme="http", host="127.0.0.1",
        port=target.port, path="/search", query=tuple(query),
        headers=(("Accept", "text/html"),), status=200, content_type="text/html",
    )


def _gateway(target: Target, store: TransactionStore, *, max_requests: int = 5,
             child_body=lambda text: text, query=(("q", "books"), ("page", "2")),
             roles: list | None = None,
             baseline: BaselineRequest | None = None) -> OracleGateway:
    baseline = baseline or _baseline(target, query)

    def send(transaction_id: str, url: str, headers, role: str, body=None) -> dict[str, Any]:
        if roles is not None:
            roles.append(role)
        return send_recorded(
            {"method": baseline.method, "url": url, "headers": dict(headers)}, body,
            ToolContext(WORKER, transaction_id, timeout_s=2.0),
            store=store, limits=ToolLimits(), transport=None, proxy=None, auth_store=None,
            producer_call_id=CALL,
        )

    return OracleGateway(
        baseline, call_id=CALL, target_param="q", max_requests=max_requests,
        send=send, child_body=child_body,
    )


def _address(gateway: OracleGateway) -> tuple[str, int, str]:
    """Host, port and the secret path prefix of the address the child is given."""
    parts = urlsplit(gateway.base_url)
    return parts.hostname, parts.port, parts.path


def _child(gateway: OracleGateway, path: str, *, method: str = "GET", body: str | None = None,
           headers: dict[str, str] | None = None, prefixed: bool = True):
    """One request as the child sends it: below the call prefix unless `prefixed` is False.
    A target that is not a path (an absolute URL) is sent as written."""
    host, port, prefix = _address(gateway)
    if prefixed and path.startswith("/"):
        path = prefix + path
    connection = http.client.HTTPConnection(host, port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {
            "User-Agent": "child/1", "X-Request-ID": "abc", "Cookie": "child=1"})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read().decode("utf-8")
    finally:
        connection.close()


def test_admitted_request_is_rebuilt_recorded_and_answered(tmp_path) -> None:
    store, roles = TransactionStore(), []
    with Target(safe) as target, _gateway(target, store, roles=roles) as gateway:
        assert gateway.base_url.startswith("http://127.0.0.1:")
        status, headers, body = _child(gateway, "/search?q=a%20b%26c%3D%3Cd%3E")
        assert (status, body) == (200, "<p>results for a b&amp;c=&lt;d&gt;</p>")
        assert headers["Content-Type"] == "text/html; charset=utf-8"
        # The target got the baseline URL with only the target value replaced, the baseline
        # headers, and nothing the child sent in its own headers.
        (request,) = target.requests
        assert request["method"] == "GET" and request["path"] == "/search"
        assert request["query"] == [("q", "a b&c=<d>"), ("page", "2")]
        assert request["headers"]["accept"] == "text/html"
        assert "child/1" not in request["headers"]["user-agent"]
        assert not {"x-request-id", "cookie"} & set(request["headers"])
        # A parameter the child repeats with its baseline value is accepted as well.
        assert _child(gateway, "/search?page=2&q=second")[0] == 200
        assert target.requests[1]["query"] == [("q", "second"), ("page", "2")]

        # Records: this worker's own captures, numbered in arrival order, naming the call.
        assert store.ids(WORKER) == ["o1.http.0001", "o1.http.0002"]
        for call_id in store.ids(WORKER):
            record = store.get(WORKER, call_id)
            assert owned_http_anchor(record, call_id=call_id, worker_run_id=WORKER)
            assert (record["producer_call_id"], record["run_id"]) == (CALL, WORKER)
        assert roles == ["oracle_request", "oracle_request"]
        assert gateway.counters() == GatewayCounters(admitted=2)


@pytest.mark.parametrize(("method", "path", "body"), [
    ("GET", "/admin?q=1", None),                    # another path
    ("GET", "/search/?q=1", None),
    ("GET", "/search?q=1&page=3", None),            # another value of a baseline parameter
    ("GET", "/search?q=1&debug=true", None),        # a parameter the baseline lacks
    ("GET", "/search?page=2", None),                # no target parameter
    ("GET", "/search?q=1&q=2", None),               # the target parameter twice
    ("GET", "/search", None),
    ("GET", "http://evil.example/search?q=1", None),  # absolute request target
    ("POST", "/search?q=1", "q=1"),                 # another method, with a body
    ("POST", "/search?q=1", None),
    ("PUT", "/search?q=1", None),
    ("DELETE", "/search?q=1", None),
    ("HEAD", "/search?q=1", None),
    ("GET", "/search?q=1", "payload"),              # a body on the baseline method
])
def test_request_that_is_not_a_variation_of_the_baseline_never_reaches_the_target(
    method: str, path: str, body: str | None
) -> None:
    store = TransactionStore()
    with Target(safe) as target, _gateway(target, store) as gateway:
        status, _, text = _child(gateway, path, method=method, body=body)
        assert (status, text) == (403, "")
        assert target.requests == [] and store.ids(WORKER) == []
        counters = gateway.counters()
        assert (counters.admitted, counters.denied, counters.budget_exceeded) == (0, 1, False)
        assert counters.scope_violation.startswith("blocked ")
        # Paired: the gateway still admits a proper request, and keeps the first reason.
        assert _child(gateway, "/search?q=ok")[0] == 200
        assert len(target.requests) == 1
        _child(gateway, "/other?q=1")
        assert gateway.counters().scope_violation == counters.scope_violation
        assert gateway.counters().denied == 2


def test_chunked_request_is_refused() -> None:
    store = TransactionStore()
    with Target(safe) as target, _gateway(target, store) as gateway:
        status, _, _ = _child(gateway, "/search?q=1", headers={"Transfer-Encoding": "chunked"})
        assert status == 403 and target.requests == []


def test_budget_stops_requests_before_the_target() -> None:
    store = TransactionStore()
    with Target(safe) as target, _gateway(target, store, max_requests=2) as gateway:
        assert [_child(gateway, f"/search?q={i}")[0] for i in range(4)] == [200, 200, 429, 429]
        assert len(target.requests) == 2 and store.ids(WORKER) == ["o1.http.0001", "o1.http.0002"]
        assert gateway.counters() == GatewayCounters(
            admitted=2, denied=2, budget_exceeded=True)


def test_child_sees_status_content_type_and_location_only() -> None:
    def app(request):
        return page("moved", 302, **{
            "Location": f"http://127.0.0.1:{request['headers']['host'].split(':')[1]}/next?t=tok",
            "Set-Cookie": "sid=target-cookie; Path=/", "X-Powered-By": "target",
            "Content-Type": "text/html; charset=iso-8859-1",
        })

    store = TransactionStore()
    with Target(app) as target, _gateway(
        target, store, child_body=lambda text: text.replace("tok", "[masked]")
    ) as gateway:
        status, headers, body = _child(gateway, "/search?q=1")
        assert (status, body) == (302, "moved")
        assert set(headers) == {"Server", "Date", "Content-Type", "Location", "Content-Length",
                                "Connection"}
        # The body is the recorded text re-encoded, so the charset is stated as UTF-8.
        assert headers["Content-Type"] == "text/html; charset=utf-8"
        # The child is shown its own address, with the masked copy of the rest.
        assert headers["Location"] == f"{gateway.base_url}/next?t=[masked]"
        assert target.url not in repr(headers)
        # The host's record keeps what the target really sent.
        recorded = {h["name"]: h["value"] for h in
                    store.get(WORKER, "o1.http.0001")["response"]["headers"]}
        assert recorded["set-cookie"].startswith("sid=target-cookie")


def test_child_body_is_the_masked_copy() -> None:
    store = TransactionStore()
    with Target(lambda request: page("token=abc123 ok")) as target, _gateway(
        target, store, child_body=lambda text: text.replace("abc123", "[masked]")
    ) as gateway:
        assert _child(gateway, "/search?q=1")[2] == "token=[masked] ok"
        assert store.get(WORKER, "o1.http.0001")["response"]["body"]["text"] == "token=abc123 ok"


def test_parameters_the_child_omits_are_filled_from_the_baseline() -> None:
    store = TransactionStore()
    query = (("lang", "ko"), ("q", "books"), ("page", "2"), ("tag", "a"), ("tag", "b"))
    with Target(safe) as target, _gateway(target, store, query=query) as gateway:
        assert _child(gateway, "/search?q=X")[0] == 200
        assert target.requests[0]["query"] == [
            ("lang", "ko"), ("q", "X"), ("page", "2"), ("tag", "a"), ("tag", "b")]


def test_upstream_failure_is_a_502_and_is_counted() -> None:
    store = TransactionStore()
    with Target(safe) as target:
        gateway = _gateway(target, store)
    with gateway:  # the target is closed
        assert _child(gateway, "/search?q=1")[0] == 502
        counters = gateway.counters()
        assert (counters.admitted, counters.upstream_errors) == (1, 1)
        # The attempt is kept as a record without a response.
        assert store.get(WORKER, "o1.http.0001")["response"] is None


def test_send_that_raises_is_a_502() -> None:
    def refuse(*_: Any) -> dict[str, Any]:
        raise RuntimeError("no")

    with Target(safe) as target, OracleGateway(
        _baseline(target), call_id=CALL, target_param="q", max_requests=3,
        send=refuse, child_body=str,
    ) as gateway:
        assert _child(gateway, "/search?q=1")[0] == 502
        assert gateway.counters().upstream_errors == 1 and target.requests == []


def test_requests_are_handled_one_at_a_time() -> None:
    active, peak = [0], [0]

    def app(request):
        active[0] += 1
        peak[0] = max(peak[0], active[0])
        time.sleep(0.15)
        active[0] -= 1
        return page("ok")

    store = TransactionStore()
    with Target(app) as target, _gateway(target, store) as gateway:
        threads = [threading.Thread(target=_child, args=(gateway, f"/search?q={i}"))
                   for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert peak[0] == 1 and len(target.requests) == 4
        assert sorted(store.ids(WORKER)) == [f"o1.http.000{i}" for i in range(1, 5)]


def test_gateway_leaves_no_thread_and_no_listener() -> None:
    store = TransactionStore()
    before = {thread.ident for thread in threading.enumerate()}
    with Target(safe) as target:
        with _gateway(target, store) as gateway:
            _child(gateway, "/search?q=1")
            host, port, _ = _address(gateway)
        with pytest.raises(OSError):
            http.client.HTTPConnection(host, port, timeout=1).request("GET", "/search?q=1")
    assert {thread.ident for thread in threading.enumerate()} - before == set()


def test_target_parameter_must_be_single_in_the_baseline() -> None:
    with Target(safe) as target:
        for query in ((("page", "2"),), (("q", "a"), ("q", "b"))):
            with pytest.raises(ValueError, match="exactly once"):
                OracleGateway(_baseline(target, query), call_id=CALL, target_param="q",
                              max_requests=1, send=lambda *a: {}, child_body=str)


# --------------------------------------------------------------------------- call prefix
#
# Review finding P2-2: the loopback port is open to every local process while a call runs. A
# request must carry the random path prefix only this call's child was given.


@pytest.mark.parametrize("attempt", ["no_prefix", "wrong_prefix", "prefix_only", "prefix_glued"])
def test_request_without_the_call_prefix_is_refused_before_anything_is_sent(attempt: str) -> None:
    store = TransactionStore()
    with Target(safe) as target, _gateway(target, store) as gateway:
        _, _, prefix = _address(gateway)
        assert len(prefix) == 33 and set(prefix[1:]) <= set("0123456789abcdef")
        path = {
            "no_prefix": "/search?q=1",
            "wrong_prefix": "/" + "0" * 32 + "/search?q=1",
            "prefix_only": prefix,
            "prefix_glued": prefix + "search?q=1",
        }[attempt]
        assert path != prefix + "/search?q=1"
        status, _, text = _child(gateway, path, prefixed=False)
        assert (status, text) == (403, "")
        assert target.requests == [] and store.ids(WORKER) == []
        counters = gateway.counters()
        assert (counters.admitted, counters.denied) == (0, 1)
        # The recorded reason says what happened and holds nothing the stranger sent.
        assert counters.scope_violation == "blocked gateway request without the call prefix"
        # Paired: the same request below the prefix is admitted and reaches the target once.
        assert _child(gateway, "/search?q=1")[0] == 200
        assert len(target.requests) == 1 and store.ids(WORKER) == ["o1.http.0001"]


def test_each_gateway_has_its_own_prefix_and_gives_it_only_in_its_address() -> None:
    store = TransactionStore()
    with Target(safe) as target, _gateway(target, store) as one, _gateway(target, store) as two:
        first, second = _address(one)[2], _address(two)[2]
        assert first != second
        # One gateway's prefix does not open another.
        host, port, _ = _address(two)
        connection = http.client.HTTPConnection(host, port, timeout=5)
        try:
            connection.request("GET", first + "/search?q=1")
            assert connection.getresponse().status == 403
        finally:
            connection.close()
        assert target.requests == []
        # The upstream request never carries the prefix.
        assert _child(one, "/search?q=1")[0] == 200
        assert [request["path"] for request in target.requests] == ["/search"]


# --------------------------------------------------------------------------- POST baselines
#
# Contract: for a recorded POST the child still sends a bodiless GET with one parameter, and
# the host writes that value into the recorded body. If it breaks, the target receives a body
# the child shaped, or a field other than the target changes.

JSON_TYPE = "application/json"
FORM_TYPE = "application/x-www-form-urlencoded; charset=UTF-8"
SIBLINGS = {"page": 2, "note": "sibling & value", "ok": True}


def _post_baseline(target: Target, location: str) -> BaselineRequest:
    json_body = (("q", '"books"'), ("page", "2"), ("note", '"sibling & value"'), ("ok", "true"))
    form_body = (("q", "books"), ("page", "2"), ("note", "sibling & value"), ("ok", "true"))
    return BaselineRequest(
        call_id="h1", owned=True, method="POST", scheme="http", host="127.0.0.1",
        port=target.port, path="/search", query=(), headers=(("Accept", "text/html"),),
        status=200, content_type="text/html", location=location,
        body=json_body if location == "json_body" else form_body,
        body_content_type=JSON_TYPE if location == "json_body" else FORM_TYPE,
    )


@pytest.mark.parametrize("location", ["json_body", "form_body"])
def test_post_baseline_gets_the_child_value_in_its_one_field_and_nothing_else(
    location: str,
) -> None:
    store, roles = TransactionStore(), []
    probe = 'a b&c=<d>","admin":"1'
    with Target(safe) as target, _gateway(
        target, store, roles=roles, baseline=_post_baseline(target, location)
    ) as gateway:
        status, headers, _ = _child(
            gateway, "/search?q=a%20b%26c%3D%3Cd%3E%22%2C%22admin%22%3A%221")
        assert status == 200 and headers["Content-Type"] == "text/html; charset=utf-8"
        (request,) = target.requests
        # Upstream: the recorded method, path and Content-Type; no query; the baseline header
        # and nothing the child sent in its own.
        assert (request["method"], request["path"], request["query"]) == ("POST", "/search", [])
        assert request["headers"]["content-type"] == (
            JSON_TYPE if location == "json_body" else FORM_TYPE)
        assert request["headers"]["accept"] == "text/html"
        assert "child/1" not in request["headers"]["user-agent"]
        assert not {"x-request-id", "cookie"} & set(request["headers"])
        # The body: every sibling as recorded, in order, and the probe as the one value of q.
        if location == "json_body":
            assert request["body"] == (
                '{"q":' + json.dumps(probe) + ',"page":2,"note":"sibling & value","ok":true}')
            assert request["fields"] == {"q": probe, **SIBLINGS}
        else:
            assert request["body"] == (
                "q=a%20b%26c%3D%3Cd%3E%22%2C%22admin%22%3A%221"
                "&page=2&note=sibling%20%26%20value&ok=true")
            assert request["fields"] == {
                "q": probe, "page": "2", "note": "sibling & value", "ok": "true"}
        # Recorded as this worker's own POST, with the body that was sent.
        record = store.get(WORKER, "o1.http.0001")
        assert owned_http_anchor(record, call_id="o1.http.0001", worker_run_id=WORKER)
        assert record["request"]["method"] == "POST"
        assert record["request"]["body"]["text"] == request["body"]
        assert (record["producer_call_id"], roles) == (CALL, ["oracle_request"])
        assert gateway.counters() == GatewayCounters(admitted=1)


@pytest.mark.parametrize("location", ["json_body", "form_body"])
@pytest.mark.parametrize(("method", "path", "body"), [
    ("POST", "/search?q=1", None),                  # the child never speaks the upstream method
    ("POST", "/search", '{"q": "1"}'),              # nor sends a body of its own
    ("POST", "/search?q=1", "q=1&admin=1"),
    ("GET", "/search?q=1", '{"admin": true}'),
    ("PUT", "/search?q=1", None),
    ("GET", "/search?q=1&page=2", None),            # a recorded field it was never told
    ("GET", "/search?q=1&admin=1", None),           # a field the baseline lacks
    ("GET", "/search?page=3", None),                # no target parameter
    ("GET", "/search?q=1&q=2", None),
    ("GET", "/admin?q=1", None),                    # another path
])
def test_post_baseline_refuses_a_child_request_that_shapes_the_upstream_body(
    location: str, method: str, path: str, body: str | None
) -> None:
    store = TransactionStore()
    with Target(safe) as target, _gateway(
        target, store, baseline=_post_baseline(target, location)
    ) as gateway:
        status, _, text = _child(gateway, path, method=method, body=body)
        assert (status, text) == (403, "")
        assert target.requests == [] and store.ids(WORKER) == []
        assert gateway.counters().denied == 1 and gateway.counters().scope_violation
        # Paired: the one admitted form still goes through.
        assert _child(gateway, "/search?q=ok")[0] == 200
        assert [r["method"] for r in target.requests] == ["POST"]
        assert target.requests[0]["fields"]["q"] == "ok"


def test_post_baseline_without_the_prefix_or_over_budget_sends_nothing() -> None:
    store = TransactionStore()
    with Target(safe) as target, _gateway(
        target, store, max_requests=1, baseline=_post_baseline(target, "json_body")
    ) as gateway:
        assert _child(gateway, "/search?q=1", prefixed=False)[0] == 403
        assert target.requests == []
        assert _child(gateway, "/search?q=1")[0] == 200
        assert _child(gateway, "/search?q=2")[0] == 429
        assert len(target.requests) == 1 and gateway.counters().budget_exceeded
