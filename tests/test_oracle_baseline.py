"""Baseline resolution: which recorded request the host may rebuild, and what it takes from it.

Contract owner: tools/builtin/oracle/baseline.py (design 5.3). If it breaks, the oracle is
aimed at a request outside the approved scope, or a recorded credential is replayed. Records
are made by the real sending path over a mock transport into a real TransactionStore; the
cross-worker case goes through a real TrafficStore.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qsl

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
    path_holds_secret,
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
            method: str = "GET", headers: dict[str, str] | None = None,
            body: str = "") -> None:
    send_recorded(
        {"method": method, "url": url, "headers": headers or {}},
        None if method == "GET" else body, ToolContext(worker, call_id, timeout_s=1.0),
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


# --------------------------------------------------------------------------- secrets in the path
#
# Review finding P2-3: the path is given to the child (gateway address) and written into the
# capsule, so a secret in it has no safe way through. Each recognised form has a plain path
# beside it.

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlLXZhbHVl"


@pytest.mark.parametrize(("path", "known", "secret"), [
    ("/reset/tok-9f8e7d6c5b4a", ("tok-9f8e7d6c5b4a",), True),       # a registered secret
    ("/reset/tok%2D9f8e7d6c5b4a", ("tok-9f8e7d6c5b4a",), True),      # the same, percent-encoded
    ("/a/tok-9f8e7d6c5b4a/search", ("tok-9f8e7d6c5b4a",), True),     # in the middle
    ("/reset/tok-9f8e7d6c5b4a", (), False),                          # unknown: an opaque ID
    ("/reset/tok-9f8e7d6c5b4a", ("another-secret-value",), False),
    (f"/verify/{JWT}", (), True),                                    # a JSON Web Token
    ("/verify/eyJ.not.atoken", (), False),
    ("/shop;jsessionid=A1B2C3D4E5F6/search", (), True),              # a session path parameter
    ("/shop;token=abcdef123456/search", (), True),
    ("/shop;lang=ko/search", (), False),
    ("/shop;jsessionid=/search", (), False),                         # a name without a value
    ("/api/items/550e8400-e29b-41d4-a716-446655440000", (), False),  # an object ID
    ("/shop/search", ("tok-9f8e7d6c5b4a",), False),
    ("/", (), False),
])
def test_path_secret_recognition(path: str, known: tuple[str, ...], secret: bool) -> None:
    assert path_holds_secret(path, known) is secret
    baseline = BaselineRequest(
        call_id="h1", owned=True, method="GET", scheme="http", host="127.0.0.1", port=18080,
        path=path, query=(("q", "books"),), headers=(), status=200, content_type="text/html",
    )
    assert is_replayable(baseline, known) is not secret
    # Without the run's secrets only the structural forms are recognised.
    assert is_replayable(baseline) is not path_holds_secret(path)


# --------------------------------------------------------------------------- POST bodies
#
# Contract: a recorded POST is a baseline only as a flat JSON object or a form body whose
# target field the host can replace alone (location json_body / form_body). If it breaks, the
# host sends a state-changing request it could not rebuild faithfully, or one that carries a
# credential. Expected bodies are written out here, not derived from the code under test.

JSON_TYPE = "application/json"
FORM_TYPE = "application/x-www-form-urlencoded; charset=UTF-8"
JSON_BODY = '{"q": "a b", "page": 2, "ratio": 1.50, "ok": true, "none": null, "name": "é\\"x"}'
FORM_BODY = "q=a+b&page=2&note=%26x%3D1&empty="


def _post(store: TransactionStore, call_id: str, body: str, content_type: str = JSON_TYPE, *,
          path: str = "/shop/search", worker: str = WORKER, **headers: str) -> None:
    _record(store, call_id, f"{ORIGIN}{path}", worker=worker, method="POST", body=body,
            headers={"Content-Type": content_type, "Accept": "application/json", **headers})


def _resolve_post(store: TransactionStore, call_id: str, location: str, param: str = "q",
                  methods: tuple[str, ...] = ("GET", "POST"), **arguments):
    return resolve_baseline(
        store, ToolContext(arguments.pop("worker", WORKER), "o1"),
        {"baseline_call_id": call_id, "target_param": param, "location": location, **arguments},
        SPEC, approval_url=APPROVAL, methods=methods,
    )


def test_json_post_becomes_a_baseline_whose_one_field_the_host_replaces() -> None:
    store = TransactionStore()
    _post(store, "p1", JSON_BODY, Cookie="sid=recorded-cookie", Authorization="Bearer recorded")
    baseline = _resolve_post(store, "p1", "json_body")
    assert isinstance(baseline, BaselineRequest)
    assert (baseline.method, baseline.location, baseline.query) == ("POST", "json_body", ())
    assert (baseline.path, baseline.body_content_type) == ("/shop/search", JSON_TYPE)
    assert baseline.headers == (("Accept", "application/json"),)
    # The recorded Content-Type is sent again; no credential header is.
    assert baseline.replay_headers == (
        ("Accept", "application/json"), ("Content-Type", JSON_TYPE))
    assert "recorded" not in repr(baseline)
    assert baseline.value_of("q") == "a b" and is_replayable(baseline)
    # As recorded: the same members in the same order, numbers digit for digit.
    url, body = baseline.rebuilt()
    assert url == f"{ORIGIN}/shop/search"
    assert body == '{"q":"a b","page":2,"ratio":1.50,"ok":true,"none":null,"name":"\\u00e9\\"x"}'
    assert json.loads(body) == json.loads(JSON_BODY)
    # Replaced: only the target member differs, and the value is one JSON string whatever
    # it holds (it cannot add a member or close the object).
    probe = 'x","admin":true,"y":"<ptaiRX9173>\\'
    url, body = baseline.rebuilt("q", probe)
    assert url == f"{ORIGIN}/shop/search"
    assert body.endswith(',"page":2,"ratio":1.50,"ok":true,"none":null,"name":"\\u00e9\\"x"}')
    assert json.loads(body) == {**json.loads(JSON_BODY), "q": probe}
    assert list(json.loads(body)) == ["q", "page", "ratio", "ok", "none", "name"]
    # A member that is not a string is not a target; the others are.
    assert _resolve_post(store, "p1", "json_body", "name").value_of("name") == 'é"x'
    for param in ("page", "ratio", "ok", "none"):
        assert _resolve_post(store, "p1", "json_body", param).code == "BASELINE_BODY_UNSUPPORTED"


def test_form_post_becomes_a_baseline_whose_one_field_the_host_replaces() -> None:
    store = TransactionStore()
    _post(store, "p1", FORM_BODY, FORM_TYPE)
    baseline = _resolve_post(store, "p1", "form_body")
    assert isinstance(baseline, BaselineRequest)
    assert (baseline.method, baseline.location, baseline.query) == ("POST", "form_body", ())
    assert baseline.body == (("q", "a b"), ("page", "2"), ("note", "&x=1"), ("empty", ""))
    assert baseline.replay_headers[-1] == ("Content-Type", FORM_TYPE)
    assert baseline.value_of("q") == "a b" and is_replayable(baseline)
    assert baseline.rebuilt() == (
        f"{ORIGIN}/shop/search", "q=a%20b&page=2&note=%26x%3D1&empty=")
    probe = "1' OR '1'='1&admin=1#<x>"
    url, body = baseline.rebuilt("q", probe)
    assert url == f"{ORIGIN}/shop/search"
    assert parse_qsl(body, keep_blank_values=True) == [
        ("q", probe), ("page", "2"), ("note", "&x=1"), ("empty", "")]


@pytest.mark.parametrize(("location", "content_type", "body", "param", "code"), [
    # The parameter is not there, or not once.
    ("json_body", JSON_TYPE, '{"page": 2}', "q", "TARGET_PARAM_NOT_FOUND"),
    ("json_body", JSON_TYPE, "{}", "q", "TARGET_PARAM_NOT_FOUND"),
    ("form_body", FORM_TYPE, "page=2", "q", "TARGET_PARAM_NOT_FOUND"),
    ("form_body", FORM_TYPE, "", "q", "TARGET_PARAM_NOT_FOUND"),
    ("form_body", FORM_TYPE, "q=1&q=2", "q", "TARGET_PARAM_REPEATED"),
    # Not well-formed, or not an object.
    ("json_body", JSON_TYPE, '{"q": "a"', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", JSON_TYPE, "", "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", JSON_TYPE, '["q"]', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", JSON_TYPE, '"q"', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", JSON_TYPE, '{"q": "a", "n": NaN}', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", JSON_TYPE, '{"q": "a", "q": "b"}', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", JSON_TYPE, '{"q": "a", "page": 1, "page": 2}', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("form_body", FORM_TYPE, "q=1&flag", "q", "BASELINE_BODY_UNSUPPORTED"),
    ("form_body", FORM_TYPE, "q=%ff", "q", "BASELINE_BODY_UNSUPPORTED"),
    # A stray % is kept literally by the parser but written back as %25: a sibling would change.
    ("form_body", FORM_TYPE, "q=a&note=100%", "q", "BASELINE_BODY_UNSUPPORTED"),
    ("form_body", FORM_TYPE, "q=a&note=%ZZ", "q", "BASELINE_BODY_UNSUPPORTED"),
    # Not flat: the target lies deeper, or a sibling is an object or an array.
    ("json_body", JSON_TYPE, '{"filter": {"q": "a"}}', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", JSON_TYPE, '{"q": "a", "filter": {"x": 1}}', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", JSON_TYPE, '{"q": "a", "tags": ["x"]}', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", JSON_TYPE, '{"q": ["a"]}', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", JSON_TYPE, '{"q": 5}', "q", "BASELINE_BODY_UNSUPPORTED"),
    # The body is not what the location says.
    ("json_body", FORM_TYPE, "q=a", "q", "BASELINE_BODY_UNSUPPORTED"),
    ("form_body", JSON_TYPE, '{"q": "a"}', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", "text/plain", '{"q": "a"}', "q", "BASELINE_BODY_UNSUPPORTED"),
    ("json_body", "application/json; charset=latin-1", '{"q": "a"}', "q",
     "BASELINE_BODY_UNSUPPORTED"),
    ("form_body", "multipart/form-data; boundary=x", "q=a", "q", "BASELINE_BODY_UNSUPPORTED"),
    # A POST is not replayed as a query baseline.
    ("query", JSON_TYPE, '{"q": "a"}', "q", "BASELINE_LOCATION_MISMATCH"),
    ("header", JSON_TYPE, '{"q": "a"}', "q", "BASELINE_LOCATION_MISMATCH"),
])
def test_post_body_the_host_cannot_rebuild_is_a_tool_error(
    location: str, content_type: str, body: str, param: str, code: str
) -> None:
    store = TransactionStore()
    _post(store, "bad", body, content_type)
    got = _resolve_post(store, "bad", location, param)
    assert isinstance(got, BaselineError) and got.code == code and got.detail
    # Nothing of the body is repeated in the error the model reads.
    assert body not in got.detail or not body
    # Paired: a well-formed body of that kind resolves through the same call.
    _post(store, "json", '{"q": "a", "page": 2}')
    _post(store, "form", "q=a&page=2", FORM_TYPE)
    assert isinstance(_resolve_post(store, "json", "json_body"), BaselineRequest)
    assert isinstance(_resolve_post(store, "form", "form_body"), BaselineRequest)


def test_method_and_location_pair_one_way_only() -> None:
    store = TransactionStore()
    _record(store, "get", f"{ORIGIN}/shop/search?q=a")
    _post(store, "post", '{"q": "a"}')
    _record(store, "post_query", f"{ORIGIN}/shop/search?q=a", method="POST",
            headers={"Content-Type": JSON_TYPE}, body='{"q": "a"}')
    cases = {
        ("get", "query"): None,
        ("get", "json_body"): "BASELINE_LOCATION_MISMATCH",
        ("get", "form_body"): "BASELINE_LOCATION_MISMATCH",
        ("post", "json_body"): None,
        ("post", "query"): "BASELINE_LOCATION_MISMATCH",
        # The parameter has one place: a POST whose URL carries a query is not replayed.
        ("post_query", "json_body"): "BASELINE_BODY_UNSUPPORTED",
        ("post_query", "query"): "BASELINE_LOCATION_MISMATCH",
    }
    for (call_id, location), code in cases.items():
        got = _resolve_post(store, call_id, location)
        assert (None if isinstance(got, BaselineRequest) else got.code) == code, (call_id, location)
    # A run that holds no POST approval admits no POST baseline, whatever the location; one
    # that holds only a POST approval admits no GET baseline.
    for location in ("json_body", "query"):
        got = _resolve_post(store, "post", location, methods=("GET",))
        assert got.code == "BASELINE_METHOD_UNSUPPORTED"
    assert _resolve_post(store, "get", "query", methods=("POST",)).code == (
        "BASELINE_METHOD_UNSUPPORTED")
    assert isinstance(_resolve_post(store, "post", "json_body", methods=("POST",)), BaselineRequest)


def test_request_body_that_was_not_recorded_whole_is_not_a_baseline() -> None:
    store = TransactionStore()
    for call_id, change in (("cut", {"truncated": True}), ("lossy", {"text_lossy": True}),
                            ("absent", {"state": "not_applicable"}), ("whole", {})):
        _post(store, call_id, '{"q": "a", "page": 2}')
        store.get(WORKER, call_id)["request"]["body"].update(change)
    for call_id in ("cut", "lossy", "absent"):
        got = _resolve_post(store, call_id, "json_body")
        assert isinstance(got, BaselineError) and got.code == "BASELINE_BODY_UNSUPPORTED", call_id
    assert isinstance(_resolve_post(store, "whole", "json_body"), BaselineRequest)


@pytest.mark.parametrize(("location", "content_type", "body", "known", "replayable"), [
    ("json_body", JSON_TYPE, '{"q": "a", "page": 2, "note": "plain"}', (), True),
    ("form_body", FORM_TYPE, "q=a&page=2&note=plain", (), True),
    # A masking mark where a value was.
    ("json_body", JSON_TYPE, '{"q": "a", "note": "[masked]"}', (), False),
    ("json_body", JSON_TYPE, '{"q": "[masked]"}', (), False),
    ("form_body", FORM_TYPE, "q=a&note=%5Bmasked%5D", (), False),
    # A field with a credential name, whatever it holds.
    ("json_body", JSON_TYPE, '{"q": "a", "password": "hunter2"}', (), False),
    ("json_body", JSON_TYPE, '{"q": "a", "token": "abc"}', (), False),
    ("json_body", JSON_TYPE, '{"q": "a", "client_secret": "abc"}', (), False),
    ("form_body", FORM_TYPE, "q=a&password=hunter2", (), False),
    ("form_body", FORM_TYPE, "q=a&token=abc", (), False),
    ("form_body", FORM_TYPE, "q=a&secret=abc", (), False),
    # A value that is a registered secret of the run.
    ("json_body", JSON_TYPE, '{"q": "a", "ref": "tok-9f8e7d6c5b4a"}', ("tok-9f8e7d6c5b4a",), False),
    ("form_body", FORM_TYPE, "q=a&ref=tok-9f8e7d6c5b4a", ("tok-9f8e7d6c5b4a",), False),
    ("json_body", JSON_TYPE, '{"q": "a", "ref": "tok-9f8e7d6c5b4a"}', ("another-secret",), True),
])
def test_post_body_with_a_mask_or_a_credential_is_resolved_but_not_replayable(
    location: str, content_type: str, body: str, known: tuple[str, ...], replayable: bool
) -> None:
    store = TransactionStore()
    _post(store, "p1", body, content_type)
    baseline = _resolve_post(store, "p1", location)
    assert isinstance(baseline, BaselineRequest)
    assert is_replayable(baseline, known) is replayable


def test_other_workers_post_record_is_a_reference_the_host_may_replay_without_credentials() -> None:
    """The POST route of the oracle profile: the baseline is another worker's capture
    (`source_worker_run_id` + `baseline_call_id`), read as a masked reference copy."""
    scope = ScopeSpec(allowed_hosts=("127.0.0.1:18080",))
    store = TransactionStore(durable_sink=TrafficStore(":memory:"))

    def check(url: str):
        return url_in_scope(url, scope)

    with store.worker_binding("wA", "run-1", "intent-a", check):
        _post(store, "plain", '{"q": "books", "page": 2}', worker="wA")
        _post(store, "form", "q=books&page=2", FORM_TYPE, worker="wA")
        _post(store, "login", '{"q": "books", "password": "hunter2-secret"}', worker="wA")
    store.discard("wA")
    with store.worker_binding("wB", "run-1", "intent-b", check):
        plain = _resolve_post(store, "plain", "json_body", worker="wB", source_worker_run_id="wA")
        assert isinstance(plain, BaselineRequest)
        assert (plain.owned, plain.method, plain.body) == (
            False, "POST", (("q", '"books"'), ("page", "2")))
        assert is_replayable(plain)
        form = _resolve_post(store, "form", "form_body", worker="wB")
        assert isinstance(form, BaselineRequest) and is_replayable(form)
        assert form.body == (("q", "books"), ("page", "2"))
        login = _resolve_post(store, "login", "json_body", worker="wB")
        # Whether the copy still parses or not, the credential is not replayed.
        assert "hunter2-secret" not in repr(login)
        assert isinstance(login, BaselineError) or not is_replayable(login)
