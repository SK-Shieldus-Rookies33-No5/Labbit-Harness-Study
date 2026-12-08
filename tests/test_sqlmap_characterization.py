"""Characterization of the HAR body codec and secret collectors of `sqlmap_sqli_scan`.

Contract protected: the exact values (and their order) that the wrapper's four base64 body
decoders return and that its secret collectors harvest from a raw HAR, as observed at
`371e601`. The masking list feeds `_redact_text` / `_redact_json` of every scan artifact and
`raw_secrets` feeds the parent run's secret index (`register_run_secrets`); a value that
drops out of either leaves a credential unmasked in a published artifact, and a changed
tie-break order changes `raw_secrets` (a stable length sort, so insertion order decides
ties). Owner: `src/base_harness/tools/builtin/sqli/sqlmap.py`.

The expected values were read from the code at `371e601` before the Iteration 3 refactor and
are kept as literals, so this file fails if a refactor changes any decoder result, any
harvested value, or the order of either. Deliberate differences between the four decoders
are part of the contract (see the policy table in `sqlmap.py`, "HAR body codec").

Iteration 4 (after `dfad005`) replaced the crash pins with positive contracts: a malformed raw
HAR (a non-dict entry, header or cookie; a number past the float range) never makes
`_run_scan` raise, stays unattested, and its sanitized artifact drops what was never
harvested. The response-body decode of `_har_records` and `_mark_incomplete_bodies` share
`_b64_bytes`.

Iteration 5 (after `34339ff`, Mythos 5.2 F1-F4): a header, cookie or form parameter whose
name or value is not a string leaves the HAR unattested; header, cookie and form parameter
lists that are not lists of objects (and a `postData` that is not an object) are harvested
as text, dropped, and withhold their entry's response; a malformed section's short or
boolean keyed values are not harvested; a non-object `log`, non-list `entries`, malformed
report `data`/`meta` or a URL `urlsplit` rejects never makes the wrapper raise.

Iteration 5 Round 2 (Astra Iter5 R1 #1-#3): such a field (and a `postData.text` that is neither
a string nor null) is also harvested as the field it stands for, dropped from the artifact and
withholds its entry's response; a non-object `log`, non-list `entries` and non-object entry
are harvested as text and never written; a TECHNIQUES `data` that is not a list is skipped.

Iteration 5 Round 4 (Mythos 5.2 R3-1..R3-3): a header, cookie or form parameter is kept and
attested only as a closed HAR 1.2 field object (`_is_valid_har_field`, one predicate for the
attestation and the sanitizer); any other item is dropped and harvested leaf by leaf
(`_dropped_leaf_secrets`), whatever its shape, without its HAR metadata (domain, path,
expiry), field labels or a Python repr. A seeded property test pins zero leaks over random
malformed shapes.

Offline: `_run_scan` runs a fake scanner script that replays a fixed HAR; no network beyond
the wrapper's own loopback gateway, which the fake never contacts.
"""

from __future__ import annotations

import base64
import json
import random
import re
import sys
import time
from pathlib import Path

import pytest

from base_harness.tools.builtin.sqli import sqlmap as sqlmap_module
from base_harness.tools.builtin.sqli.sqlmap import (
    _artifact_secrets,
    _attest_raw_har,
    _har_body_secrets,
    _har_entry_list,
    _har_form_secrets,
    _har_records,
    _lenient_utf8_base64,
    _mark_incomplete_bodies,
    _request_body_text,
    _run_scan,
    _sensitive_values,
    _utf8_base64,
    _whole_text,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, to_jsonable


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


# --------------------------------------------------------------------------------------------
# Decoder corpus
# --------------------------------------------------------------------------------------------

UTF8_PLAIN = "user=foo&password=s3cret-ü"
VALID = _b64(UTF8_PLAIN.encode("utf-8"))
NON_UTF8 = _b64(b"\xff\xfepassword=x")
# MIME line breaks and the other ASCII whitespace a wrapper may insert.
MIME = (
    VALID[:8] + "\r\n" + VALID[8:16] + " " + VALID[16:24] + "\t" + VALID[24:28] + "\n"
    + VALID[28:]
)
NBSP = VALID[:8] + " " + VALID[8:]
BAD_PADDING = VALID.rstrip("=")[:-1]
EMPTY = ""
REPLACEMENT = "pass�word=x"
NONE: object = None
INTEGER: object = 1234
LIST: object = ["a"]

CORPUS: dict[str, object] = {
    "valid": VALID,
    "non_utf8": NON_UTF8,
    "mime": MIME,
    "nbsp": NBSP,
    "bad_padding": BAD_PADDING,
    "empty": EMPTY,
    "replacement": REPLACEMENT,
    "none": NONE,
    "int": INTEGER,
    "list": LIST,
}


def test_corpus_inputs_are_what_their_names_say() -> None:
    # Guards the fixture itself: a corpus entry that silently became valid base64 would pin
    # nothing about the rejection policy.
    assert len(VALID) % 4 == 0
    assert base64.b64decode(VALID, validate=True).decode("utf-8") == UTF8_PLAIN
    assert all(ch in MIME for ch in "\r\n \t")
    assert " " in NBSP
    assert len(BAD_PADDING) % 4 != 0


EXPECTED_UTF8_BASE64 = {'valid': 'user=foo&password=s3cret-\xfc',
 'non_utf8': None,
 'mime': None,
 'nbsp': None,
 'bad_padding': None,
 'empty': '',
 'replacement': None,
 'none': None,
 'int': None,
 'list': None}

EXPECTED_LENIENT_UTF8_BASE64 = {'valid': 'user=foo&password=s3cret-\xfc',
 'non_utf8': None,
 'mime': 'user=foo&password=s3cret-\xfc',
 'nbsp': None,
 'bad_padding': None,
 'empty': '',
 'replacement': None,
 'none': None,
 'int': None,
 'list': None}

# `_request_body_text` reads a HAR postData object; each corpus value is given as a base64 body.
EXPECTED_REQUEST_BODY_TEXT_BASE64 = {'valid': 'user=foo&password=s3cret-\xfc',
 'non_utf8': '\ufffd\ufffdpassword=x',
 'mime': 'dXNlcj1m\r\nb28mcGFz c3dvcmQ9\tczNj\ncmV0LcO8',
 'nbsp': 'dXNlcj1m\xa0b28mcGFzc3dvcmQ9czNjcmV0LcO8',
 'bad_padding': 'dXNlcj1mb28mcGFzc3dvcmQ9czNjcmV0LcO',
 'empty': '',
 'replacement': 'pass\ufffdword=x',
 'none': '6\ufffd\ufffd',
 'int': '\ufffdm\ufffd',
 'list': "['a']"}

# The same corpus value as a plain (non-base64) body is returned as `str()` of it.
EXPECTED_REQUEST_BODY_TEXT_PLAIN = {'valid': 'dXNlcj1mb28mcGFzc3dvcmQ9czNjcmV0LcO8',
 'non_utf8': '//5wYXNzd29yZD14',
 'mime': 'dXNlcj1m\r\nb28mcGFz c3dvcmQ9\tczNj\ncmV0LcO8',
 'nbsp': 'dXNlcj1m\xa0b28mcGFzc3dvcmQ9czNjcmV0LcO8',
 'bad_padding': 'dXNlcj1mb28mcGFzc3dvcmQ9czNjcmV0LcO',
 'empty': '',
 'replacement': 'pass\ufffdword=x',
 'none': 'None',
 'int': '1234',
 'list': "['a']"}

EXPECTED_WHOLE_TEXT_BASE64 = {'valid': True,
 'non_utf8': True,
 'mime': False,
 'nbsp': False,
 'bad_padding': False,
 'empty': True,
 'replacement': False,
 'none': False,
 'int': False,
 'list': False}

EXPECTED_WHOLE_TEXT_PLAIN = {'valid': True,
 'non_utf8': True,
 'mime': True,
 'nbsp': True,
 'bad_padding': True,
 'empty': True,
 'replacement': False,
 'none': False,
 'int': False,
 'list': False}


@pytest.mark.parametrize("name", list(CORPUS))
def test_utf8_base64_is_strict(name: str) -> None:
    assert _utf8_base64(CORPUS[name]) == EXPECTED_UTF8_BASE64[name]


@pytest.mark.parametrize("name", list(CORPUS))
def test_lenient_utf8_base64_strips_only_ascii_whitespace(name: str) -> None:
    assert _lenient_utf8_base64(CORPUS[name]) == EXPECTED_LENIENT_UTF8_BASE64[name]


@pytest.mark.parametrize("name", list(CORPUS))
def test_request_body_text_falls_back_to_raw_text(name: str) -> None:
    assert (
        _request_body_text({"encoding": "base64", "text": CORPUS[name]})
        == EXPECTED_REQUEST_BODY_TEXT_BASE64[name]
    )
    assert _request_body_text({"text": CORPUS[name]}) == EXPECTED_REQUEST_BODY_TEXT_PLAIN[name]


def test_request_body_text_edges() -> None:
    assert _request_body_text(None) == ""
    assert _request_body_text("dXNlcg==") == ""
    assert _request_body_text({}) == ""
    assert _request_body_text({"encoding": "base64"}) == ""
    assert _request_body_text({"encoding": "gzip", "text": VALID}) == VALID


@pytest.mark.parametrize("name", list(CORPUS))
def test_whole_text_checks_validity_only(name: str) -> None:
    assert _whole_text(CORPUS[name], "base64") is EXPECTED_WHOLE_TEXT_BASE64[name]
    assert _whole_text(CORPUS[name], None) is EXPECTED_WHOLE_TEXT_PLAIN[name]
    # An empty encoding is plain text too; any other encoding is never whole.
    assert _whole_text(CORPUS[name], "") is EXPECTED_WHOLE_TEXT_PLAIN[name]
    assert _whole_text(CORPUS[name], "gzip") is False


def test_decoder_policies_differ_where_the_table_says() -> None:
    # The rows of the policy table, read off the pinned values above.
    assert EXPECTED_UTF8_BASE64["int"] is None and EXPECTED_LENIENT_UTF8_BASE64["int"] is None
    assert EXPECTED_UTF8_BASE64["mime"] is None
    assert EXPECTED_LENIENT_UTF8_BASE64["mime"] == UTF8_PLAIN
    assert EXPECTED_LENIENT_UTF8_BASE64["nbsp"] is None
    assert EXPECTED_REQUEST_BODY_TEXT_BASE64["mime"] == MIME
    assert "�" in EXPECTED_REQUEST_BODY_TEXT_BASE64["non_utf8"]
    assert EXPECTED_REQUEST_BODY_TEXT_BASE64["bad_padding"] == BAD_PADDING
    assert EXPECTED_WHOLE_TEXT_BASE64["non_utf8"] is True
    assert EXPECTED_WHOLE_TEXT_BASE64["mime"] is False
    assert EXPECTED_WHOLE_TEXT_BASE64["none"] is False


# --------------------------------------------------------------------------------------------
# Secret collectors
# --------------------------------------------------------------------------------------------

RUN = "char-run"
CONTEXT = ToolContext(RUN, "scan")

ARGUMENTS = {
    "url": "http://127.0.0.1:9/login?next=home&session_id=argq-sess-0001&tok=short",
    "method": "POST",
    "headers": {
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": "Bearer arg-bearer-7777",
        "Cookie": "sid=arg-cookie-88888; lang=en",
        "X-Auth-Token": "arg-xauth-9",
    },
    "body": "user=foo&password=argpw-1&api_key=argkey-22",
    "parameter": "user",
    "technique": "boolean",
    "level": 1,
    "max_requests": 10,
    "sensitive_values": ["operator-given-1", "", "operator-given-1"],
}

JSON_ARGUMENTS = {
    "url": "http://127.0.0.1:9/api",
    "headers": {"Content-Type": "application/json", "X-Api-Key": "json-hdr-key"},
    "body": json.dumps({"user": "u", "auth": {"token": "jtok-1", "n": 5},
                        "items": [{"secret": 77}, {"password": None}]}),
}


def _entry(method: str, url: str, *, request_headers=(), cookies=(), post=None,
           response_headers=(), response_cookies=(), content=None, status=200) -> dict:
    request: dict = {"method": method, "url": url, "httpVersion": "HTTP/1.1",
                     "headers": list(request_headers), "cookies": list(cookies)}
    if post is not None:
        request["postData"] = post
    return {
        "startedDateTime": "2026-12-01T00:00:00Z", "time": 2,
        "request": request,
        "response": {"status": status, "statusText": "OK", "httpVersion": "HTTP/1.1",
                     "headers": list(response_headers), "cookies": list(response_cookies),
                     "content": content if content is not None else {"text": "ok"}},
    }


def _header(name: str, value: str) -> dict:
    return {"name": name, "value": value}


FORM = "application/x-www-form-urlencoded"


def attested_har() -> dict:
    """Every entry complete and whole; values of equal length test the tie order (`rq-1`, only
    in the records, and `ck-e`, only in the cookie array, decide records-before-structured)."""
    return {"log": {"entries": [
        _entry(
            "GET", "http://127.0.0.1:9/items?id=1&token=qtok-aaaa&session=qses-bbbb&access_token=rq-1",
            request_headers=[_header("Authorization", "Bearer brr-1234"),
                             _header("Cookie", "sid=cookie-cccc-1; lang=en"),
                             _header("X-Api-Key", "xkey-dddd"),
                             _header("Accept", "text/html")],
            cookies=[{"name": "sid", "value": "cookie-cccc-1"},
                     {"name": "pref", "value": "ck-e"}],
            response_headers=[_header("Set-Cookie", "session=set-ffff; Secure"),
                              _header("Content-Type", "text/plain")],
            response_cookies=[{"name": "session", "value": "set-ffff"}],
        ),
        _entry(
            "POST", "http://127.0.0.1:9/login",
            request_headers=[_header("Content-Type", FORM)],
            post={"mimeType": FORM, "text": "user=foo&password=pw-gggg&api_key=ak-hhhh",
                  "params": [{"name": "password", "value": "pw-gggg"},
                             {"name": "api_key", "value": "ak-hhhh"},
                             {"name": "session_token", "value": "st-iiii"},
                             {"name": "token", "value": "abc"},
                             {"name": "note", "value": "plain-note"}]},
            content={"text": _b64(b"fine"), "encoding": "base64"},
        ),
        _entry(
            "POST", "http://127.0.0.1:9/api",
            request_headers=[_header("Content-Type", "application/json"),
                             _header("Proxy-Authorization", "Basic cHJveHk6cGFzcw==")],
            post={"mimeType": "application/json", "encoding": "base64",
                  "text": _b64(json.dumps({"auth_token": "jt-jjjj", "n": 1}).encode())},
        ),
    ]}}


def unattested_har() -> dict:
    """One malformed entry (None) and one entry without a response keep it unattested; the
    tolerant masking harvest still reads the others."""
    good = _entry(
        "POST", "http://127.0.0.1:9/login?token=uq-token-1",
        request_headers=[_header("Content-Type", FORM),
                         _header("Authorization", "Bearer u-bearer-22")],
        post={"mimeType": FORM, "text": "user=foo&password=u-pass-333",
              "params": [{"name": "passwd", "value": "u-pw-param"}]},
        response_headers=[_header("Set-Cookie", "sess=u-setck-4444; HttpOnly")],
    )
    no_response = {
        "request": {"method": "GET", "url": "http://127.0.0.1:9/x?session=u-nores-55",
                    "headers": [_header("Cookie", "sid=u-cookie-666666")]},
        "response": None,
    }
    return {"log": {"entries": [good, None, no_response]}}


MIME_BODY = "user=foo&password=mime-secret-42&apikey=mime-ak-9"


def mime_har() -> dict:
    """A MIME-wrapped base64 request body: strict decoders reject it, the lenient one reads it."""
    encoded = _b64(MIME_BODY.encode("utf-8"))
    wrapped = "\r\n".join(encoded[i:i + 16] for i in range(0, len(encoded), 16))
    return {"log": {"entries": [
        _entry("POST", "http://127.0.0.1:9/login",
               request_headers=[_header("Content-Type", FORM),
                                _header("Authorization", "Bearer mime-bearer-1")],
               post={"mimeType": FORM, "encoding": "base64", "text": wrapped}),
    ]}}


TRAFFIC = (
    "HTTP request [#1]:\n"
    "Authorization: Bearer traffic-tok-9999\n"
    "Cookie: a=traffic-cookie-1234; b=x\n"
    "x-api-key: tk-1\n"
    "\n"
    "HTTP response [#1]:\n"
    "Set-Cookie: tsess=traffic-set-5; Path=/\n"
    "Set-Cookie: dup=set-ffff\n"
)

HARS = {"attested": attested_har, "unattested": unattested_har, "mime": mime_har}

EXPECTED_SENSITIVE_VALUES = ['operator-given-1',
 'Bearer arg-bearer-7777',
 'arg-bearer-7777',
 'sid=arg-cookie-88888; lang=en',
 'arg-cookie-88888',
 'arg-xauth-9',
 'argq-sess-0001',
 'argpw-1',
 'argkey-22']

EXPECTED_SENSITIVE_VALUES_JSON = ['json-hdr-key', 'jtok-1', '77']

EXPECTED_ARTIFACT_SECRETS = {'attested': ['Bearer brr-1234',
              'brr-1234',
              'sid=cookie-cccc-1; lang=en',
              'cookie-cccc-1',
              'xkey-dddd',
              'ck-e',
              'set-ffff',
              'Basic cHJveHk6cGFzcw==',
              'cHJveHk6cGFzcw==',
              'Bearer traffic-tok-9999',
              'traffic-tok-9999',
              'a=traffic-cookie-1234; b=x',
              'traffic-cookie-1234',
              'tk-1',
              'traffic-set-5'],
 'unattested': ['Bearer u-bearer-22',
                'u-bearer-22',
                'u-setck-4444',
                'sid=u-cookie-666666',
                'u-cookie-666666',
                'Bearer traffic-tok-9999',
                'traffic-tok-9999',
                'a=traffic-cookie-1234; b=x',
                'traffic-cookie-1234',
                'tk-1',
                'traffic-set-5',
                'set-ffff'],
 'mime': ['Bearer mime-bearer-1',
          'mime-bearer-1',
          'Bearer traffic-tok-9999',
          'traffic-tok-9999',
          'a=traffic-cookie-1234; b=x',
          'traffic-cookie-1234',
          'tk-1',
          'traffic-set-5',
          'set-ffff']}

EXPECTED_ARTIFACT_SECRETS_TRAFFIC_ONLY = ['Bearer traffic-tok-9999',
 'traffic-tok-9999',
 'a=traffic-cookie-1234; b=x',
 'traffic-cookie-1234',
 'tk-1',
 'traffic-set-5',
 'set-ffff']

EXPECTED_FORM_SECRETS = {'attested': ['pw-gggg', 'ak-hhhh', 'st-iiii', 'abc'],
 'unattested': ['u-pw-param'],
 'mime': []}

EXPECTED_BODY_SECRETS = {'attested': ['sid=cookie-cccc-1; lang=en',
              'Bearer brr-1234',
              'cookie-cccc-1',
              'xkey-dddd',
              'qtok-aaaa',
              'qses-bbbb',
              'brr-1234',
              'set-ffff',
              'rq-1',
              'pw-gggg',
              'ak-hhhh',
              'Basic cHJveHk6cGFzcw==',
              'cHJveHk6cGFzcw==',
              'jt-jjjj'],
 'unattested': ['Bearer u-bearer-22',
                'u-setck-4444',
                'u-bearer-22',
                'u-pass-333',
                'uq-token-1',
                'sid=u-cookie-666666',
                'u-cookie-666666',
                'u-nores-55'],
 'mime': ['Bearer mime-bearer-1', 'mime-secret-42', 'mime-bearer-1', 'mime-ak-9']}

EXPECTED_ATTEST = {'attested': ['sid=cookie-cccc-1; lang=en',
              'Basic cHJveHk6cGFzcw==',
              'cHJveHk6cGFzcw==',
              'Bearer brr-1234',
              'cookie-cccc-1',
              'xkey-dddd',
              'qtok-aaaa',
              'qses-bbbb',
              'brr-1234',
              'set-ffff',
              'pw-gggg',
              'ak-hhhh',
              'jt-jjjj',
              'st-iiii',
              'rq-1',
              'ck-e'],
 'unattested': None,
 'mime': None}

EXPECTED_MASKING = {'attested': ['operator-given-1',
              'Bearer arg-bearer-7777',
              'arg-bearer-7777',
              'sid=arg-cookie-88888; lang=en',
              'arg-cookie-88888',
              'arg-xauth-9',
              'argq-sess-0001',
              'argpw-1',
              'argkey-22',
              'Bearer brr-1234',
              'brr-1234',
              'sid=cookie-cccc-1; lang=en',
              'cookie-cccc-1',
              'xkey-dddd',
              'ck-e',
              'set-ffff',
              'Basic cHJveHk6cGFzcw==',
              'cHJveHk6cGFzcw==',
              'Bearer traffic-tok-9999',
              'traffic-tok-9999',
              'a=traffic-cookie-1234; b=x',
              'traffic-cookie-1234',
              'tk-1',
              'traffic-set-5',
              'pw-gggg',
              'ak-hhhh',
              'st-iiii',
              'sid=cookie-cccc-1; lang=en',
              'Bearer brr-1234',
              'cookie-cccc-1',
              'xkey-dddd',
              'qtok-aaaa',
              'qses-bbbb',
              'brr-1234',
              'set-ffff',
              'rq-1',
              'pw-gggg',
              'ak-hhhh',
              'Basic cHJveHk6cGFzcw==',
              'cHJveHk6cGFzcw==',
              'jt-jjjj'],
 'unattested': ['operator-given-1',
                'Bearer arg-bearer-7777',
                'arg-bearer-7777',
                'sid=arg-cookie-88888; lang=en',
                'arg-cookie-88888',
                'arg-xauth-9',
                'argq-sess-0001',
                'argpw-1',
                'argkey-22',
                'Bearer u-bearer-22',
                'u-bearer-22',
                'u-setck-4444',
                'sid=u-cookie-666666',
                'u-cookie-666666',
                'Bearer traffic-tok-9999',
                'traffic-tok-9999',
                'a=traffic-cookie-1234; b=x',
                'traffic-cookie-1234',
                'tk-1',
                'traffic-set-5',
                'set-ffff',
                'u-pw-param',
                'Bearer u-bearer-22',
                'u-setck-4444',
                'u-bearer-22',
                'u-pass-333',
                'uq-token-1',
                'sid=u-cookie-666666',
                'u-cookie-666666',
                'u-nores-55'],
 'mime': ['operator-given-1',
          'Bearer arg-bearer-7777',
          'arg-bearer-7777',
          'sid=arg-cookie-88888; lang=en',
          'arg-cookie-88888',
          'arg-xauth-9',
          'argq-sess-0001',
          'argpw-1',
          'argkey-22',
          'Bearer mime-bearer-1',
          'mime-bearer-1',
          'Bearer traffic-tok-9999',
          'traffic-tok-9999',
          'a=traffic-cookie-1234; b=x',
          'traffic-cookie-1234',
          'tk-1',
          'traffic-set-5',
          'set-ffff',
          'Bearer mime-bearer-1',
          'mime-secret-42',
          'mime-bearer-1',
          'mime-ak-9']}


def test_sensitive_values() -> None:
    assert _sensitive_values(ARGUMENTS) == EXPECTED_SENSITIVE_VALUES
    assert _sensitive_values(JSON_ARGUMENTS) == EXPECTED_SENSITIVE_VALUES_JSON


@pytest.mark.parametrize("name", list(HARS))
def test_artifact_secrets(name: str) -> None:
    assert _artifact_secrets(HARS[name](), TRAFFIC) == EXPECTED_ARTIFACT_SECRETS[name]
    assert _artifact_secrets(None, TRAFFIC) == EXPECTED_ARTIFACT_SECRETS_TRAFFIC_ONLY


def non_dict_header_har() -> dict:
    """A complete exchange whose header and cookie lists also hold non-dict items."""
    entry = _entry(
        "GET", "http://127.0.0.1:9/items",
        request_headers=["Authorization: Bearer str-header-1234",
                         _header("Authorization", "Bearer dict-header-5678")],
        cookies=["sid=str-cookie-1234", {"name": "sid", "value": "dict-cookie-5678"}],
    )
    return {"log": {"entries": [entry]}}


def test_artifact_secrets_skip_a_non_dict_header() -> None:
    # Was an unguarded AttributeError (`_run_scan` failed the scan, at dfad005). A non-dict
    # item is not read as a field; the dict items beside it are still harvested, and since
    # Iteration 5 (Mythos 5.2 F2) the dropped items are harvested as text after them.
    assert _artifact_secrets(non_dict_header_har(), "") == [
        "Bearer dict-header-5678", "dict-header-5678", "dict-cookie-5678",
        "Bearer str-header-1234", "str-header-1234", "str-cookie-1234",
    ]
    # Headers or cookies that are not a list at all harvest nothing and do not raise.
    for malformed in ("Authorization: x", {"Authorization": "x"}, None, 7):
        har = {"log": {"entries": [{"request": {"headers": malformed, "cookies": malformed}}]}}
        assert _artifact_secrets(har, "") == []


def test_non_dict_header_keeps_the_har_unattested() -> None:
    assert _attest_raw_har(non_dict_header_har(), CONTEXT, 0, False) is None
    # Paired: the same exchange without the non-dict items attests.
    har = non_dict_header_har()
    request = har["log"]["entries"][0]["request"]
    request["headers"], request["cookies"] = request["headers"][1:], request["cookies"][1:]
    assert _attest_raw_har(har, CONTEXT, 0, False) is not None


@pytest.mark.parametrize("name", list(HARS))
def test_har_form_secrets(name: str) -> None:
    assert _har_form_secrets(_har_entry_list(HARS[name]())) == EXPECTED_FORM_SECRETS[name]


@pytest.mark.parametrize("name", list(HARS))
def test_har_body_secrets(name: str) -> None:
    assert _har_body_secrets(HARS[name](), CONTEXT) == EXPECTED_BODY_SECRETS[name]


@pytest.mark.parametrize("name", list(HARS))
def test_attest_raw_har(name: str) -> None:
    expected = EXPECTED_ATTEST[name]
    assert _attest_raw_har(HARS[name](), CONTEXT, 0, False) == (
        tuple(expected) if expected is not None else None
    )
    # A timeout never attests, whatever the HAR.
    assert _attest_raw_har(HARS[name](), CONTEXT, 0, True) is None


def _fake_scanner(directory: Path, har: dict | str, report: object = None) -> Path:
    """`har` is a HAR object, or the HAR's JSON text as written (a number past the float
    range, `1e400`, has no other spelling). `report`, when given, replaces the JSON report."""
    (directory / "fixture.har.json").write_text(har if isinstance(har, str) else json.dumps(har))
    (directory / "fixture.traffic.txt").write_text(TRAFFIC)
    script = directory / "fake_sqlmap.py"
    script.write_text(
        "import json, pathlib, shutil, sys\n"
        "here = pathlib.Path(__file__).parent\n"
        "def option(prefix):\n"
        "    return next(v.split('=', 1)[1] for v in sys.argv if v.startswith(prefix))\n"
        "shutil.copyfile(here / 'fixture.har.json', option('--har='))\n"
        "shutil.copyfile(here / 'fixture.traffic.txt', sys.argv[sys.argv.index('-t') + 1])\n"
        "json.dump({'success': True, 'error': [], 'meta': {'sqlmap_version': 'fake/1'}},\n"
        "          open(option('--report-json='), 'w'))\n"
        "print('CONSOLE-SENTINEL')\n"
    )
    if report is not None:
        (directory / "fixture.report.json").write_text(json.dumps(report))
        with script.open("a") as handle:
            handle.write(
                "shutil.copyfile(here / 'fixture.report.json', option('--report-json='))\n"
            )
    return script


def masking_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, har: dict | str | None = None
):
    """Run `_run_scan` over a fixed HAR (`HARS[name]` unless `har` is given); return
    (masking list, on_raw_secrets calls, result)."""
    seen: list[list[str]] = []
    original = sqlmap_module._redact_text

    def recording(text: str, secrets: list[str]) -> str:
        if text.startswith("CONSOLE-SENTINEL"):
            seen.append(list(secrets))
        return original(text, secrets)

    monkeypatch.setattr(sqlmap_module, "_redact_text", recording)
    work = tmp_path / name
    (work / "out").mkdir(parents=True)
    registered: list[tuple[str, ...]] = []
    result = _run_scan(
        ARGUMENTS, CONTEXT, executable=_fake_scanner(work, HARS[name]() if har is None else har),
        directory=work / "out", request_limit=10, scan_timeout_s=30,
        on_raw_secrets=registered.append,
    )
    assert len(seen) == 1
    return seen[0], registered, result


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(HARS))
def test_run_scan_masking_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    masking, registered, result = masking_run(tmp_path, monkeypatch, name)
    assert masking == EXPECTED_MASKING[name]
    expected = EXPECTED_ATTEST[name]
    assert registered == ([tuple(expected)] if expected is not None else [])
    assert isinstance(result, sqlmap_module._ScanResult)
    assert result.raw_secrets == (tuple(expected) if expected is not None else None)
    # Every masked value is gone from every artifact the scan wrote.
    written = "".join(p.read_text() for p in (tmp_path / name / "out").iterdir())
    for value in masking:
        assert value not in written, value


def _written(tmp_path: Path, name: str) -> str:
    return "".join(p.read_text() for p in (tmp_path / name / "out").iterdir())


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
def test_run_scan_drops_a_non_dict_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Was an AttributeError in `_canonicalize_har` after the masking list was built, before
    # any HAR, traffic or report artifact was written (pinned as CRASHES_AFTER_MASKING up to
    # dfad005). The `None` entry is dropped; the other two are kept, masked and importable.
    _, registered, result = masking_run(tmp_path, monkeypatch, "unattested")
    assert registered == [] and result.raw_secrets is None
    entries = json.loads((tmp_path / "unattested" / "out" / "traffic.har").read_text())["log"][
        "entries"
    ]
    assert [entry["request"]["url"].rsplit("/", 1)[1] for entry in entries] == [
        "login?token=" + sqlmap_module._MASK, "x?session=" + sqlmap_module._MASK,
    ]
    assert entries[0]["request"]["headers"][1]["value"] == sqlmap_module._MASK
    # A null response is stored as {} (`_sanitize_har`): still an incomplete exchange.
    assert entries[1]["response"] == {}
    # A dropped entry is a transport record the artifact no longer holds.
    assert result.transport_mismatch is True
    manifest = json.loads((tmp_path / "unattested" / "out" / "manifest.json").read_text())
    assert manifest["transport_mismatch"] is True
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert [record["response"]["body"]["truncated"] for record in records] == [False, True]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
def test_run_scan_drops_non_dict_headers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Was an unguarded AttributeError in `_artifact_secrets` (at dfad005). The scan now
    # completes unattested, and the string items (never harvested) are not in the artifact.
    masking, registered, result = masking_run(
        tmp_path, monkeypatch, "headers", non_dict_header_har()
    )
    assert registered == [] and result.raw_secrets is None
    assert "dict-header-5678" in masking and "dict-cookie-5678" in masking
    written = _written(tmp_path, "headers")
    for value in ("str-header-1234", "str-cookie-1234", *masking):
        assert value not in written, value
    request = result.har["log"]["entries"][0]["request"]
    assert request["headers"] == [{"name": "Authorization", "value": sqlmap_module._MASK}]
    assert request["cookies"] == [{"name": "sid", "value": sqlmap_module._MASK}]


def overflow_har_text() -> str:
    """A HAR whose first entry holds `1e400` (loads as inf) in its `time` and status."""
    har = {"log": {"entries": [
        _entry("GET", "http://127.0.0.1:9/a?token=ovf-token-1",
               request_headers=[_header("Authorization", "Bearer ovf-bearer-1")]),
        _entry("GET", "http://127.0.0.1:9/b?token=ok-token-22"),
    ]}}
    har["log"]["entries"][0]["time"] = "TIME-SENTINEL"
    return json.dumps(har).replace('"TIME-SENTINEL"', "1e400")


def test_harvest_errors_include_overflow() -> None:
    assert OverflowError in sqlmap_module._HARVEST_ERRORS
    har = json.loads(overflow_har_text())
    assert har["log"]["entries"][0]["time"] == float("inf")
    # Was an OverflowError out of the whole-HAR harvest (`int(inf)`), at dfad005: the
    # attestation now refuses the HAR instead of raising.
    assert _attest_raw_har(har, CONTEXT, 0, False) is None
    # Paired: the same HAR with a finite time attests.
    har["log"]["entries"][0]["time"] = 2
    assert _attest_raw_har(har, CONTEXT, 0, False) is not None
    # The per-entry harvest reads the overflowing duration as 0 (`_har_int`), so that entry's
    # query and header credentials are still harvested for masking (Astra Iter4 #2: its query
    # token was dropped with the record and written verbatim, at the Iter4 working tree).
    har["log"]["entries"][0]["time"] = float("inf")
    assert _har_body_secrets(har, CONTEXT) == [
        "Bearer ovf-bearer-1", "ovf-bearer-1", "ovf-token-1", "ok-token-22",
    ]
    assert "ovf-bearer-1" in _artifact_secrets(har, "")
    # Attestation stays fail-closed on an unreadable duration or status alone.
    assert not sqlmap_module._attestable_entry(har["log"]["entries"][0])
    entry = json.loads(overflow_har_text())["log"]["entries"][1]
    assert sqlmap_module._attestable_entry(entry)
    entry["response"]["status"] = float("inf")
    assert not sqlmap_module._attestable_entry(entry)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
def test_run_scan_survives_an_overflowing_number(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    masking, registered, result = masking_run(
        tmp_path, monkeypatch, "overflow", overflow_har_text()
    )
    assert registered == [] and result.raw_secrets is None
    assert "ovf-bearer-1" in masking and "ok-token-22" in masking
    # The overflowing entry's query token is harvested and masked in every artifact.
    assert "ovf-token-1" in masking
    for value in ("ovf-token-1", "ovf-bearer-1", "ok-token-22"):
        assert value not in _written(tmp_path, "overflow"), value
    # The sanitized HAR drops the unrepresentable number: the artifact is strict JSON and the
    # record import reads the default instead of raising.
    text = (tmp_path / "overflow" / "out" / "traffic.har").read_text()
    assert "Infinity" not in text and "time" not in json.loads(text)["log"]["entries"][0]
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert [record["timing"]["duration_ms"] for record in records] == [0, 2]
    entry = json.loads(overflow_har_text())["log"]["entries"][0]
    entry["response"]["status"] = float("inf")
    sanitized = sqlmap_module._sanitize_har({"log": {"entries": [entry]}}, [])
    assert _har_records(sanitized, CONTEXT, [])[0]["response"]["status"] == 0


def _strict_json(text: str) -> object:
    """`json.loads` that rejects the non-standard `Infinity`, `-Infinity` and `NaN`."""
    def refuse(constant: str) -> object:
        raise ValueError(f"non-standard JSON constant {constant}")

    return json.loads(text, parse_constant=refuse)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
def test_run_scan_writes_strict_json_for_nested_overflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Astra Iter4 #3: `timings.wait` of 1e400 was written as the bare literal `Infinity`
    # (only the top-level `time` was dropped).
    har = json.loads(overflow_har_text().replace("1e400", '"OVERFLOW"'))
    har["log"]["entries"][0]["timings"] = {"wait": "OVERFLOW"}
    text = json.dumps(har).replace('"OVERFLOW"', "1e400")
    assert json.loads(text)["log"]["entries"][0]["time"] == float("inf")
    assert json.loads(text)["log"]["entries"][0]["timings"]["wait"] == float("inf")
    _, registered, result = masking_run(tmp_path, monkeypatch, "nested", text)
    assert registered == [] and result.raw_secrets is None
    saved = _strict_json((tmp_path / "nested" / "out" / "traffic.har").read_text())
    entries = saved["log"]["entries"]  # type: ignore[index]
    assert "time" not in entries[0]
    assert entries[0]["timings"] == {"wait": None}
    # Paired: finite numbers are kept.
    assert entries[1]["time"] == 2
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert [record["timing"]["duration_ms"] for record in records] == [0, 2]


def test_drop_non_finite_reaches_every_nesting() -> None:
    value = {"a": [1.5, float("nan"), {"b": float("-inf")}], "c": float("inf"), "d": 0.0, "e": 3}
    assert sqlmap_module._drop_non_finite(value) == {
        "a": [1.5, None, {"b": None}], "c": None, "d": 0.0, "e": 3,
    }


MALFORMED_SECTIONS = {
    # A request list holding a credential header; a response written as raw text; null.
    "request_list": ("request", [_header("Authorization", "Bearer reqlist-secret-71")]),
    "response_string": ("response", "HTTP/1.1 200 OK\r\nAuthorization: Bearer respstr-secret-82"),
    "request_null": ("request", None),
}


def malformed_section_har(name: str) -> dict:
    key, value = MALFORMED_SECTIONS[name]
    bad = _entry("GET", "http://127.0.0.1:9/bad")
    bad[key] = value
    return {"log": {"entries": [bad, _entry("GET", "http://127.0.0.1:9/good?token=good-tok-93")]}}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(MALFORMED_SECTIONS))
def test_run_scan_replaces_a_malformed_section(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    # Astra Iter4 #1: the sanitizer replaced a non-dict request or response only in a local
    # variable, so the section was saved verbatim (credential included), and a non-dict
    # request raised AttributeError in `_har_records` on import.
    key, _ = MALFORMED_SECTIONS[name]
    _, registered, result = masking_run(tmp_path, monkeypatch, name, malformed_section_har(name))
    assert registered == [] and result.raw_secrets is None
    written = _written(tmp_path, name)
    for value in ("reqlist-secret-71", "respstr-secret-82", "good-tok-93"):
        assert value not in written, value
    saved = _strict_json((tmp_path / name / "out" / "traffic.har").read_text())
    entries = saved["log"]["entries"]  # type: ignore[index]
    assert entries[0][key] == {}
    # Imported through a real store: no AttributeError, one record per entry, and the entry
    # whose response was replaced (or whose request was) is never a complete exchange.
    store = TransactionStore()
    records = sqlmap_module._import_har(result.har, store, CONTEXT, result.techniques)
    assert len(records) == 2 and len(store.records(CONTEXT.run_id)) == 2
    assert records[1]["request"]["url"].endswith("/good?token=" + sqlmap_module._MASK)
    # A replaced response is empty; a malformed (non-null) request withholds its response.
    assert records[0]["response"]["body"]["truncated"] is (name != "request_null")
    for value in ("reqlist-secret-71", "respstr-secret-82"):
        assert value not in json.dumps(records), value


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
def test_run_scan_masks_an_echo_of_a_malformed_request_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Astra Iter4 R2 #1: the malformed request list was replaced by {} but never harvested,
    # so its bearer token echoed in a response body survived in the saved `traffic.har`.
    har = malformed_section_har("request_list")
    entries = har["log"]["entries"]
    entries[0]["response"]["content"] = {"text": "echo: Bearer reqlist-secret-71", "size": 30}
    entries[1]["response"]["content"] = {"text": "seen reqlist-secret-71 here", "size": 27}
    masking, registered, result = masking_run(tmp_path, monkeypatch, "echo", har)
    assert registered == [] and result.raw_secrets is None
    assert "reqlist-secret-71" in masking and "Bearer reqlist-secret-71" in masking
    text = (tmp_path / "echo" / "out" / "traffic.har").read_text()
    assert "reqlist-secret-71" not in text
    assert "reqlist-secret-71" not in _written(tmp_path, "echo")
    saved = _strict_json(text)["log"]["entries"]  # type: ignore[index]
    # The malformed request's own response is withheld (no encoding kept), fail closed.
    assert saved[0]["response"]["content"]["text"] == sqlmap_module._MASK
    assert saved[0]["response"]["content"]["truncated"] is True
    assert "encoding" not in saved[0]["response"]["content"]
    # The echo in another entry is masked, not withheld: that entry's request was readable.
    assert saved[1]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    assert saved[1]["response"]["content"].get("truncated") is not True


def test_malformed_section_secrets_read_its_text() -> None:
    # A request list of header items, raw response text, and a bearer outside a header line.
    assert "reqlist-secret-71" in _artifact_secrets(malformed_section_har("request_list"), "")
    assert "respstr-secret-82" in _artifact_secrets(malformed_section_har("response_string"), "")
    loose = malformed_section_har("request_list")
    loose["log"]["entries"][0]["request"] = ["note: sent with bearer loose-tok-55", 7]
    assert "loose-tok-55" in _artifact_secrets(loose, "")
    # Paired: a null section carries nothing and adds nothing; a well-formed HAR is unchanged.
    null = malformed_section_har("request_null")
    assert _artifact_secrets(null, "") == _artifact_secrets(
        {"log": {"entries": null["log"]["entries"][1:]}}, ""
    )
    sanitized = sqlmap_module._sanitize_har(malformed_section_har("request_null"), [])
    assert sanitized["log"]["entries"][0]["response"]["content"].get("truncated") is not True


R3_ECHO_REQUESTS = {
    # Astra Iter4 R3 #1: each credential was missing from the masking list, so its echo in
    # entry 1 was saved verbatim. A custom credential header, serialized JSON in a string,
    # and serialized JSON in a `postData.text`.
    "header_item": (
        [{"name": "X-Auth-Token", "value": "r3-synthetic-header-token"}],
        "r3-synthetic-header-token",
    ),
    "json_string": ('{"api_key":"synthetic-example-817"}', "synthetic-example-817"),
    "post_data_text": (
        [{"postData": {"mimeType": "application/json",
                       "text": '{"api_key":"synthetic-example-817"}'}}],
        "synthetic-example-817",
    ),
}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(R3_ECHO_REQUESTS))
def test_run_scan_masks_an_echo_of_a_malformed_request_credential_r3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    request, secret = R3_ECHO_REQUESTS[name]
    har = malformed_section_har("request_list")
    entries = har["log"]["entries"]
    entries[0]["request"] = request
    entries[1]["response"]["content"] = {"text": f"seen {secret} here", "size": 9 + len(secret)}
    masking, registered, result = masking_run(tmp_path, monkeypatch, name, har)
    assert registered == [] and result.raw_secrets is None
    assert secret in masking
    text = (tmp_path / name / "out" / "traffic.har").read_text()
    assert secret not in text
    assert secret not in _written(tmp_path, name)
    saved = _strict_json(text)["log"]["entries"]  # type: ignore[index]
    assert saved[0]["request"] == {}
    assert saved[1]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK} here"


def test_malformed_section_secrets_r3_pairs() -> None:
    secrets = sqlmap_module._malformed_section_secrets
    # Paired with the R3 cases: an ordinary header, an ordinary JSON key and a non-JSON
    # string are not harvested, so a section is not masked wholesale.
    assert secrets([{"name": "X-Trace-Id", "value": "trace-not-a-secret"}]) == []
    assert secrets('{"note":"plain-value-1"}') == []
    assert secrets("{not json api_key=nothing") == []
    # A raw "Name: Value" line with a credential header name is harvested too.
    assert secrets("X-Auth-Token: raw-line-token-9") == ["raw-line-token-9"]
    # JSON serialized twice (a string holding a JSON string) is walked within the bound.
    twice = json.dumps(json.dumps({"api_key": "twice-encoded-42"}))
    assert secrets([{"postData": {"text": json.loads(twice)}}]) == ["twice-encoded-42"]
    # Bounded: a deeply nested document and an oversized string do not raise.
    assert secrets("[" * 100_000 + "]" * 100_000) == []
    big = '{"api_key":"x"' + " " * sqlmap_module._MAX_EMBEDDED_JSON_CHARS + "}"
    assert secrets(big) == []


def test_import_har_reads_a_null_request_as_empty() -> None:
    # Unsanitized, as the record harvest reads it: a null request no longer raises.
    store = TransactionStore()
    records = sqlmap_module._import_har(malformed_section_har("request_null"), store, CONTEXT, [])
    assert [record["request"]["method"] for record in records] == ["", "GET"]
    assert len(store.records(CONTEXT.run_id)) == 2


def test_response_body_decode_shares_the_codec(tmp_path: Path) -> None:
    """`_har_records` and `_mark_incomplete_bodies` decode through `_b64_bytes`."""
    def response_body(text: str) -> tuple[str, bool]:
        entry = _entry("GET", "http://127.0.0.1:9/", content={"text": text, "encoding": "base64"})
        body = _har_records({"log": {"entries": [entry]}}, CONTEXT, [])[0]["response"]["body"]
        return body["text"], body["truncated"]

    assert response_body(VALID) == (UTF8_PLAIN, False)
    assert response_body(MIME) == (UTF8_PLAIN, False)  # MIME line breaks tolerated
    # Characters outside the alphabet are no longer skipped by a non-validating decoder.
    assert response_body(VALID[:4] + "!" + VALID[4:]) == ("", True)
    assert response_body(NBSP) == ("", True)
    assert response_body(BAD_PADDING) == ("", True)
    assert response_body(NON_UTF8)[0].startswith("\ufffd")

    path = tmp_path / "traffic.har"
    texts = {"valid": VALID, "mime": MIME, "bad_padding": BAD_PADDING}
    path.write_text(json.dumps({"log": {"entries": [
        _entry("GET", "http://127.0.0.1:9/", content={"text": text, "encoding": "base64"})
        for text in texts.values()
    ] + ["not-an-entry"]}}))
    _mark_incomplete_bodies(path)
    entries = json.loads(path.read_text())["log"]["entries"]
    # Strict, as `_whole_text`: a MIME-wrapped base64 body is marked incomplete too.
    assert [entry["response"]["content"].get("truncated") for entry in entries[:3]] == [
        None, True, True,
    ]
    assert entries[3] == "not-an-entry"


def test_scan_result_keeps_raw_secrets_out_of_repr_and_json(tmp_path: Path) -> None:
    """`raw_secrets` holds cleartext credentials for the parent run's secret index: it is
    readable for attestation and never reaches a repr or a `to_jsonable` payload."""
    secret = "synthetic-raw-credential-7f3a9c"  # noqa: S105 - synthetic test value
    common = dict(
        report=None, console="", har=None, request_count=1, return_code=0, timed_out=False,
        budget_exceeded=False, scope_violation="", transport_mismatch=False, techniques=[],
        version="fake/1", directory=tmp_path,
    )
    result = sqlmap_module._ScanResult(**common, raw_secrets=(secret, "pw"))

    assert result.raw_secrets == (secret, "pw")
    assert secret not in repr(result)
    payload = json.dumps(to_jsonable(result))
    assert secret not in payload
    assert "raw_secrets" not in payload
    # Paired: the same serialization still carries the ordinary fields, and a result built
    # without secrets reads back None.
    assert json.loads(payload)["version"] == "fake/1"
    assert sqlmap_module._ScanResult(**common).raw_secrets is None


# --------------------------------------------------------------------------------------------
# Iteration 5 (Mythos 5.2 morning-readiness audit, F1-F4)
# --------------------------------------------------------------------------------------------

F1_TOKEN = "f1-synthetic-token-4821"  # noqa: S105 - synthetic test value
# (field list, field name, non-string value, the string value sqlmap would have written)
F1_NON_STRING_FIELDS = {
    "header_value_list": ("headers", "Cookie", [f"sid={F1_TOKEN}"], f"sid={F1_TOKEN}"),
    "header_value_dict": (
        "headers", "Authorization", {"token": F1_TOKEN}, f"Bearer {F1_TOKEN}",
    ),
    "cookie_value_list": ("cookies", "sid", [F1_TOKEN], F1_TOKEN),
    "param_value_list": ("params", "password", [F1_TOKEN], F1_TOKEN),
    "header_value_int": ("headers", "X-Api-Key", 482173905, "482173905"),
}


def f1_har(name: str, value: object) -> dict:
    """One complete form POST whose header, cookie or form parameter named by `name` holds
    `value`."""
    where, field_name, _, _ = F1_NON_STRING_FIELDS[name]
    field = {"name": field_name, "value": value}
    entry = _entry(
        "POST", "http://127.0.0.1:9/login",
        request_headers=[_header("Content-Type", FORM), *([field] if where == "headers" else [])],
        cookies=[field] if where == "cookies" else [],
        post={"mimeType": FORM, "text": "user=foo",
              "params": [field] if where == "params" else []},
    )
    return {"log": {"entries": [entry]}}


@pytest.mark.parametrize("name", list(F1_NON_STRING_FIELDS))
def test_non_string_field_keeps_the_har_unattested(name: str) -> None:
    # Mythos 5.2 F1: such an entry attested at 34339ff and registered the value's Python repr
    # (`['sid=...']`, `{'token': ...}`) instead of the credential that was sent.
    _, _, non_string, string = F1_NON_STRING_FIELDS[name]
    har = f1_har(name, non_string)
    assert sqlmap_module._attestable_entry(har["log"]["entries"][0]) is False
    assert _attest_raw_har(har, CONTEXT, 0, False) is None
    # Paired: the same field holding a string attests and registers the credential itself.
    attested = _attest_raw_har(f1_har(name, string), CONTEXT, 0, False)
    credential = F1_TOKEN if F1_TOKEN in string else string
    assert attested is not None and credential in attested
    assert not any(value.startswith(("[", "{")) for value in attested)


F2_TOKEN = "f2-synthetic-token-7310"  # noqa: S105 - synthetic test value
# A request field that is not a list of objects: (field, value, what the artifact keeps).
F2_MALFORMED_FIELDS = {
    "headers_strings": ("headers", [f"Authorization: Bearer {F2_TOKEN}"], []),
    "headers_object": ("headers", {"Authorization": f"Bearer {F2_TOKEN}"}, []),
    "headers_cookie_object": ("headers", {"Cookie": f"sid={F2_TOKEN}"}, []),
    "cookies_object": ("cookies", {"sid": F2_TOKEN}, []),
    "cookies_strings": ("cookies", [f"sid={F2_TOKEN}"], []),
    "params_strings": ("params", [f"password={F2_TOKEN}"], []),
    "params_object": ("params", {"password": F2_TOKEN}, []),
    "post_data_string": ("postData", f"user=a&password={F2_TOKEN}", {}),
}


def f2_har(name: str) -> dict:
    """Entry 0 holds the malformed field and echoes the token in its response; entry 1 is
    well formed and echoes it too."""
    key, value, _ = F2_MALFORMED_FIELDS[name]
    bad = _entry("POST", "http://127.0.0.1:9/login",
                 post={"mimeType": FORM, "text": "user=foo", "params": []},
                 content={"text": f"echo {F2_TOKEN}", "size": 5 + len(F2_TOKEN)})
    if key == "params":
        bad["request"]["postData"]["params"] = value
    else:
        bad["request"][key] = value
    good = _entry("GET", "http://127.0.0.1:9/good",
                  content={"text": f"seen {F2_TOKEN} here", "size": 10 + len(F2_TOKEN)})
    return {"log": {"entries": [bad, good]}}


@pytest.mark.parametrize("name", list(F2_MALFORMED_FIELDS))
def test_artifact_secrets_harvest_a_malformed_field(name: str) -> None:
    assert F2_TOKEN in _artifact_secrets(f2_har(name), "")
    # Paired: the same HAR without the malformed field harvests nothing of it.
    har = f2_har(name)
    key, _, _ = F2_MALFORMED_FIELDS[name]
    request = har["log"]["entries"][0]["request"]
    if key == "params":
        request["postData"]["params"] = []
    else:
        request.pop(key)
    assert F2_TOKEN not in _artifact_secrets(har, "")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(F2_MALFORMED_FIELDS))
def test_run_scan_harvests_and_withholds_a_malformed_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    # Mythos 5.2 F2: at 34339ff the field was dropped without being harvested and its entry's
    # response kept, so the token echoed in either response was saved verbatim.
    key, _, kept = F2_MALFORMED_FIELDS[name]
    masking, registered, result = masking_run(tmp_path, monkeypatch, name, f2_har(name))
    assert registered == [] and result.raw_secrets is None
    assert F2_TOKEN in masking
    text = (tmp_path / name / "out" / "traffic.har").read_text()
    assert F2_TOKEN not in _written(tmp_path, name)
    saved = _strict_json(text)["log"]["entries"]  # type: ignore[index]
    request = saved[0]["request"]
    assert (request["postData"]["params"] if key == "params" else request[key]) == kept
    # Withheld like a malformed section's response: fail closed, not merely masked.
    assert saved[0]["response"]["content"]["text"] == sqlmap_module._MASK
    assert saved[0]["response"]["content"]["truncated"] is True
    # Paired: the well-formed entry's echo is masked, its response not withheld.
    assert saved[1]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    assert saved[1]["response"]["content"].get("truncated") is not True
    store = TransactionStore()
    records = sqlmap_module._import_har(result.har, store, CONTEXT, result.techniques)
    assert len(records) == 2 and F2_TOKEN not in json.dumps(records)


F3_REQUEST = [{"token": 5, "password": True, "session_id": "a",
               "api_key": "REAL_SECRET_TOKEN_99"}]


def test_malformed_section_secrets_skip_short_and_boolean_values() -> None:
    # Mythos 5.2 F3: `5`, `True` and `a` were harvested at 34339ff, so every "5", "True" and
    # "a" of every artifact was masked.
    assert sqlmap_module._malformed_section_secrets(F3_REQUEST) == ["REAL_SECRET_TOKEN_99"]
    # Paired: the same keys holding credential-length strings are harvested.
    assert sqlmap_module._malformed_section_secrets(
        [{"token": "55555", "password": "True-pw", "session_id": "aaaa"}]
    ) == ["55555", "True-pw", "aaaa"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
def test_run_scan_masks_only_the_credential_of_a_malformed_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    har = malformed_section_har("request_list")
    entries = har["log"]["entries"]
    entries[0]["request"] = F3_REQUEST
    echo = "seen REAL_SECRET_TOKEN_99 with a True flag 5"
    entries[1]["response"]["content"] = {"text": echo, "size": len(echo)}
    masking, registered, result = masking_run(tmp_path, monkeypatch, "f3", har)
    assert registered == [] and result.raw_secrets is None
    assert "REAL_SECRET_TOKEN_99" in masking
    assert not {"5", "True", "a"} & set(masking)
    saved = _strict_json((tmp_path / "f3" / "out" / "traffic.har").read_text())
    assert saved["log"]["entries"][1]["response"]["content"]["text"] == (  # type: ignore[index]
        f"seen {sqlmap_module._MASK} with a True flag 5"
    )
    assert "REAL_SECRET_TOKEN_99" not in _written(tmp_path, "f3")


MALFORMED_LOGS = {"log_list": {"log": []}, "log_string": {"log": "x"},
                  "entries_object": {"log": {"entries": {"a": 1}}}, "no_log": {}}


@pytest.mark.parametrize("name", list(MALFORMED_LOGS))
def test_malformed_log_shapes_do_not_raise(tmp_path: Path, name: str) -> None:
    # Mythos 5.2 F4: `_send_benign_control` and `_har_records` raised AttributeError on a
    # `log` that is not an object at 34339ff (`_har_records` also on `entries` an object).
    har = MALFORMED_LOGS[name]
    assert _har_records(har, CONTEXT, []) == []
    path = tmp_path / "traffic.har"
    path.write_text(json.dumps(har))
    sqlmap_module._send_benign_control(
        ARGUMENTS, object(), 10, path, tmp_path / "absent.json",  # type: ignore[arg-type]
        deadline=sqlmap_module.time.monotonic() + 60,
    )
    assert json.loads(path.read_text()) == har  # no control appended, nothing rewritten


def test_report_items_skip_malformed_shapes() -> None:
    technique = {"type_name": "TECHNIQUES", "value": [
        {"place": "GET", "parameter": "id", "data": {"1": {}}},
        {"place": "GET", "parameter": "id",
         "data": [{"technique": "B", "title": "t", "payload": "p"}]},
    ]}
    dbms = {"type_name": "DBMS", "value": [{"dbms": "SQLite"}]}
    for report in ({"data": {"type_name": "TECHNIQUES"}}, {"data": 5}, {"data": ["x", 7, None]},
                   {"data": None}, {}, None):
        assert sqlmap_module._techniques(report) == []  # type: ignore[arg-type]
        assert sqlmap_module._dbms(report, "") == "unknown"  # type: ignore[arg-type]
    # Paired: a well-formed item beside the malformed ones is still read.
    report = {"data": ["x", 7, None, technique, dbms]}
    assert sqlmap_module._techniques(report) == [
        {"place": "GET", "parameter": "id", "technique": "B", "title": "t", "payload": "p"},
    ]
    assert sqlmap_module._dbms(report, "") == "SQLite"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
def test_run_scan_survives_a_malformed_log_and_report(tmp_path: Path) -> None:
    # Mythos 5.2 F4: `_send_benign_control` (a completed scan) raised on the `log` list, and
    # `_run_scan` on `meta` a list and `data` items that are not objects.
    work = tmp_path / "scan"
    (work / "out").mkdir(parents=True)
    report = {"success": True, "meta": ["fake/1"], "data": ["x", 7, {"type_name": 5}]}
    result = _run_scan(
        ARGUMENTS, CONTEXT, executable=_fake_scanner(work, {"log": []}, report),
        directory=work / "out", request_limit=10, scan_timeout_s=30,
    )
    assert result.raw_secrets is None and result.techniques == []
    assert result.version == "unknown" and result.return_code == 0
    manifest = json.loads((work / "out" / "manifest.json").read_text())
    assert manifest["sqlmap_version"] == "unknown"
    assert _har_records(result.har, CONTEXT, result.techniques) == []


BAD_URL = "http://[::1/login?token=f4-url-token-6602"  # urlsplit: "Invalid IPv6 URL"


def test_unparseable_url_is_unattested_and_its_query_still_read() -> None:
    har = {"log": {"entries": [_entry("GET", BAD_URL)]}}
    assert sqlmap_module._attestable_entry(har["log"]["entries"][0]) is False
    assert _attest_raw_har(har, CONTEXT, 0, False) is None
    assert "f4-url-token-6602" in sqlmap_module._masking_secrets(har, "", CONTEXT)
    assert _har_records(har, CONTEXT, [])[0]["request"]["query"] == [
        {"name": "token", "value": "f4-url-token-6602", "occurrence": 0},
    ]
    # Paired: the same entry with a URL urlsplit reads attests.
    good = {"log": {"entries": [_entry("GET", BAD_URL.replace("[::1", "127.0.0.1:9"))]}}
    assert _attest_raw_har(good, CONTEXT, 0, False) is not None


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
def test_run_scan_masks_an_unparseable_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Mythos 5.2 F4: `_canonicalize_har` raised ValueError at 34339ff, after the masking list
    # was built and before any HAR artifact was written.
    har = {"log": {"entries": [
        _entry("GET", BAD_URL),
        _entry("GET", "http://127.0.0.1:9/good",
               content={"text": "seen f4-url-token-6602", "size": 22}),
    ]}}
    masking, registered, result = masking_run(tmp_path, monkeypatch, "url", har)
    assert registered == [] and result.raw_secrets is None
    assert "f4-url-token-6602" in masking
    assert "f4-url-token-6602" not in _written(tmp_path, "url")
    entries = result.har["log"]["entries"]
    # Never kept: replaced by the masked target path, which the record import reads.
    assert entries[0]["request"]["url"] == f"http://127.0.0.1:9/{sqlmap_module._MASK}"
    assert entries[1]["request"]["url"] == "http://127.0.0.1:9/good"
    store = TransactionStore()
    assert len(sqlmap_module._import_har(result.har, store, CONTEXT, result.techniques)) == 2


# --------------------------------------------------------------------------------------------
# Iteration 5 Round 2 (Astra Iter5 R1 #1-#3)
# --------------------------------------------------------------------------------------------

# (where, the malformed field, the same field as sqlmap writes it, the credential it carries).
# "text" is `postData.text` itself.
F1_ECHO_FIELDS = {
    **{
        name: (
            where,
            {"name": field_name, "value": non_string},
            {"name": field_name, "value": string},
            F1_TOKEN if F1_TOKEN in string else string,
        )
        for name, (where, field_name, non_string, string) in F1_NON_STRING_FIELDS.items()
    },
    "header_name_list": ("headers", {"name": ["X-Api-Key"], "value": F1_TOKEN},
                         {"name": "X-Api-Key", "value": F1_TOKEN}, F1_TOKEN),
    "cookie_name_int": ("cookies", {"name": 7, "value": F1_TOKEN},
                        {"name": "sid", "value": F1_TOKEN}, F1_TOKEN),
    "param_name_list": ("params", {"name": ["password"], "value": F1_TOKEN},
                        {"name": "password", "value": F1_TOKEN}, F1_TOKEN),
    "post_text_list": ("text", [f"user=foo&password={F1_TOKEN}"],
                       f"user=foo&password={F1_TOKEN}", F1_TOKEN),
}


def f1_echo_har(name: str, *, malformed: bool) -> dict:
    """One complete form POST holding the field of `name` (malformed or as sqlmap writes it)
    whose plain response echoes the credential."""
    where, bad, good, credential = F1_ECHO_FIELDS[name]
    field = bad if malformed else good
    entry = _entry(
        "POST", "http://127.0.0.1:9/login",
        request_headers=[_header("Content-Type", FORM), *([field] if where == "headers" else [])],
        cookies=[field] if where == "cookies" else [],
        post={"mimeType": FORM, "text": field if where == "text" else "user=foo",
              "params": [field] if where == "params" else []},
        content={"text": f"echo {credential}", "size": 5 + len(credential)},
    )
    return {"log": {"entries": [entry]}}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(F1_ECHO_FIELDS))
def test_run_scan_harvests_drops_and_withholds_a_non_string_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    # Astra Iter5 R1 #1: the field left the HAR unattested, but the sanitizer still read it as
    # its repr and kept it, and kept its entry's response: the credential the plain response
    # echoed was saved verbatim in traffic.har and in the imported records.
    where, _, _, credential = F1_ECHO_FIELDS[name]
    masking, registered, result = masking_run(
        tmp_path, monkeypatch, name, f1_echo_har(name, malformed=True)
    )
    assert registered == [] and result.raw_secrets is None
    assert credential in masking
    assert credential not in _written(tmp_path, name)
    saved = _strict_json((tmp_path / name / "out" / "traffic.har").read_text())
    entry = saved["log"]["entries"][0]  # type: ignore[index]
    request = entry["request"]
    # Dropped: only the fields sqlmap writes as strings are kept, a body text that is a list
    # becomes "".
    assert request["headers"] == [_header("Content-Type", FORM)]
    assert request["cookies"] == [] and request["postData"]["params"] == []
    assert request["postData"]["text"] == ("" if where == "text" else "user=foo")
    # Withheld: fail closed, not merely masked.
    assert entry["response"]["content"]["text"] == sqlmap_module._MASK
    assert entry["response"]["content"]["truncated"] is True
    records = sqlmap_module._import_har(result.har, TransactionStore(), CONTEXT, result.techniques)
    assert len(records) == 1 and credential not in json.dumps(records)

    # Paired: the same field written as a string attests, registers the credential, and its
    # echo is masked in a response that is kept.
    paired = f"{name}-string"
    masking, registered, result = masking_run(
        tmp_path, monkeypatch, paired, f1_echo_har(name, malformed=False)
    )
    assert result.raw_secrets is not None and credential in result.raw_secrets
    assert registered == [result.raw_secrets] and credential in masking
    assert credential not in _written(tmp_path, paired)
    saved = _strict_json((tmp_path / paired / "out" / "traffic.har").read_text())
    content = saved["log"]["entries"][0]["response"]["content"]  # type: ignore[index]
    assert content["text"] == f"echo {sqlmap_module._MASK}"
    assert content.get("truncated") is not True


C_TOKEN = "c-synthetic-token-5390"  # noqa: S105 - synthetic test value
# A raw HAR whose `log`, `entries` or one entry cannot be read, and the `log` the artifact keeps.
MALFORMED_CONTAINERS = {
    "log_list": ({"log": [{"Authorization": f"Bearer {C_TOKEN}"}]}, {"entries": []}),
    "entries_object": (
        {"log": {"version": "1.2", "entries": {"Authorization": f"Bearer {C_TOKEN}"}}},
        {"version": "1.2", "entries": []},
    ),
    "entry_string": ({"log": {"entries": [f"Authorization: Bearer {C_TOKEN}"]}}, {"entries": []}),
}


def test_malformed_container_is_harvested_and_replaced() -> None:
    for name, (har, kept) in MALFORMED_CONTAINERS.items():
        assert C_TOKEN in _artifact_secrets(har, ""), name
        assert C_TOKEN in sqlmap_module._masking_secrets(har, "", CONTEXT), name
        sanitized = sqlmap_module._sanitize_har(json.loads(json.dumps(har)), [])
        assert sanitized == {"log": kept}, name
    # Paired: the same credential in a well-formed entry keeps the entry (masked), so the
    # sanitizer does not empty every log.
    good = {"log": {"version": "1.2", "entries": [
        _entry("GET", "http://127.0.0.1:9/a",
               request_headers=[_header("Authorization", f"Bearer {C_TOKEN}")]),
    ]}}
    sanitized = sqlmap_module._sanitize_har(good, [])
    assert sanitized["log"]["version"] == "1.2" and len(sanitized["log"]["entries"]) == 1
    assert sanitized["log"]["entries"][0]["request"]["headers"] == [
        _header("Authorization", sqlmap_module._MASK),
    ]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(MALFORMED_CONTAINERS))
def test_run_scan_never_writes_a_malformed_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    # Astra Iter5 R1 #2: `_sanitize_har` returned such a HAR unchanged and nothing harvested
    # it, so traffic.har was published with the bearer token in it.
    har, kept = MALFORMED_CONTAINERS[name]
    har = json.loads(json.dumps(har))
    echo = _entry("GET", "http://127.0.0.1:9/good", content={"text": f"seen {C_TOKEN}"})
    if name == "entry_string":
        har["log"]["entries"].append(echo)
    masking, registered, result = masking_run(tmp_path, monkeypatch, name, har)
    assert registered == [] and result.raw_secrets is None
    assert C_TOKEN in masking
    assert C_TOKEN not in _written(tmp_path, name)
    saved = _strict_json((tmp_path / name / "out" / "traffic.har").read_text())
    if name == "entry_string":
        # The string entry is dropped; the well-formed one is kept, its echo masked.
        entries = saved["log"]["entries"]  # type: ignore[index]
        assert len(entries) == 1
        assert entries[0]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK}"
    else:
        assert saved == {"log": kept}
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert len(records) == (1 if name == "entry_string" else 0)
    assert C_TOKEN not in json.dumps(records)


NON_LIST_TECHNIQUE_DATA = {"null": None, "int": 123, "bool": True}


def _technique_report(data: object) -> dict:
    return {"success": True, "meta": {"sqlmap_version": "fake/1"}, "data": [
        {"type_name": "TECHNIQUES", "value": [
            {"place": "GET", "parameter": "id", "data": data},
            {"place": "GET", "parameter": "id",
             "data": [{"technique": "B", "title": "t", "payload": "p"}]},
        ]},
    ]}


@pytest.mark.parametrize("name", list(NON_LIST_TECHNIQUE_DATA))
def test_techniques_skip_a_non_list_data(name: str) -> None:
    # Astra Iter5 R1 #3: iterating null, a number or a boolean raised TypeError.
    report = _technique_report(NON_LIST_TECHNIQUE_DATA[name])
    # Paired: the well-formed injection beside it is still read.
    assert sqlmap_module._techniques(report) == [
        {"place": "GET", "parameter": "id", "technique": "B", "title": "t", "payload": "p"},
    ]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(NON_LIST_TECHNIQUE_DATA))
def test_run_scan_survives_a_non_list_technique_data(tmp_path: Path, name: str) -> None:
    # Astra Iter5 R1 #3: `_run_scan` raised TypeError after every artifact but the manifest
    # was written.
    work = tmp_path / name
    (work / "out").mkdir(parents=True)
    report = _technique_report(NON_LIST_TECHNIQUE_DATA[name])
    report["data"][0]["value"].pop()  # only the malformed injection
    result = _run_scan(
        ARGUMENTS, CONTEXT, executable=_fake_scanner(work, {"log": {"entries": []}}, report),
        directory=work / "out", request_limit=10, scan_timeout_s=30,
    )
    assert result.techniques == [] and result.return_code == 0
    manifest = json.loads((work / "out" / "manifest.json").read_text())
    assert manifest["techniques"] == [] and manifest["sqlmap_version"] == "fake/1"


R2_TOKEN = "synthetic-cookie-secret-90123"  # noqa: S105 - synthetic test value
# `request.cookies` given as a mapping instead of a list, one name of it "name" or "value";
# and a cookie field object of a list carrying a sibling cookie beside its name and value.
R2_RESERVED_COOKIES = {
    "mapping_name": {"name": "account-name", "sid": R2_TOKEN},
    "mapping_value": {"value": "display-value", "sid": R2_TOKEN},
    "field_sibling": [{"name": "pref", "value": ["x"], "sid": R2_TOKEN}],
    # Paired: the mapping without a reserved name, masked since Mythos 5.2 F2.
    "mapping_plain": {"sid": R2_TOKEN},
}


def r2_har(name: str) -> dict:
    """Entry 0 holds the malformed cookies; entry 1 is well formed and echoes the token."""
    bad = _entry("GET", "http://127.0.0.1:9/account")
    bad["request"]["cookies"] = json.loads(json.dumps(R2_RESERVED_COOKIES[name]))
    good = _entry("GET", "http://127.0.0.1:9/good",
                  content={"text": f"seen {R2_TOKEN} here", "size": 10 + len(R2_TOKEN)})
    return {"log": {"entries": [bad, good]}}


@pytest.mark.parametrize("name", list(R2_RESERVED_COOKIES))
def test_artifact_secrets_read_a_cookie_mapping_with_a_reserved_name(name: str) -> None:
    # Astra Iter5 R2 #1: "name" or "value" in the mapping routed it through the single field
    # object reading only, so the `sid` cookie was never harvested.
    assert R2_TOKEN in _artifact_secrets(r2_har(name), "")
    # A field object's own name is not a cookie value; a mapping's member named "name" is.
    secrets = _artifact_secrets(r2_har(name), "")
    assert ("account-name" in secrets) is (name == "mapping_name")
    assert "pref" not in secrets


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(R2_RESERVED_COOKIES))
def test_run_scan_masks_the_echo_of_a_cookie_mapping_with_a_reserved_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    # Astra Iter5 R2 #1: the echo in the well-formed second entry was saved verbatim in
    # traffic.har and in the imported records.
    masking, registered, result = masking_run(tmp_path, monkeypatch, name, r2_har(name))
    assert registered == [] and result.raw_secrets is None
    assert R2_TOKEN in masking
    assert R2_TOKEN not in _written(tmp_path, name)
    saved = _strict_json((tmp_path / name / "out" / "traffic.har").read_text())
    entries = saved["log"]["entries"]  # type: ignore[index]
    assert entries[0]["request"]["cookies"] == []
    assert entries[0]["response"]["content"]["text"] == sqlmap_module._MASK
    assert entries[0]["response"]["content"]["truncated"] is True
    # The well-formed entry is kept, its echo masked, its response not withheld.
    assert entries[1]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    assert entries[1]["response"]["content"].get("truncated") is not True
    records = sqlmap_module._import_har(result.har, TransactionStore(), CONTEXT, result.techniques)
    assert len(records) == 2 and R2_TOKEN not in json.dumps(records)


# --------------------------------------------------------------------------------------------
# Iteration 5 Round 4 (Mythos 5.2 R3-1, R3-2, R3-3)
# --------------------------------------------------------------------------------------------

R3_TOKEN = "r3-synthetic-token-60417"  # noqa: S105 - synthetic test value
# The closed HAR 1.2 field schema (`_is_valid_har_field`), shared by `_attestable_entry` and
# `_sanitize_har`: (kind, item, valid).
HAR_FIELD_SCHEMA = {
    "header": ("headers", {"name": "Accept", "value": "*/*"}, True),
    "header_comment": ("headers", {"name": "Accept", "value": "*/*", "comment": "c"}, True),
    "header_domain": ("headers", {"name": "Accept", "value": "*/*", "domain": "x"}, False),
    "cookie_attributes": ("cookies", {
        "name": "sid", "value": "v", "path": "/", "domain": "127.0.0.1", "expires": None,
        "httpOnly": True, "secure": False, "sameSite": "Lax", "comment": "c",
    }, True),
    "cookie_list_attribute": ("cookies", {"name": "sid", "value": "v", "path": ["/"]}, False),
    "cookie_dict_attribute": ("cookies", {"name": "sid", "value": "v", "domain": {"a": 1}}, False),
    "cookie_int_expires": ("cookies", {"name": "sid", "value": "v", "expires": 1700000000}, False),
    "param_file": ("params", {"name": "f", "value": "v", "fileName": "a.txt",
                              "contentType": "text/plain"}, True),
    "param_path": ("params", {"name": "f", "value": "v", "path": "/"}, False),
    "no_value": ("headers", {"name": "Accept"}, False),
    "no_name": ("cookies", {"value": "v"}, False),
    "null_value": ("params", {"name": "f", "value": None}, False),
    "not_a_dict": ("headers", "Accept: */*", False),
}


@pytest.mark.parametrize("name", list(HAR_FIELD_SCHEMA))
def test_har_field_schema_is_closed(name: str) -> None:
    kind, item, valid = HAR_FIELD_SCHEMA[name]
    assert sqlmap_module._is_valid_har_field(item, kind) is valid
    # The attestation and the sanitizer apply the same rule to the same item.
    entry = _entry("POST", "http://127.0.0.1:9/login",
                   post={"mimeType": FORM, "text": "user=foo", "params": []})
    target = entry["request"]["postData"]["params"] if kind == "params" else entry["request"][kind]
    target.append(json.loads(json.dumps(item)))
    assert sqlmap_module._attestable_entry(entry) is valid
    sanitized = sqlmap_module._sanitize_har({"log": {"entries": [entry]}}, [])
    request = sanitized["log"]["entries"][0]["request"]
    kept = request["postData"]["params"] if kind == "params" else request[kind]
    assert len(kept) == (1 if valid else 0)


# Mythos 5.2 R3-1: each item attested at the Iteration 5 Round 2 diff and was written verbatim
# to traffic.har (a dict with no name/value, or with a member beside them, passed
# `_readable_field`). (section, field, items, the same items as sqlmap writes them).
R3_1_UNCLOSED_FIELDS = {
    "cookie_sibling": ("request", "cookies",
                       [{"name": "pref", "value": "x", "sid": R3_TOKEN}],
                       [{"name": "pref", "value": "x"}, {"name": "sid", "value": R3_TOKEN}]),
    "cookie_mapping_item": ("request", "cookies", [{"sid": R3_TOKEN}],
                            [{"name": "sid", "value": R3_TOKEN}]),
    "header_mapping_item": ("request", "headers", [{"Cookie": f"sid={R3_TOKEN}"}],
                            [_header("Cookie", f"sid={R3_TOKEN}")]),
    "response_set_cookie_item": ("response", "headers",
                                 [{"Set-Cookie": f"sid={R3_TOKEN}; Path=/"}],
                                 [_header("Set-Cookie", f"sid={R3_TOKEN}; Path=/")]),
    "param_mapping_item": ("request", "params", [{"password": R3_TOKEN}],
                           [{"name": "password", "value": R3_TOKEN}]),
}


def r3_1_har(name: str, *, closed: bool = False) -> dict:
    """Entry 0 holds the field and echoes the token in its response; entry 1 is well formed
    and echoes it too."""
    section, field, items, sent = R3_1_UNCLOSED_FIELDS[name]
    bad = _entry("POST", "http://127.0.0.1:9/login",
                 request_headers=[_header("Content-Type", FORM)],
                 post={"mimeType": FORM, "text": "user=foo", "params": []},
                 content={"text": f"echo {R3_TOKEN}", "size": 5 + len(R3_TOKEN)})
    value = json.loads(json.dumps(sent if closed else items))
    if field == "params":
        bad["request"]["postData"]["params"] = value
    else:
        bad[section][field] = [*bad[section][field], *value]
    good = _entry("GET", "http://127.0.0.1:9/good",
                  content={"text": f"seen {R3_TOKEN} here", "size": 10 + len(R3_TOKEN)})
    return {"log": {"entries": [bad, good]}}


@pytest.mark.parametrize("name", list(R3_1_UNCLOSED_FIELDS))
def test_unclosed_har_field_keeps_the_har_unattested(name: str) -> None:
    har = r3_1_har(name)
    assert sqlmap_module._attestable_entry(har["log"]["entries"][0]) is False
    assert _attest_raw_har(har, CONTEXT, 0, False) is None
    assert R3_TOKEN in _artifact_secrets(har, "")
    # Paired: the same credential as sqlmap writes it (closed name/value fields) attests and
    # is registered.
    attested = _attest_raw_har(r3_1_har(name, closed=True), CONTEXT, 0, False)
    assert attested is not None and R3_TOKEN in attested


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(R3_1_UNCLOSED_FIELDS))
def test_run_scan_drops_an_unclosed_har_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    section, field, _, _ = R3_1_UNCLOSED_FIELDS[name]
    masking, registered, result = masking_run(tmp_path, monkeypatch, name, r3_1_har(name))
    assert registered == [] and result.raw_secrets is None
    assert R3_TOKEN in masking
    text = (tmp_path / name / "out" / "traffic.har").read_text()
    assert R3_TOKEN not in text and R3_TOKEN not in _written(tmp_path, name)
    saved = _strict_json(text)["log"]["entries"]  # type: ignore[index]
    # Dropped: only the fields sqlmap writes are kept.
    kept = (saved[0]["request"]["postData"]["params"] if field == "params"
            else saved[0][section][field])
    assert kept == ([_header("Content-Type", FORM)] if (section, field) == ("request", "headers")
                    else [])
    # Withheld (fail closed), and the well-formed entry's echo masked, not withheld.
    assert saved[0]["response"]["content"]["text"] == sqlmap_module._MASK
    assert saved[0]["response"]["content"]["truncated"] is True
    assert saved[1]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    assert saved[1]["response"]["content"].get("truncated") is not True
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert len(records) == 2 and R3_TOKEN not in json.dumps(records)


# Mythos 5.2 R3-2: shapes the shape-specific branches of `_dropped_field_secrets` did not
# read, so the credential echoed in a well-formed entry was saved verbatim. (field, value,
# the credential it carries).
R3_2_LEAF_SHAPES = {
    "cookies_list_value": ("cookies", {"sid": [R3_TOKEN]}, R3_TOKEN),
    "cookies_object_value": ("cookies", {"sid": {"value": R3_TOKEN}}, R3_TOKEN),
    "cookies_int_value": ("cookies", {"sid": 9012345678901}, "9012345678901"),
    "headers_set_cookie_list": ("headers", {"Set-Cookie": [f"sid={R3_TOKEN}; Path=/"]}, R3_TOKEN),
    "headers_pair_list": ("headers", [["Cookie", f"sid={R3_TOKEN}"]], R3_TOKEN),
    "params_pair_list": ("params", [["password", R3_TOKEN]], R3_TOKEN),
    "params_csrf": ("params", {"csrf": R3_TOKEN}, R3_TOKEN),
    "params_credential": ("params", {"credential": R3_TOKEN}, R3_TOKEN),
    "post_data_list": ("postData", [f"user=a&password={R3_TOKEN}"], R3_TOKEN),
}


def r3_2_har(name: str) -> dict:
    key, value, credential = R3_2_LEAF_SHAPES[name]
    bad = _entry("POST", "http://127.0.0.1:9/login",
                 post={"mimeType": FORM, "text": "user=foo", "params": []})
    if key == "params":
        bad["request"]["postData"]["params"] = value
    else:
        bad["request"][key] = value
    good = _entry("GET", "http://127.0.0.1:9/good",
                  response_headers=[_header("X-Echo", credential)],
                  content={"text": f"seen {credential} here", "size": 10 + len(credential)})
    return {"log": {"entries": [json.loads(json.dumps(bad)), good]}}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(R3_2_LEAF_SHAPES))
def test_run_scan_masks_the_echo_of_any_dropped_leaf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    _, _, credential = R3_2_LEAF_SHAPES[name]
    masking, registered, result = masking_run(tmp_path, monkeypatch, name, r3_2_har(name))
    assert registered == [] and result.raw_secrets is None
    assert credential in masking
    # No label or repr in the masking list: the field names stay readable in every artifact.
    assert not {"Cookie", "Set-Cookie", "password", "csrf", "credential"} & set(masking)
    assert not any(value.startswith(("[", "{")) for value in masking)
    text = (tmp_path / name / "out" / "traffic.har").read_text()
    assert credential not in text and credential not in _written(tmp_path, name)
    saved = _strict_json(text)["log"]["entries"]  # type: ignore[index]
    assert saved[1]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    assert saved[1]["response"]["headers"] == [_header("X-Echo", sqlmap_module._MASK)]
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert len(records) == 2 and credential not in json.dumps(records)


def test_dropped_leaf_harvest_reads_numbers_by_length() -> None:
    harvest = sqlmap_module._dropped_leaf_secrets
    assert harvest({"sid": 9012345678901}, whole=True) == ["9012345678901"]
    # Paired: a short number, a boolean and null are not credentials (Mythos 5.2 F3).
    assert harvest({"sid": 5, "secure": True, "flag": False, "x": None}, whole=True) == []


# Mythos 5.2 R3-3: the HAR metadata of a dropped cookie (domain, path, expiry) went into the
# masking list, so the target's own host and path were masked in every URL; a non-string
# value was formatted as its Python repr.
R3_3_METADATA_COOKIES = {
    "mapping": {"name": "sid", "value": R3_TOKEN, "domain": "127.0.0.1", "path": "/account",
                "expires": "2027-01-01"},
    "list_value": [{"name": "sid", "value": [R3_TOKEN], "domain": "127.0.0.1",
                    "path": "/account"}],
}


def r3_3_har(name: str) -> dict:
    bad = _entry("GET", "http://127.0.0.1:9/account?view=1")
    bad["request"]["cookies"] = json.loads(json.dumps(R3_3_METADATA_COOKIES[name]))
    good = _entry("GET", "http://127.0.0.1:9/account?view=2",
                  content={"text": f"seen {R3_TOKEN} at /account on 127.0.0.1",
                           "size": 34 + len(R3_TOKEN)})
    return {"log": {"entries": [bad, good]}}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(R3_3_METADATA_COOKIES))
def test_run_scan_never_masks_the_metadata_of_a_dropped_cookie(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    secrets = _artifact_secrets(r3_3_har(name), "")
    assert R3_TOKEN in secrets
    assert not {"127.0.0.1", "/account", "2027-01-01"} & set(secrets)
    masking, registered, result = masking_run(tmp_path, monkeypatch, name, r3_3_har(name))
    assert registered == [] and result.raw_secrets is None
    assert R3_TOKEN in masking
    assert not {"127.0.0.1", "/account", "2027-01-01"} & set(masking)
    assert not any("['" in value or value.startswith(("[", "{")) for value in masking)
    text = (tmp_path / name / "out" / "traffic.har").read_text()
    assert R3_TOKEN not in text and R3_TOKEN not in _written(tmp_path, name)
    saved = _strict_json(text)["log"]["entries"]  # type: ignore[index]
    assert saved[0]["request"]["cookies"] == []
    # The target URL and the echo's host and path survive; only the credential is masked.
    assert [entry["request"]["url"] for entry in saved] == [
        "http://127.0.0.1:9/account?view=1", "http://127.0.0.1:9/account?view=2",
    ]
    assert saved[1]["response"]["content"]["text"] == (
        f"seen {sqlmap_module._MASK} at /account on 127.0.0.1"
    )
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert [record["request"]["url"] for record in records] == [
        "http://127.0.0.1:9/account?view=1", "http://127.0.0.1:9/account?view=2",
    ]
    assert R3_TOKEN not in json.dumps(records)


def test_malformed_section_reads_a_non_string_value_without_its_repr() -> None:
    # R3-3: `Cookie: ['sid=...']` put the repr "['sid=...']" and the fragment "...']" into
    # the masking list.
    secrets = sqlmap_module._malformed_section_secrets(
        [{"name": "Cookie", "value": [f"sid={R3_TOKEN}"]}]
    )
    assert R3_TOKEN in secrets and f"sid={R3_TOKEN}" in secrets
    assert not any("[" in value or "'" in value for value in secrets)
    # Paired: the string value sqlmap writes harvests the same credential.
    assert sqlmap_module._malformed_section_secrets(
        [{"name": "Cookie", "value": f"sid={R3_TOKEN}"}]
    ) == secrets


def test_dropped_leaf_harvest_skips_labels_and_benign_headers() -> None:
    harvest = sqlmap_module._dropped_leaf_secrets
    # A field object's short name is a label; a long one may be the credential.
    assert harvest([{"name": "pref", "value": [R3_TOKEN]}], whole=False) == [R3_TOKEN]
    assert harvest([{"name": R3_TOKEN, "value": [1]}], whole=False) == [R3_TOKEN]
    # A field name as a bare leaf is never harvested (it would mask the header names).
    assert harvest(["Authorization", f"Bearer {R3_TOKEN}"], whole=False) == [
        R3_TOKEN, f"Bearer {R3_TOKEN}",
    ]
    # A benign header's host is the target; a URL there yields only its query values.
    assert harvest({"Host": "127.0.0.1:9", "Referer": f"http://127.0.0.1:9/a?token={R3_TOKEN}"},
                   whole=True) == [R3_TOKEN]
    # A Set-Cookie line yields its value, never its scope.
    assert harvest([f"Set-Cookie: sid={R3_TOKEN}; Path=/account; Domain=127.0.0.1"],
                   whole=False) == [R3_TOKEN, R3_TOKEN]
    # Base64 padding is no pair: the token is harvested whole.
    assert harvest(["dGVzdC10b2tlbg=="], whole=False) == ["dGVzdC10b2tlbg=="]


# A string leaf carrying the token, as a malformed HAR may hold one: (the leaf, the text an
# echo repeats, every part of it that must never survive). `alt` is a second unique part of
# a value holding a comma or a space (Mythos 5.2 R4).
def _token_text(rng: random.Random, token: str, alt: str) -> tuple[str, str, list[str]]:
    plain = rng.choice([
        token,
        f"Bearer {token}",
        f"Basic {token}",
        f"Token {token}",
        f"ApiKey {token}",
        f"Negotiate {token}",
        f"sid={token}",
        f"user=a&password={token}",
        f"Cookie: sid={token}; lang=en",
        f"Set-Cookie: sid={token}; Path=/account; Domain=127.0.0.1; HttpOnly",
        f"Authorization: Bearer {token}",
        f"Authorization: Basic {token}",
        f"Proxy-Authorization: Negotiate {token}",
        f"X-Custom-Thing: {token}",
        f"seen password={token} here",
        f"first line\nX-Auth-Token: {token}",
        json.dumps({"api_key": token}),
        json.dumps([{"name": "sid", "value": token}]),
        f"http://127.0.0.1:9/account?next=home&code={token}",
        None,
    ])
    if plain is not None:
        return plain, token, [token]
    compound = rng.choice([f"{token},{alt}", f"{token} {alt}", f'{token}"{alt}', f"{token}'{alt}"])
    text = rng.choice([f"sid={compound}", f"password={compound}", f"user=a&password={compound}",
                       f"Cookie: sid={compound}; lang=en"])
    return text, compound, [token, alt]


AUTH_SCHEMES = ("Basic", "Token", "ApiKey", "Negotiate")
AUTH_HEADERS = ("Authorization", "Proxy-Authorization")


def _auth_shape(rng: random.Random, token: str) -> object:
    """An auth-scheme credential under an Authorization or Proxy-Authorization key: only the
    key tells the harvester the credential follows the scheme ("Custom" is no known scheme)."""
    name = rng.choice(AUTH_HEADERS)
    value = f"{rng.choice([*AUTH_SCHEMES, 'Custom'])} {token}"
    return rng.choice([
        {name: value},
        {name: [value]},
        {"name": "x", name: value},
        [name, value],
        {"name": name, "value": [value]},
    ])


def _token_shape(
    rng: random.Random, token: str, alt: str, depth: int = 0
) -> tuple[object, str, list[str]]:
    """A value holding the token at a value position, never under a field label, a HAR
    metadata key or a benign header name (those are not harvested by contract); with the text
    an echo repeats and the parts that must never survive."""
    if depth >= 3 or rng.random() < 0.3:
        if rng.random() < 0.2:
            return _auth_shape(rng, token), token, [token]
        return _token_text(rng, token, alt)
    inner, echo, needles = _token_shape(rng, token, alt, depth + 1)
    return rng.choice([
        [inner],
        {"sid": inner},
        {"value": inner},
        {"sid": {"value": inner}},
        {"name": "sid", "value": [inner]},
        {"name": "pref", "value": "x", "sid": inner},
        ["Cookie", inner],
        {"name": "sid", "value": inner, "domain": "127.0.0.1", "path": "/account", "x": 1},
        {"Authorization": [inner]},
        ["Proxy-Authorization", inner],
    ]), echo, needles


def _property_har(rng: random.Random, token: str) -> tuple[str, dict, list[str]]:
    """Entry 0 holds one malformed field carrying the token; entry 1 echoes it in its URL, a
    header and its body. Returns the field, the HAR and the parts that must never survive."""
    field = rng.choice(["headers", "cookies", "params", "postData", "postText",
                        "response_headers", "response_cookies"])
    alt = "ALT_" + token.removeprefix("TOK_")
    shape, echo, needles = _token_shape(rng, token, alt)
    bad = _entry("POST", "http://127.0.0.1:9/login",
                 post={"mimeType": FORM, "text": "user=foo", "params": []})
    request, response = bad["request"], bad["response"]
    mapping = isinstance(shape, dict) and rng.random() < 0.5
    value = shape if mapping else [shape]
    if field == "params":
        request["postData"]["params"] = value
    elif field == "postData":
        request["postData"] = shape if isinstance(shape, (str, list)) else [shape]
    elif field == "postText":
        request["postData"]["text"] = shape if not isinstance(shape, str) else [shape]
    elif field.startswith("response_"):
        response[field.removeprefix("response_")] = value
    else:
        request[field] = value
    good = _entry("GET", f"http://127.0.0.1:9/good?q={token}",
                  response_headers=[_header("X-Echo", echo)],
                  content={"text": f"seen {echo} here", "size": 10 + len(echo)})
    return field, {"log": {"entries": [json.loads(json.dumps(bad)), good]}}, needles


PROPERTY_SEED = 52023
PROPERTY_CASES = 240
PARTS = sqlmap_module.urlsplit(ARGUMENTS["url"])


def test_dropped_leaves_never_leak_seeded_property() -> None:
    # R3-2: whatever shape a dropped field takes, the token it carries is masked wherever
    # another entry echoes it, in the sanitized HAR and in the imported records, and nothing
    # raises. Seeded, so a failure names a reproducible case.
    rng = random.Random(PROPERTY_SEED)
    fields: set[str] = set()
    for index in range(PROPERTY_CASES):
        token = f"TOK_{index:06x}"
        field, har, needles = _property_har(rng, token)
        fields.add(field)
        case = f"case {index} ({field}): {json.dumps(har['log']['entries'][0]['request'])[:300]}"
        assert _attest_raw_har(har, CONTEXT, 0, False) is None, case
        masking = sqlmap_module._masking_secrets(har, "", CONTEXT)
        assert token in masking, case
        sanitized = sqlmap_module._redact_json(
            sqlmap_module._sanitize_har(
                sqlmap_module._canonicalize_har(json.loads(json.dumps(har)), PARTS), masking
            ),
            masking,
        )
        text = json.dumps(sanitized)
        assert [needle for needle in needles if needle in text] == [], case
        records = _har_records(sanitized, CONTEXT, [])
        dumped = json.dumps(records)
        assert len(records) == 2 and [n for n in needles if n in dumped] == [], case
        # The echo is masked whole: no comma, space or quote part of it survives (a value
        # read up to the end of its sentence may also take the word after it).
        assert sanitized["log"]["entries"][1]["response"]["content"]["text"].startswith(
            f"seen {sqlmap_module._MASK}"
        ), case
        # The echo entry is kept (masked, not withheld) and its URL keeps the target path.
        assert sanitized["log"]["entries"][1]["request"]["url"] == (
            f"http://127.0.0.1:9/good?q={sqlmap_module._MASK}"
        ), case
    assert len(fields) == 7  # every field kind was drawn


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
def test_run_scan_dropped_leaves_never_leak_seeded_property(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The same cases through `_run_scan` at once: one HAR, every artifact it writes.
    rng = random.Random(PROPERTY_SEED)
    entries: list[dict] = []
    tokens = []
    needles: list[str] = []
    for index in range(PROPERTY_CASES):
        token = f"TOK_{index:06x}"
        tokens.append(token)
        _, har, parts = _property_har(rng, token)
        needles.extend(parts)
        entries.extend(har["log"]["entries"])
    masking, registered, result = masking_run(
        tmp_path, monkeypatch, "property", {"log": {"entries": entries}}
    )
    assert registered == [] and result.raw_secrets is None
    written = _written(tmp_path, "property")
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert len(records) == 2 * PROPERTY_CASES
    dumped = json.dumps(records)
    assert [token for token in tokens if token not in masking] == []
    assert [needle for needle in needles if needle in written or needle in dumped] == []


# --------------------------------------------------------------------------------------------
# Iteration 5 Round 5 (Mythos 5.2 R4: auth schemes under a key, label words as values, whole
# pair values, a linear pair scan)
# --------------------------------------------------------------------------------------------

R4_TOKEN = "r4-synthetic-cred-31597"  # noqa: S105 - synthetic test value


def _r4_auth_shapes(header: str, scheme: str) -> dict[str, tuple[str, object]]:
    value = f"{scheme} {R4_TOKEN}"
    return {
        "mapping_with_name": ("headers", {"name": "x", header: value}),
        "mapping_list_value": ("headers", {header: [value]}),
        "list_of_mappings": ("headers", [{header: value}]),
        "pair_list": ("headers", [[header, value]]),
        "field_list_value": ("headers", [{"name": header, "value": [value]}]),
    }


R4_AUTH_CASES = {
    f"{header}-{scheme}-{shape}": (header, scheme, shape)
    for header in AUTH_HEADERS
    for scheme in AUTH_SCHEMES
    for shape in _r4_auth_shapes(header, scheme)
}


def r4_har(key: str, value: object, echo: str) -> dict:
    """Entry 0 holds the dropped field; entry 1 echoes `echo` in its URL, a header and its
    body."""
    bad = _entry("POST", "http://127.0.0.1:9/login",
                 post={"mimeType": FORM, "text": "user=foo", "params": []})
    if key == "params":
        bad["request"]["postData"]["params"] = value
    else:
        bad["request"][key] = value
    good = _entry("GET", "http://127.0.0.1:9/good?view=1",
                  response_headers=[_header("X-Echo", echo)],
                  content={"text": f"seen {echo} here", "size": 10 + len(echo)})
    return {"log": {"entries": [json.loads(json.dumps(bad)), good]}}


def _sanitized_echo(har: dict) -> tuple[list[str], dict, list[dict]]:
    """The masking list, the sanitized HAR and its records, as `_run_scan` builds them."""
    masking = sqlmap_module._masking_secrets(har, "", CONTEXT)
    sanitized = sqlmap_module._redact_json(
        sqlmap_module._sanitize_har(
            sqlmap_module._canonicalize_har(json.loads(json.dumps(har)), PARTS), masking
        ),
        masking,
    )
    return masking, sanitized, _har_records(sanitized, CONTEXT, [])


@pytest.mark.parametrize("name", list(R4_AUTH_CASES))
def test_auth_scheme_credential_under_a_dropped_key_is_masked(name: str) -> None:
    # Mythos 5.2 R4 P1: the walk dropped the key a leaf sat under, and only `Bearer` was split
    # from its credential, so "Basic <T>" was harvested whole and <T> echoed verbatim.
    header, scheme, shape = R4_AUTH_CASES[name]
    key, value = _r4_auth_shapes(header, scheme)[shape]
    masking, sanitized, records = _sanitized_echo(r4_har(key, value, R4_TOKEN))
    assert R4_TOKEN in masking
    assert R4_TOKEN not in json.dumps(sanitized) and R4_TOKEN not in json.dumps(records)
    echo = sanitized["log"]["entries"][1]["response"]
    assert echo["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    assert echo["headers"] == [_header("X-Echo", sqlmap_module._MASK)]
    # The header names stay readable: never harvested as credentials.
    assert not {header, scheme, f"{scheme} "} & set(masking)


def test_auth_scheme_credential_needs_its_key_for_an_unknown_scheme() -> None:
    harvest = sqlmap_module._dropped_leaf_secrets
    # Under an Authorization key any scheme is split, as in the header itself.
    assert R4_TOKEN in harvest({"Authorization": [f"Custom {R4_TOKEN}"]}, whole=True)
    assert R4_TOKEN in harvest([["Proxy-Authorization", f"Custom {R4_TOKEN}"]], whole=False)
    # Paired: under an ordinary key an unknown scheme is not split (only harvested whole)...
    assert harvest({"X-Note": f"Custom {R4_TOKEN}"}, whole=True) == [f"Custom {R4_TOKEN}"]
    # ...while a known scheme line is, whatever key it sits under.
    assert R4_TOKEN in harvest({"X-Note": f"Basic {R4_TOKEN}"}, whole=True)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("header", AUTH_HEADERS)
@pytest.mark.parametrize("shape", list(_r4_auth_shapes("Authorization", "Basic")))
def test_run_scan_masks_an_auth_scheme_credential_under_a_dropped_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, header: str, shape: str
) -> None:
    scheme = AUTH_SCHEMES[len(shape) % len(AUTH_SCHEMES)]
    key, value = _r4_auth_shapes(header, scheme)[shape]
    name = f"{header}-{shape}"
    masking, registered, result = masking_run(
        tmp_path, monkeypatch, name, r4_har(key, value, R4_TOKEN)
    )
    assert registered == [] and result.raw_secrets is None
    assert R4_TOKEN in masking
    text = (tmp_path / name / "out" / "traffic.har").read_text()
    assert R4_TOKEN not in text and R4_TOKEN not in _written(tmp_path, name)
    saved = _strict_json(text)["log"]["entries"]  # type: ignore[index]
    assert saved[1]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert len(records) == 2 and R4_TOKEN not in json.dumps(records)


# Mythos 5.2 R4 P2: a value equal to a field-name word was skipped as a label, and a pair
# value was cut at a comma, space or quote. (field, value, the echoed credential).
R4_VALUE_CASES = {
    "param_label_word": ("params", {"password": "secret"}, "secret"),
    "cookie_label_word": ("cookies", {"sid": "password"}, "password"),
    "pair_label_word": ("params", [["password", "credential"]], "credential"),
    "form_label_word": ("params", ["user=a&password=session"], "session"),
    "cookie_comma": ("cookies", ["sid=abcd1234,efgh5678"], "abcd1234,efgh5678"),
    "form_spaces": ("params", ["password=my secret pass1"], "my secret pass1"),
    "form_plus_spaces": ("postData", ["user=a&password=my+secret+pass2"], "my secret pass2"),
    "cookie_quote": ("cookies", ["sid=abcd'efgh5678"], "abcd'efgh5678"),
}


@pytest.mark.parametrize("name", list(R4_VALUE_CASES))
def test_dropped_value_is_harvested_whole_whatever_word(name: str) -> None:
    key, value, credential = R4_VALUE_CASES[name]
    masking, sanitized, records = _sanitized_echo(r4_har(key, value, credential))
    assert credential in masking
    echo = sanitized["log"]["entries"][1]["response"]
    # Masked whole: "[masked],efgh5678" or "my [masked]" would leak the rest.
    assert echo["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    assert echo["headers"] == [_header("X-Echo", sqlmap_module._MASK)]
    assert credential not in json.dumps(records)


def test_field_label_words_are_skipped_only_where_a_name_stands() -> None:
    harvest = sqlmap_module._dropped_leaf_secrets
    # A bare list item and the name of a pair may be field names: never harvested.
    assert harvest(["password", "Cookie", "Set-Cookie"], whole=False) == []
    assert harvest(["Authorization"], whole=False) == []
    assert harvest([["password", "x"]], whole=False) == []
    assert harvest({"name": "password"}, whole=True) == []
    # Paired: the same words as values, under a key or after `=` or `:`, are harvested.
    assert harvest({"password": "secret"}, whole=True) == ["secret"]
    assert harvest([["sid", "password"]], whole=False) == ["password"]
    assert harvest(["password=token"], whole=False) == ["token"]
    assert harvest(["X-Note: credential"], whole=False) == ["credential"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", ["param_label_word", "cookie_comma", "form_spaces"])
def test_run_scan_masks_a_whole_dropped_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    key, value, credential = R4_VALUE_CASES[name]
    masking, registered, result = masking_run(
        tmp_path, monkeypatch, name, r4_har(key, value, credential)
    )
    assert registered == [] and credential in masking
    text = (tmp_path / name / "out" / "traffic.har").read_text()
    assert credential not in _written(tmp_path, name)
    saved = _strict_json(text)["log"]["entries"]  # type: ignore[index]
    assert saved[1]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    for part in credential.replace(",", " ").split():
        assert f" {part} " not in saved[1]["response"]["content"]["text"]


LABEL_WORD_SEED = 52024


def test_label_word_credentials_seeded_property() -> None:
    # Mythos 5.2 R4 P2: a credential that is a field-name word, at any value position of any
    # dropped field, is masked where another entry echoes it.
    rng = random.Random(LABEL_WORD_SEED)
    words = sorted(word for word in sqlmap_module._FIELD_LABELS if len(word) >= 4)
    for index in range(120):
        word = rng.choice(words)
        value = rng.choice([
            {"sid": word}, {"sid": [word]}, {"name": "sid", "value": [word]}, [["sid", word]],
            [f"sid={word}"], [f"user=a&password={word}"], {"Cookie": f"sid={word}"},
            {"Authorization": f"Basic {word}"}, [{"name": "x", "sid": {"value": word}}],
        ])
        key = rng.choice(["headers", "cookies", "params"])
        _, sanitized, _ = _sanitized_echo(r4_har(key, value, word))
        case = f"case {index}: {key}={json.dumps(value)}"
        echo = sanitized["log"]["entries"][1]["response"]
        assert echo["content"]["text"] == f"seen {sqlmap_module._MASK} here", case
        assert echo["headers"] == [_header("X-Echo", sqlmap_module._MASK)], case


LINEAR_LEAVES = {
    "alphanumeric": "aB3x" * (1 << 14),
    "dotted": "a." * (1 << 15),
    "percent": "%" * (1 << 16),
    "quoted": "'" + "a" * (1 << 16),
    "pairs": "a=" * (1 << 15),
}


@pytest.mark.parametrize("name", list(LINEAR_LEAVES))
def test_dropped_leaf_harvest_is_linear_on_a_64_kb_leaf(name: str) -> None:
    # Mythos 5.2 R4 P2: `_TEXT_PAIR.finditer` restarted at every character of a run of name
    # characters: 6.5 s on a 64 KB alphanumeric leaf, four times as long per doubling.
    leaf = LINEAR_LEAVES[name]
    assert len(leaf) >= 1 << 16
    har = r4_har("headers", [leaf], "x")
    started = time.perf_counter()
    list(sqlmap_module._TEXT_PAIR.finditer(leaf))
    sqlmap_module._dropped_leaf_secrets([leaf], whole=False)
    sqlmap_module._masking_secrets(har, "", CONTEXT)
    assert time.perf_counter() - started < 0.5
    # Paired: the anchored pattern still finds a pair after a run of name characters.
    assert [m.groups() for m in sqlmap_module._TEXT_PAIR.finditer("ab cd=ef")] == [("cd", "ef")]
    assert [m.groups() for m in sqlmap_module._TEXT_PAIR.finditer("x.y=z")] == [("x.y", "z")]


# --------------------------------------------------------------------------------------------
# Iteration 6 Slice 6A (Mythos 5.2 R5: a linear header-line scan and pair dedup, keyed lists
# read as values, a closed HAR 1.2 `postData` and `content`)
# --------------------------------------------------------------------------------------------

R5_TOKEN = "r5-synthetic-cred-80461"  # noqa: S105 - synthetic test value
# The header-line pattern before Mythos 5.2 R5, a reference for what a line's name and value
# are: run on short lines only (it is quadratic on a whitespace run).
_LAZY_HEADER_LINE = re.compile(r"(?m)^([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \t]*:[ \t]*(.*?)[ \t\r]*$")
HEADER_LINE_SEED = 61205

WHITESPACE_LINES = {
    "spaces": "X-Note: a" + " " * (1 << 16) + "b",
    "tabs": "X-Note: a" + "\t" * (1 << 16) + "b",
    "mixed": "X-Note: a" + " \t" * (1 << 15) + "b",
    "carriage_returns": "X-Note: a" + " \r" * (1 << 15) + "b",
    "after_colon": "X-Note:" + " " * (1 << 16) + "b",
    "trailing": "X-Note: a" + " " * (1 << 16),
}


@pytest.mark.parametrize("name", list(WHITESPACE_LINES))
def test_header_line_harvest_is_linear_on_a_64_kb_whitespace_run(name: str) -> None:
    # Mythos 5.2 R5: the lazy value before `[ \t\r]*$` retried that run at every character
    # of a whitespace run inside a header-like line: 5.9 s on 64 KB, four times per doubling.
    line = WHITESPACE_LINES[name]
    assert len(line) >= 1 << 16
    har = r4_har("headers", [line], "x")
    started = time.perf_counter()
    match = sqlmap_module._HEADER_LINE.fullmatch(line)
    list(sqlmap_module._HEADER_LINE.finditer(line))
    sqlmap_module._dropped_leaf_secrets([line], whole=False)
    sqlmap_module._malformed_section_secrets([line])
    sqlmap_module._masking_secrets(har, "", CONTEXT)
    assert time.perf_counter() - started < 0.5
    # Paired: still read as the header line, its value without the whitespace around it.
    assert match is not None and match.group(1) == "X-Note"
    value = sqlmap_module._header_line_value(match)
    assert value == line.partition(":")[2].lstrip(" \t").rstrip(" \t\r")


def test_header_line_reads_what_the_lazy_pattern_read_seeded_property() -> None:
    # The linear pattern finds the same lines, names and values as the pattern it replaced.
    rng = random.Random(HEADER_LINE_SEED)
    alphabet = ["X", "a", "-", ":", " ", " ", "\t", "\r", "\n", "b"]
    for index in range(3000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 24)))
        expected = [m.groups() for m in _LAZY_HEADER_LINE.finditer(text)]
        found = [
            (m.group(1), sqlmap_module._header_line_value(m))
            for m in sqlmap_module._HEADER_LINE.finditer(text)
        ]
        assert found == expected, f"case {index}: {text!r}"
        lazy = _LAZY_HEADER_LINE.fullmatch(text)
        linear = sqlmap_module._HEADER_LINE.fullmatch(text)
        assert (linear is None) == (lazy is None), f"case {index}: {text!r}"
        if lazy is not None and linear is not None:
            assert (linear.group(1), sqlmap_module._header_line_value(linear)) == lazy.groups()


def _distinct_pairs(size: int) -> tuple[str, list[str]]:
    values = [f"v{index:09d}" for index in range(size // 14)]
    return "&".join(f"k{index}={value}" for index, value in enumerate(values)), values


@pytest.mark.parametrize("kilobytes", [256, 512])
def test_dropped_leaf_harvest_is_linear_on_distinct_pairs(kilobytes: int) -> None:
    # Mythos 5.2 R5: each whole pair value was checked against the list of values found so
    # far: 4.5 s on a 512 KB leaf of distinct pairs, four times as long per doubling.
    leaf, values = _distinct_pairs(kilobytes << 10)
    assert len(leaf) >= kilobytes << 10
    har = r4_har("headers", [leaf], "x")
    started = time.perf_counter()
    found = sqlmap_module._dropped_leaf_secrets([leaf], whole=False)
    masking = sqlmap_module._masking_secrets(har, "", CONTEXT)
    assert time.perf_counter() - started < 1.0
    # Paired: every value harvested once, in order (the cut and the whole reading agree).
    assert found == values
    assert set(values) <= set(masking)


def test_pair_values_are_added_once_in_order() -> None:
    harvest = sqlmap_module._dropped_leaf_secrets
    assert harvest(["k1=value-0001&k2=value-0002"], whole=False) == ["value-0001", "value-0002"]
    # The whole value is added after the cut one only where it differs.
    assert harvest(["sid=abcd1234,efgh5678"], whole=False) == [
        "abcd1234", "abcd1234,efgh5678", "sid=abcd1234,efgh5678",
    ]


@pytest.mark.parametrize("depth", [200, 900])
@pytest.mark.parametrize("with_dict", [False, True])
def test_nested_keyed_pairs_harvest_is_linear_in_depth(depth: int, with_dict: bool) -> None:
    # Mythos Iter6 R2 P1-R2-1: pushing a nested container twice per level in _list_frames
    # was O(2^depth) (6.2 s at depth 20). Nested containers must be walked once in O(depth).
    token = "deep-nested-secret-token-99"
    node: object = token
    for _ in range(depth):
        node = {"k": ["a", node]} if with_dict else ["a", node]
    payload: object = node if with_dict else {"k": node}
    started = time.perf_counter()
    found = sqlmap_module._dropped_leaf_secrets(payload, whole=True)
    elapsed = time.perf_counter() - started
    assert elapsed < 0.5, f"depth={depth} with_dict={with_dict} took {elapsed:.3f}s"
    assert token in found


# Mythos 5.2 R5: a two-item list under a key was read as a `[name, value]` pair, so its first
# item, the credential, was skipped as a name. (field, value, the echoed credential).
R5_KEYED_LIST_CASES = {
    "params_password": ("params", {"password": ["secret", "x"]}, "secret"),
    "cookies_sid": ("cookies", {"sid": ["password", "x"]}, "password"),
    "headers_authorization": ("headers", {"Authorization": [f"Custom {R5_TOKEN}", "x"]}, R5_TOKEN),
}


@pytest.mark.parametrize("name", list(R5_KEYED_LIST_CASES))
def test_keyed_two_item_list_is_read_as_values(name: str) -> None:
    key, value, credential = R5_KEYED_LIST_CASES[name]
    masking, sanitized, records = _sanitized_echo(r4_har(key, value, credential))
    assert credential in masking
    assert credential not in json.dumps(sanitized) and credential not in json.dumps(records)
    echo = sanitized["log"]["entries"][1]["response"]
    assert echo["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    assert echo["headers"] == [_header("X-Echo", sqlmap_module._MASK)]
    # The header name and the scheme stay readable: never harvested.
    assert not {"Authorization", "Custom", "Custom "} & set(masking)


def test_two_item_list_is_a_pair_only_where_no_key_is_in_force() -> None:
    harvest = sqlmap_module._dropped_leaf_secrets
    # Under a key every item is a value under it...
    assert harvest({"password": ["secret", "x"]}, whole=True) == ["secret"]
    assert harvest({"sid": ["password", "x"]}, whole=True) == ["password"]
    assert R5_TOKEN in harvest({"Authorization": [f"Custom {R5_TOKEN}", "x"]}, whole=True)
    assert R5_TOKEN in harvest(
        [{"name": "Authorization", "value": [f"Custom {R5_TOKEN}", "x"]}], whole=False
    )
    # ...while without one a pair still names its value: the name is never harvested.
    assert harvest([["password", "x"]], whole=False) == []
    assert harvest([["sid", "password"]], whole=False) == ["password"]
    assert R5_TOKEN in harvest([["Authorization", f"Custom {R5_TOKEN}"]], whole=False)


# Mythos Iter6 R1 P1-2: under a key that names no field (a container's: "jar", "0", a field
# object named "h"), a `[name, value]` pair was read as two values under that key, so the
# header name was harvested and the bare credential after the scheme never split from it.
# (field, value): each carries `Authorization: Custom <T>`.
KEYED_PAIR_CASES = {
    "headers_jar": ("headers", {"jar": [["Authorization", f"Custom {R5_TOKEN}"]]}),
    "headers_index": ("headers", {"0": ["Authorization", f"Custom {R5_TOKEN}"]}),
    "headers_field_object": (
        "headers", [{"name": "h", "value": ["Authorization", f"Custom {R5_TOKEN}"]}],
    ),
}


def test_keyed_pair_is_read_as_a_pair_and_as_values() -> None:
    harvest = sqlmap_module._dropped_leaf_secrets
    for _, value in KEYED_PAIR_CASES.values():
        found = harvest(value, whole=isinstance(value, dict))
        assert R5_TOKEN in found
        assert "Authorization" not in found
    # Paired: under a key that is a field name, the first item stays a value even where it
    # is a field-name word, so the R5 keyed lists keep harvesting it...
    assert harvest({"PHPSESSID": ["password", "x"]}, whole=True) == ["password"]
    assert harvest({"Cookie": ["secret", "x"]}, whole=True)[0] == "secret"
    # ...while under a container's key a field-name word is a name, never harvested.
    assert harvest({"jar": ["password", "x"]}, whole=True) == []
    cookie = harvest({"jar": [["Cookie", "sid=abcd1234"]]}, whole=True)
    assert "abcd1234" in cookie and "Cookie" not in cookie
    # A first item that is no field-name word is a value under any key.
    assert harvest({"jar": ["abcd1234efgh", "x"]}, whole=True) == ["abcd1234efgh"]


@pytest.mark.parametrize("name", list(KEYED_PAIR_CASES))
def test_keyed_pair_echo_masks_the_credential_not_the_header_name(name: str) -> None:
    key, value = KEYED_PAIR_CASES[name]
    masking, sanitized, records = _sanitized_echo(r4_har(key, value, R5_TOKEN))
    assert R5_TOKEN in masking
    assert R5_TOKEN not in json.dumps(sanitized) and R5_TOKEN not in json.dumps(records)
    echo = sanitized["log"]["entries"][1]["response"]
    assert echo["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    assert echo["headers"] == [_header("X-Echo", sqlmap_module._MASK)]
    # The header name and the scheme stay readable: never harvested.
    assert not {"Authorization", "Custom", "Custom "} & set(masking)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(KEYED_PAIR_CASES))
def test_run_scan_masks_the_echo_of_a_keyed_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    key, value = KEYED_PAIR_CASES[name]
    masking, registered, result = masking_run(
        tmp_path, monkeypatch, name, r4_har(key, value, R5_TOKEN)
    )
    assert registered == [] and result.raw_secrets is None
    assert R5_TOKEN in masking and "Authorization" not in masking
    text = (tmp_path / name / "out" / "traffic.har").read_text()
    assert R5_TOKEN not in text and R5_TOKEN not in _written(tmp_path, name)
    saved = _strict_json(text)["log"]["entries"]  # type: ignore[index]
    assert saved[1]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert len(records) == 2 and R5_TOKEN not in json.dumps(records)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(R5_KEYED_LIST_CASES))
def test_run_scan_masks_the_echo_of_a_keyed_two_item_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    key, value, credential = R5_KEYED_LIST_CASES[name]
    masking, registered, result = masking_run(
        tmp_path, monkeypatch, name, r4_har(key, value, credential)
    )
    assert registered == [] and result.raw_secrets is None
    assert credential in masking
    text = (tmp_path / name / "out" / "traffic.har").read_text()
    assert credential not in text
    if credential != "password":
        # The run's own request names a `password` form field (ARGUMENTS): only the HAR is
        # free of that word.
        assert credential not in _written(tmp_path, name)
    saved = _strict_json(text)["log"]["entries"]  # type: ignore[index]
    assert saved[1]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert len(records) == 2 and credential not in json.dumps(records)


# Mythos 5.2 R5: a member beside the body of `postData` or `response.content` attested and
# was written to traffic.har as it was, never harvested. (section, the body, the closed body
# the paired case attests with). A body that is not an object and a `truncated` flag that is
# not a boolean are never read either.
R5_BODY_CASES = {
    "postData_sid": (
        "postData", {"mimeType": FORM, "text": "a=1", "sid": R5_TOKEN},
        {"mimeType": FORM, "text": "a=1"},
    ),
    "content_sid3": (
        "content", {"text": "ok", "sid3": R5_TOKEN}, {"text": "ok"},
    ),
    "postData_truncated_text": (
        "postData", {"mimeType": FORM, "text": "a=1", "truncated": R5_TOKEN},
        {"mimeType": FORM, "text": "a=1", "truncated": False},
    ),
    "content_encoding_text": (
        "content", {"text": "ok", "encoding": R5_TOKEN}, {"text": "ok", "encoding": ""},
    ),
    "content_string": ("content", f"sid={R5_TOKEN}", {"text": "ok"}),
    # Mythos Iter6 R1 P2-1: a HAR 1.2 metadata member holding a value of another type
    # (`_typed_body_member`), each paired with the same member well typed.
    "content_compression_object": (
        "content", {"text": "ok", "compression": {"sid": R5_TOKEN}},
        {"text": "ok", "compression": 0},
    ),
    "content_comment_list": (
        "content", {"text": "ok", "comment": [f"password={R5_TOKEN}"]},
        {"text": "ok", "comment": ""},
    ),
    "content_mimetype_list": (
        "content", {"text": "ok", "mimeType": [R5_TOKEN]}, {"text": "ok", "mimeType": "text/html"},
    ),
    "content_size_text": (
        "content", {"text": "ok", "size": R5_TOKEN}, {"text": "ok", "size": 2},
    ),
    "postData_comment_object": (
        "postData", {"mimeType": FORM, "text": "a=1", "comment": {"sid": R5_TOKEN}},
        {"mimeType": FORM, "text": "a=1", "comment": ""},
    ),
    "postData_mimetype_object": (
        "postData", {"text": "a=1", "mimeType": {"Authorization": f"Bearer {R5_TOKEN}"}},
        {"text": "a=1", "mimeType": FORM},
    ),
}


def r5_body_har(section: str, body: object) -> dict:
    """Entry 0 carries `body` as its request `postData` or its response `content`; entry 1
    is well formed and echoes the token in a header and its body."""
    bad = _entry("POST", "http://127.0.0.1:9/login", post={"mimeType": FORM, "text": "a=1"})
    if section == "postData":
        bad["request"]["postData"] = body
    else:
        bad["response"]["content"] = body
    good = _entry("GET", "http://127.0.0.1:9/good?view=1",
                  response_headers=[_header("X-Echo", R5_TOKEN)],
                  content={"text": f"seen {R5_TOKEN} here", "size": 10 + len(R5_TOKEN)})
    return {"log": {"entries": [json.loads(json.dumps(bad)), good]}}


def _saved_body(entry: dict, section: str) -> object:
    if section == "postData":
        return entry["request"].get("postData")
    return entry["response"]["content"]


@pytest.mark.parametrize("name", list(R5_BODY_CASES))
def test_unclosed_body_is_unattested_harvested_and_dropped(name: str) -> None:
    section, body, closed = R5_BODY_CASES[name]
    har = r5_body_har(section, body)
    assert _attest_raw_har(json.loads(json.dumps(har)), CONTEXT, 0, False) is None
    # Paired: the same HAR with the closed body attests.
    assert _attest_raw_har(r5_body_har(section, closed), CONTEXT, 0, False) is not None
    masking, sanitized, records = _sanitized_echo(har)
    assert R5_TOKEN in masking
    assert R5_TOKEN not in json.dumps(sanitized) and R5_TOKEN not in json.dumps(records)
    entries = sanitized["log"]["entries"]
    saved = _saved_body(entries[0], section)
    assert isinstance(saved, dict)
    allowed = (
        sqlmap_module._HAR_POSTDATA_KEYS if section == "postData"
        else sqlmap_module._HAR_CONTENT_KEYS
    ) | {"encoding", "truncated"}
    assert set(saved) <= allowed
    assert sqlmap_module._extra_body_members(saved, section) == {}
    # Fail closed: the entry's response is withheld; the echo elsewhere masked, not withheld.
    assert entries[0]["response"]["content"]["text"] == sqlmap_module._MASK
    assert entries[0]["response"]["content"]["truncated"] is True
    echo = entries[1]["response"]
    assert echo["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    assert echo["headers"] == [_header("X-Echo", sqlmap_module._MASK)]
    assert records[1]["response"]["body"]["truncated"] is False


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(R5_BODY_CASES))
def test_run_scan_drops_an_unclosed_body_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    section, body, _ = R5_BODY_CASES[name]
    masking, registered, result = masking_run(
        tmp_path, monkeypatch, name, r5_body_har(section, body)
    )
    assert registered == [] and result.raw_secrets is None
    assert R5_TOKEN in masking
    text = (tmp_path / name / "out" / "traffic.har").read_text()
    assert R5_TOKEN not in text and R5_TOKEN not in _written(tmp_path, name)
    saved = _strict_json(text)["log"]["entries"]  # type: ignore[index]
    assert sqlmap_module._extra_body_members(_saved_body(saved[0], section), section) == {}
    for extra in ("sid", "sid3"):
        assert extra not in (_saved_body(saved[0], section) or {})
    assert saved[1]["response"]["content"]["text"] == f"seen {sqlmap_module._MASK} here"
    records = _har_records(result.har, CONTEXT, result.techniques)
    assert len(records) == 2 and R5_TOKEN not in json.dumps(records)


def test_body_schema_accepts_what_sqlmap_writes() -> None:
    # sqlmap 1.10 (lib/utils/har.py) writes these shapes: a UTF-8 body as text, any other as
    # base64 with `encoding` (on `postData` too, outside HAR 1.2). The sanitizer's own
    # withheld body (`truncated`) is closed as well.
    extra = sqlmap_module._extra_body_members
    assert extra({"mimeType": FORM, "text": "a=1"}, "postData") == {}
    assert extra({"mimeType": None, "encoding": "base64", "text": _b64(b"\xff")}, "postData") == {}
    assert extra({"mimeType": "text/html", "size": 2, "text": "ok"}, "content") == {}
    base64_content = {"mimeType": None, "size": 1, "encoding": "base64", "text": "/w=="}
    assert extra(base64_content, "content") == {}
    assert extra({"text": sqlmap_module._MASK, "truncated": True}, "content") == {}
    assert extra({"params": [], "comment": "", "truncated": False}, "postData") == {}
    assert extra({"compression": 0, "comment": ""}, "content") == {}
    # Paired: anything else is an extra member, a flag that is not a boolean included.
    assert extra({"text": "a", "sid": "x"}, "postData") == {"sid": "x"}
    assert extra({"text": "a", "size": 1}, "postData") == {"size": 1}
    assert extra({"text": "a", "params": []}, "content") == {"params": []}
    unread = {"truncated": 1, "encoding": "gzip"}
    assert extra(unread, "content") == unread
    assert extra({"truncated": "true"}, "postData") == {"truncated": "true"}
    assert extra("sid=x", "content") == {}


def test_body_metadata_members_are_typed() -> None:
    # Mythos Iter6 R1 P2-1: `mimeType` and `comment` are text, `size` and `compression` an
    # integer (never a boolean), each or null; any other value is an extra member.
    extra = sqlmap_module._extra_body_members
    nulls = {"mimeType": None, "comment": None, "size": None, "compression": None}
    assert extra(nulls, "content") == {}
    assert extra({"mimeType": None, "comment": None}, "postData") == {}
    assert extra({"size": -1, "compression": 12, "mimeType": "", "comment": "c"}, "content") == {}
    # Paired: the same members holding another type.
    wrong = {"size": True, "compression": 1.5, "mimeType": ["x"], "comment": {"sid": "x"}}
    assert extra(wrong, "content") == wrong
    assert extra({"size": "2", "compression": False}, "content") == {
        "size": "2", "compression": False,
    }
    assert extra({"text": "a", "mimeType": 1, "comment": ["c"]}, "postData") == {
        "mimeType": 1, "comment": ["c"],
    }
    # A body's `comment` is no field metadata: harvested from its extra members, while a
    # dropped field object's `comment` is still the target's own.
    members = sqlmap_module._members_field({"comment": {"sid": R5_TOKEN}})
    assert R5_TOKEN in sqlmap_module._dropped_field_secrets(members)
    field = sqlmap_module._DroppedField(items=[{"comment": {"sid": R5_TOKEN}}], whole=False)
    assert sqlmap_module._dropped_field_secrets(field) == []
