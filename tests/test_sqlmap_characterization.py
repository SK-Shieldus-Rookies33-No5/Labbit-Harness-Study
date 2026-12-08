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

Offline: `_run_scan` runs a fake scanner script that replays a fixed HAR; no network beyond
the wrapper's own loopback gateway, which the fake never contacts.
"""

from __future__ import annotations

import base64
import json
import sys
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
    # item is skipped; the dict items beside it are still harvested.
    assert _artifact_secrets(non_dict_header_har(), "") == [
        "Bearer dict-header-5678", "dict-header-5678", "dict-cookie-5678",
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


def _fake_scanner(directory: Path, har: dict | str) -> Path:
    """`har` is a HAR object, or the HAR's JSON text as written (a number past the float
    range, `1e400`, has no other spelling)."""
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
