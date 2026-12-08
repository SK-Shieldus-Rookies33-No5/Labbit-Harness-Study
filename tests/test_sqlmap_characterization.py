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
    _lenient_utf8_base64,
    _request_body_text,
    _run_scan,
    _sensitive_values,
    _utf8_base64,
    _whole_text,
)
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


def test_artifact_secrets_raise_on_a_non_dict_header() -> None:
    # Pinned as observed: a structurally malformed header list is not tolerated here, and
    # `_run_scan` does not guard this call, so such a HAR fails the scan.
    har = {"log": {"entries": [{"request": {"headers": ["Authorization: x"]}}]}}
    with pytest.raises(AttributeError):
        _artifact_secrets(har, "")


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


def _fake_scanner(directory: Path, har: dict) -> Path:
    (directory / "fixture.har.json").write_text(json.dumps(har))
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


def masking_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str):
    """Run `_run_scan` over a fixed HAR; return (masking list, on_raw_secrets calls, result).

    The result is the AttributeError `_run_scan` raised when it fails after the masking list
    was built."""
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
    try:
        result: object = _run_scan(
            ARGUMENTS, CONTEXT, executable=_fake_scanner(work, HARS[name]()),
            directory=work / "out", request_limit=10, scan_timeout_s=30,
            on_raw_secrets=registered.append,
        )
    except AttributeError as error:  # see CRASHES_AFTER_MASKING
        result = error
    assert len(seen) == 1
    return seen[0], registered, result


# Pinned as observed at 371e601: a HAR whose entry list holds a non-dict entry builds its
# masking list (the harvest tolerates it) and then fails in `_canonicalize_har`, before any
# HAR, traffic or report artifact is written. Not a refactor target; recorded for follow-up.
CRASHES_AFTER_MASKING = {"unattested"}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")
@pytest.mark.parametrize("name", list(HARS))
def test_run_scan_masking_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    masking, registered, result = masking_run(tmp_path, monkeypatch, name)
    assert masking == EXPECTED_MASKING[name]
    expected = EXPECTED_ATTEST[name]
    assert registered == ([tuple(expected)] if expected is not None else [])
    if name in CRASHES_AFTER_MASKING:
        assert isinstance(result, AttributeError)
        return
    assert isinstance(result, sqlmap_module._ScanResult)
    assert result.raw_secrets == (tuple(expected) if expected is not None else None)
    # Every masked value is gone from every artifact the scan wrote.
    written = "".join(p.read_text() for p in (tmp_path / name / "out").iterdir())
    for value in masking:
        assert value not in written, value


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
