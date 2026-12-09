"""Line framing of credential headers in raw traffic and malformed HAR text (Iteration 15, 15C).

Iter14 14B stewardship finding #3: `har_sanitize` still read header lines with its own
`(?im)^...$` patterns after `base_harness.types` became the owner of that reading. In
multiline mode `^` starts a line after LF only and `.` takes a CR, so the copy here differed
from the shared one on every text that is not plain LF or CRLF.

* line ends. CRLF, LF and a CR with no LF after it each end a header line, and masking writes
  them back as they were. If this breaks, `traffic.txt` of a CR-framed capture keeps its
  Cookie and Authorization values in the clear, or loses the framing that was on the wire.
* empty values. A credential header with no value and a bare `Bearer` end at their own line:
  the next line is neither harvested nor masked. If this breaks, a public header name or word
  after the line is masked everywhere in the scan's artifacts.
* folds. An obs-fold continuation line (a line end followed by a space or tab) belongs to the
  field: it is harvested with it and masked with it, up to a blank or unindented line, and
  each of its lines keeps its line end and indentation. A cookie value that starts on a
  continuation line, or after a name folded before its `=`, is harvested too. If this breaks,
  the second line of a folded Cookie is written to the artifacts, a folded Set-Cookie value
  echoed in a body is published, or `traffic.txt` loses the lines the wire had.
* cost. Time linear in the text and memory that does not grow with the number of lines: 4 MiB
  of folds, and a Digest credential of 4 MiB of auth-params, are read and masked under
  RLIMIT_AS 128 MiB. If this breaks, one hostile response
  stops the scan from writing any artifact.
* one reading. The Set-Cookie pattern is a copy of the one in `base_harness.redaction`
  (neither module may import the other's private names); the copy is compared here.

Owner: `src/base_harness/tools/har_sanitize.py`. Expected values come from the framing rules
written in `base_harness.types` (lines, folds, auth schemes) and RFC 9112 5.2.
"""

from __future__ import annotations

import copy
import os
import random
import re
import subprocess
import sys
import textwrap
import time
import tracemalloc

import pytest

from base_harness import redaction
from base_harness.tools import har_sanitize

MASK = har_sanitize._MASK
TOKEN = "tok-9f8e7d6c5b4a"
OTHER = "oth-1a2b3c4d5e6f"
KIB = 1024
FIXED = ["Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key"]
EOLS = pytest.mark.parametrize("eol", ["\r\n", "\n", "\r"], ids=["crlf", "lf", "cr"])


def _value(name: str) -> str:
    return {"Cookie": f"sid={TOKEN}", "X-Api-Key": TOKEN}.get(name, f"Bearer {TOKEN}")


def _harvest_and_mask(traffic: str) -> tuple[list[str], str]:
    secrets = har_sanitize._artifact_secrets(None, traffic)
    return secrets, har_sanitize._redact_traffic(traffic, secrets)


# --- every line end ends a header line and is written back -------------------------------------


@EOLS
@pytest.mark.parametrize("name", FIXED)
def test_credential_header_is_masked_and_every_line_end_kept(name: str, eol: str) -> None:
    # Before: in CR-only traffic `^` matched at the start of the text alone, so a credential
    # header on any later line was neither harvested nor masked.
    traffic = (
        f"GET /x HTTP/1.1{eol}Host: 127.0.0.1:9{eol}{name}: {_value(name)}{eol}Accept: */*{eol}"
        f"{eol}HTTP/1.1 200 OK{eol}Set-Cookie: srv={OTHER}; Path=/{eol}Content-Length: 2{eol}"
        f"{eol}ok"
    )
    expected = (
        f"GET /x HTTP/1.1{eol}Host: 127.0.0.1:9{eol}{name}: {MASK}{eol}Accept: */*{eol}"
        f"{eol}HTTP/1.1 200 OK{eol}Set-Cookie: srv={MASK}; Path=/{eol}Content-Length: 2{eol}"
        f"{eol}ok"
    )
    secrets, redacted = _harvest_and_mask(traffic)
    assert TOKEN in secrets and OTHER in secrets
    assert redacted == expected
    # The line patterns alone give the same bytes: the harvest is not what kept the framing.
    assert har_sanitize._redact_traffic(traffic, []) == expected


@pytest.mark.parametrize(("traffic", "expected"), [
    # A CR with no LF after it is a line end: the value stops there and the CR stays.
    (
        f"Authorization: Bearer {TOKEN}\rX-Public: keepme\r\nHost: x\r\n",
        f"Authorization: {MASK}\rX-Public: keepme\r\nHost: x\r\n",
    ),
    (f"Authorization: {TOKEN}\r\r\nHost: x\r\n", f"Authorization: {MASK}\r\r\nHost: x\r\n"),
    # Truncated traffic: a line cut after its CR, and one with no line end.
    (f"Cookie: sid={TOKEN}\r", f"Cookie: {MASK}\r"),
    (f"Cookie: sid={TOKEN}", f"Cookie: {MASK}"),
    # Mixed line ends in one text are each written back.
    (
        f"Cookie: sid={TOKEN}\nX-Api-Key: {OTHER}\rAuthorization: Bearer {TOKEN}\r\nHost: x",
        f"Cookie: {MASK}\nX-Api-Key: {MASK}\rAuthorization: {MASK}\r\nHost: x",
    ),
], ids=["bare-cr", "cr-cr-lf", "cut-after-cr", "no-line-end", "mixed"])
def test_cr_is_a_line_end_and_is_never_taken_with_the_value(traffic: str, expected: str) -> None:
    secrets, redacted = _harvest_and_mask(traffic)
    assert redacted == expected
    assert har_sanitize._redact_traffic(traffic, []) == expected
    assert not [secret for secret in secrets if "\r" in secret or "\n" in secret]
    assert "keepme" not in "".join(secrets)


# --- an empty credential header and a bare scheme end at their own line ------------------------


@EOLS
@pytest.mark.parametrize("pad", ["", " ", "\t", " \t "], ids=["none", "space", "tab", "mixed"])
@pytest.mark.parametrize("name", [*FIXED, "Set-Cookie"])
def test_empty_credential_header_leaves_the_next_line(name: str, pad: str, eol: str) -> None:
    after = f"X-Public: keepme=public-{TOKEN}{eol}{eol}body keepme=public-{TOKEN}"
    traffic = f"{name}:{pad}{eol}{after}"
    secrets, redacted = _harvest_and_mask(traffic)
    assert secrets == []
    # Nothing to mask: the text is as it was, the blanks after the colon included.
    assert redacted == traffic


@EOLS
@pytest.mark.parametrize("name", ["Authorization", "Proxy-Authorization"])
@pytest.mark.parametrize("scheme", ["Bearer", "Basic", "Bearer \t"], ids=["bearer", "basic", "pad"])
def test_bare_scheme_does_not_take_the_next_line_for_its_credential(
    name: str, scheme: str, eol: str,
) -> None:
    after = f"PublicWord-{TOKEN}: keepme{eol}{eol}body"
    traffic = f"{name}: {scheme}{eol}{after}"
    secrets, redacted = _harvest_and_mask(traffic)
    assert secrets == [scheme.strip()]  # the header value, as a HAR header of one word gives
    assert redacted == f"{name}: {MASK}{eol}{after}"


@pytest.mark.parametrize("line_end", ["\n", "\r\n", "\r"], ids=["lf", "crlf", "cr"])
def test_bearer_at_a_line_end_of_malformed_text_does_not_harvest_the_next_line(
    line_end: str,
) -> None:
    # Before: `bearers+` ran over the line end and harvested the first word of the next
    # line, which was then masked wherever it stood in the artifacts.
    assert "PublicWord" not in har_sanitize._malformed_section_secrets(
        ["note ends in bearer", "PublicWord follows"]
    )
    found = har_sanitize._malformed_section_secrets(
        [{"name": "X-Note", "value": f"quoted bearer{line_end}PublicWord follows"}]
    )
    assert "PublicWord" not in found
    # The paired case: a token on the scheme's own line is still harvested.
    assert TOKEN in har_sanitize._malformed_section_secrets(
        ["note", f"quoted Bearer \t{TOKEN} here", "PublicWord follows"]
    )


# --- obs-fold continuation lines belong to the field -------------------------------------------

FOLDS = pytest.mark.parametrize("indent", [" ", "\t", " \t  "], ids=["space", "tab", "mixed"])


@EOLS
@FOLDS
@pytest.mark.parametrize(("field", "masked", "harvested"), [
    (
        f"Cookie: session={TOKEN};{{fold}}theme={OTHER}",
        f"Cookie: {MASK}{{fold}}{MASK}",
        [TOKEN, OTHER],
    ),
    (f"Authorization: Bearer{{fold}}{TOKEN}", f"Authorization: {MASK}{{fold}}{MASK}", [TOKEN]),
    (f"Proxy-Authorization:{{fold}}Basic {TOKEN}", f"Proxy-Authorization:{{fold}}{MASK}", [TOKEN]),
    (f"X-Api-Key:{{fold}}{{fold}}{TOKEN}", f"X-Api-Key:{{fold}}{{fold}}{MASK}", [TOKEN]),
    (
        f"Set-Cookie: theme{{fold}}={TOKEN}; Secure",
        f"Set-Cookie: theme{{fold}}={MASK}; Secure",
        [TOKEN],
    ),
    (
        f"Set-Cookie: sid={TOKEN}; Path=/{{fold}}{OTHER}",
        f"Set-Cookie: sid={MASK}; Path=/{{fold}}{MASK}",
        [TOKEN],
    ),
], ids=["cookie", "bearer", "value-on-fold", "indent-only-fold", "set-cookie-name", "set-cookie"])
def test_folded_credential_is_harvested_and_masked_with_its_field(
    field: str, masked: str, harvested: list[str], indent: str, eol: str,
) -> None:
    fold = eol + indent
    after = f"{eol}X-Public: keepme{eol}{eol} indented body{eol}"
    traffic = f"GET /x HTTP/1.1{eol}{field.format(fold=fold)}{after}"
    expected = f"GET /x HTTP/1.1{eol}{masked.format(fold=fold)}{after}"
    assert har_sanitize._redact_traffic(traffic, []) == expected
    secrets, redacted = _harvest_and_mask(traffic)
    assert redacted == expected
    assert set(harvested) <= set(secrets)
    assert not [secret for secret in secrets if "keepme" in secret or "indented" in secret]


@EOLS
@pytest.mark.parametrize("name", [*FIXED, "Set-Cookie"])
@pytest.mark.parametrize("between", ["", "X-Public: next"], ids=["blank-line", "unindented"])
def test_fold_ends_at_a_blank_or_unindented_line(name: str, between: str, eol: str) -> None:
    value = f"srv={TOKEN}" if name == "Set-Cookie" else _value(name)
    masked = f"srv={MASK}" if name == "Set-Cookie" else MASK
    after = f"{eol}{between}{eol} indented keepme-{OTHER}{eol}"
    traffic = f"{name}: {value}{after}"
    secrets, redacted = _harvest_and_mask(traffic)
    assert redacted == f"{name}: {masked}{after}"
    assert OTHER not in "".join(secrets)


def test_folded_authorization_digest_is_read_as_one_credential() -> None:
    response = "deadbeef0123456789abcdef01234567"
    traffic = (
        'Authorization: Digest username="alice", realm="r",\r\n'
        f'\tnonce="n0nce", uri="/x",\r\n response="{response}"\r\nHost: x\r\n'
    )
    secrets, redacted = _harvest_and_mask(traffic)
    assert response in secrets
    # Each line of the field is masked on its own line, its indentation kept.
    assert redacted == f"Authorization: {MASK}\r\n\t{MASK}\r\n {MASK}\r\nHost: x\r\n"


# Cookie values that start on a continuation line, or whose name is folded before the `=`,
# with the token echoed in the response body. Before (R2 High): the three Set-Cookie fields
# with the value after a fold harvested nothing and the body kept the token.
FOLDED_COOKIE_VALUES = {
    "cookie-value-on-fold": "Cookie:{fold}sid={token}",
    "cookie-after-eq": "Cookie: sid={fold}{token}",
    "cookie-before-eq": "Cookie: sid{fold}={token}",
    "set-cookie-value-on-fold": "Set-Cookie:{fold}sid={token}; Path=/",
    "set-cookie-after-eq": "Set-Cookie: sid={fold}{token}",
    "set-cookie-after-eq-attrs": "Set-Cookie: sid={fold}{token}; Path=/; HttpOnly",
    "set-cookie-before-and-after-eq": "Set-Cookie: sid{fold}={fold}{token}; Secure",
    "set-cookie-quoted": 'Set-Cookie: sid={fold}"{token}"; Path=/',
}


@EOLS
@FOLDS
@pytest.mark.parametrize("field", list(FOLDED_COOKIE_VALUES))
def test_folded_cookie_value_is_harvested_and_its_echo_masked(
    field: str, indent: str, eol: str,
) -> None:
    fold = eol + indent
    header = FOLDED_COOKIE_VALUES[field].format(fold=fold, token=TOKEN)
    traffic = f"HTTP/1.1 200 OK{eol}{header}{eol}X-Public: keepme{eol}{eol}echo:{TOKEN}:end"
    secrets, redacted = _harvest_and_mask(traffic)
    assert TOKEN in secrets
    assert TOKEN not in redacted
    assert redacted.endswith(f"{eol}X-Public: keepme{eol}{eol}echo:{MASK}:end")
    # Every line end is written back: the masked text has the lines the traffic had.
    assert redacted.splitlines(keepends=True)[-1] == f"echo:{MASK}:end"
    assert len(redacted.splitlines()) == len(traffic.splitlines())
    assert [line[:1] for line in redacted.splitlines()] == [
        line[:1] for line in traffic.splitlines()
    ]


@EOLS
def test_short_continuation_text_of_set_cookie_is_not_harvested(eol: str) -> None:
    # The paired case: the unfolded value is read from _MIN_CREDENTIAL_PART characters, as a
    # Cookie value, so a short public word on a continuation line is never masked elsewhere.
    traffic = f"Set-Cookie: a={eol} x{eol}X-Public: keepme{eol}{eol}x marks the spot"
    secrets, redacted = _harvest_and_mask(traffic)
    assert "x" not in secrets
    assert redacted == (
        f"Set-Cookie: a={MASK}{eol} {MASK}{eol}X-Public: keepme{eol}{eol}x marks the spot"
    )


@EOLS
@pytest.mark.parametrize("name", FIXED)
def test_every_continuation_line_of_a_masked_field_keeps_its_line_end(name: str, eol: str) -> None:
    # Before (R2 Medium): the field was one mask and the continuation lines were dropped.
    traffic = (
        f"GET /x HTTP/1.1{eol}{name}: {_value(name)}{eol} a={OTHER};{eol}{eol}\t \tb=c{eol}"
        f"X-Public: keepme{eol}{eol}body"
    )
    expected = (
        f"GET /x HTTP/1.1{eol}{name}: {MASK}{eol} {MASK}{eol}{eol}\t \tb=c{eol}"
        f"X-Public: keepme{eol}{eol}body"
    )
    # A blank line ends the field: the indented line after it is body text, left as it is.
    assert har_sanitize._redact_traffic(traffic, []) == expected
    folded = f"{name}: {_value(name)}{eol} a={OTHER};{eol}\t{eol}\t \tb=c{eol}X-Public: keepme"
    assert har_sanitize._redact_traffic(folded, []) == (
        f"{name}: {MASK}{eol} {MASK}{eol}\t{eol}\t \t{MASK}{eol}X-Public: keepme"
    )


# --- a HAR value holding folds is read as the wire field is (15C R3) ---------------------------


def _har(request_headers: list[dict[str, str]], response_headers: list[dict[str, str]],
         body: str, cookies: list[dict[str, str]] | None = None) -> dict[str, object]:
    """One well-formed HAR 1.2 entry: its response is kept, not withheld, by `_sanitize_har`."""
    return {"log": {"version": "1.2", "creator": {"name": "t", "version": "1"}, "entries": [{
        "startedDateTime": "2026-01-01T00:00:00Z", "time": 1,
        "request": {
            "method": "GET", "url": "http://127.0.0.1:9/x", "httpVersion": "HTTP/1.1",
            "headers": request_headers, "cookies": cookies or [], "queryString": [],
            "headersSize": -1, "bodySize": 0,
        },
        "response": {
            "status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
            "headers": response_headers, "cookies": [],
            "content": {"size": len(body), "mimeType": "text/plain", "text": body},
            "redirectURL": "", "headersSize": -1, "bodySize": len(body),
        },
        "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
    }]}}


def _published_body(har: dict[str, object], traffic: str = "") -> tuple[list[str], str]:
    """The response body of the HAR artifact as the scan writes it (`sqlmap`:
    `_redact_json(_sanitize_har(...))` with the secrets of `_artifact_secrets`)."""
    secrets = har_sanitize._artifact_secrets(copy.deepcopy(har), traffic)
    artifact = har_sanitize._redact_json(
        har_sanitize._sanitize_har(copy.deepcopy(har), secrets), secrets,
    )
    return secrets, artifact["log"]["entries"][0]["response"]["content"]["text"]


@EOLS
@pytest.mark.parametrize(("where", "value"), [
    ("set-cookie", "sid={eol} {tok}; Path=/"),
    ("set-cookie", "sid={eol}\t\"{tok}\"; Secure"),
    ("set-cookie", "sid={tok}{eol} ; Path=/"),
    ("cookie", "a=1;{eol} sid={tok}"),
    ("cookie-item", "{eol} {tok}"),
], ids=["set-cookie-value-on-next-line", "set-cookie-quoted", "set-cookie-fold-after",
        "cookie-header", "cookie-item"])
def test_folded_har_cookie_value_alone_masks_its_bare_echo(
    where: str, value: str, eol: str,
) -> None:
    # Before: a HAR alone (no traffic) harvested the Set-Cookie value with its fold
    # ("\r\n <tok>"), and the bare token echoed in the response body was published.
    value = value.format(eol=eol, tok=TOKEN)
    request = [{"name": "Cookie", "value": value}] if where == "cookie" else []
    response = [{"name": "Set-Cookie", "value": value}] if where == "set-cookie" else []
    cookies = [{"name": "sid", "value": value}] if where == "cookie-item" else None
    body = f"echo {TOKEN} keepme a  b"
    secrets, published = _published_body(_har(request, response, body, cookies))
    assert TOKEN in secrets
    assert published == f"echo {MASK} keepme a  b"
    assert not [secret for secret in secrets if secret.isspace()]


def test_unfolded_har_set_cookie_is_harvested_as_before() -> None:
    # The paired case: a HAR value with no fold is the one value it was.
    har = _har([], [{"name": "Set-Cookie", "value": f"sid={TOKEN}; Path=/"}], f"x {TOKEN} keepme")
    secrets, published = _published_body(har)
    assert secrets == [TOKEN]
    assert published == f"x {MASK} keepme"


@EOLS
@pytest.mark.parametrize(("name", "value", "masked"), [
    ("Cookie", f"sid={TOKEN};{{eol}} other={OTHER}", f"{MASK}{{eol}} {MASK}"),
    ("Authorization", f"Bearer{{eol}} {TOKEN}", f"{MASK}{{eol}} {MASK}"),
    ("X-Api-Key", f"{TOKEN}{{eol}}\t{OTHER}", f"{MASK}{{eol}}\t{MASK}"),
    ("Set-Cookie", f"sid={{eol}} {TOKEN}; Path=/", f"sid={MASK}{{eol}} {MASK}"),
], ids=["cookie", "authorization", "api-key", "set-cookie"])
def test_har_value_with_folds_keeps_the_folds_of_the_same_traffic(
    name: str, value: str, masked: str, eol: str,
) -> None:
    # Before: the HAR value, which held the folds of the wire, was masked in traffic.txt as one
    # literal ("Cookie: [masked]"), and the field lost its continuation lines.
    value, masked = value.format(eol=eol), masked.format(eol=eol)
    traffic = f"GET /x HTTP/1.1{eol}{name}: {value}{eol}X-Public: keepme{eol}{eol}body"
    section = "response" if name == "Set-Cookie" else "request"
    har = _har(
        [{"name": name, "value": value}] if section == "request" else [],
        [{"name": name, "value": value}] if section == "response" else [], "ok",
    )
    secrets = har_sanitize._artifact_secrets(copy.deepcopy(har), traffic)
    assert any(eol in secret for secret in secrets)  # the folded HAR value is a secret
    redacted = har_sanitize._redact_traffic(traffic, secrets)
    assert redacted == f"GET /x HTTP/1.1{eol}{name}: {masked}{eol}X-Public: keepme{eol}{eol}body"
    assert TOKEN not in redacted and OTHER not in redacted


@EOLS
def test_both_redactor_paths_keep_the_folds_of_a_folded_secret(eol: str) -> None:
    # The literal pass of traffic, on its own: the same bytes on the sequential path and on the
    # indexed one, a folded secret echoed outside any header field included.
    secret = f"sid={TOKEN};{eol} other={OTHER}"
    text = f"X-Note: pre {secret} post{eol}body {secret}{eol}{TOKEN}"
    expected = f"X-Note: pre {MASK}{eol} {MASK} post{eol}body {MASK}{eol} {MASK}{eol}{MASK}"
    secrets = [secret, TOKEN]
    redactor = har_sanitize._SecretRedactor(secrets, keep_folds=True)
    sentinel = har_sanitize._absent_char(text) or har_sanitize._absent_token(text)
    assert redactor._redact_sequential(text, sentinel) == expected
    assert redactor._redact_indexed(text, 10**9) == expected
    assert redactor._redact_sequential(text, har_sanitize._absent_token(text)) == expected
    # Artifacts other than traffic are masked as before: one mask for the occurrence.
    assert har_sanitize._redact_text(text, secrets) == (
        f"X-Note: pre {MASK} post{eol}body {MASK}{eol}{MASK}"
    )


@EOLS
@pytest.mark.parametrize("pad", [" ", "   ", "\t", " \t "], ids=["space", "spaces", "tab", "mixed"])
def test_blanks_after_the_equals_sign_are_not_a_harvested_secret(pad: str, eol: str) -> None:
    # Before: `sid=   \r\n <tok>` harvested "   ", which masked every run of three spaces in
    # every artifact.
    traffic = (
        f"HTTP/1.1 200 OK{eol}Set-Cookie: sid={pad}{eol} {TOKEN}{eol}"
        f"X-Public: a{pad}b{eol}{eol}hello{pad}world {TOKEN}"
    )
    secrets, redacted = _harvest_and_mask(traffic)
    assert secrets == [TOKEN]
    assert redacted == (
        f"HTTP/1.1 200 OK{eol}Set-Cookie: sid={MASK}{eol} {MASK}{eol}"
        f"X-Public: a{pad}b{eol}{eol}hello{pad}world {MASK}"
    )
    # The same blanks in a HAR value harvest nothing either.
    har = _har([], [{"name": "Set-Cookie", "value": f"sid={pad}"}], f"a{pad}b")
    assert _published_body(har) == ([], f"a{pad}b")


def test_blanks_around_a_set_cookie_value_on_its_line_are_stripped() -> None:
    # The paired case: blanks before a value on its line leave the value, and its bare echo is
    # masked.
    traffic = f"Set-Cookie: sid=  {TOKEN}  ; Path=/\r\n\r\nx {TOKEN} a  b"
    secrets, redacted = _harvest_and_mask(traffic)
    assert TOKEN in secrets
    assert not [secret for secret in secrets if secret.isspace()]
    assert redacted == f"Set-Cookie: sid={MASK}; Path=/\r\n\r\nx {MASK} a  b"


# --- 15C R4: literal line ends, blank secrets, folded scheme -----------------------------------


def _redactor_paths(text: str, secrets: list[str]) -> dict[str, str]:
    """The literal pass of traffic (`keep_folds`) on each path: the sequential one with a
    stand-in character and with a token, and the indexed one."""
    redactor = har_sanitize._SecretRedactor(secrets, keep_folds=True)
    token = har_sanitize._absent_token(text)
    indexed = redactor._redact_indexed(text, 10**9)
    assert indexed is not None
    return {
        "sequential": redactor._redact_sequential(text, har_sanitize._absent_char(text) or token),
        "token": redactor._redact_sequential(text, token),
        "indexed": indexed,
    }


def _masked_by_lines(secret: str) -> str:
    """A secret as the literal pass of traffic masks it, written out from the framing rules:
    each line end (CRLF, LF or CR) and the blanks after it are kept, every other run is one
    mask. Independent of `_mask_lines`."""
    pieces = re.split(r"((?:(?:\r\n|\r|\n)[ \t]*)+)", secret)
    return "".join(piece if index % 2 else (MASK if piece else "")
                   for index, piece in enumerate(pieces))


def _reference_by_lines(text: str, secrets: list[str]) -> str:
    """The contract of `_SecretRedactor` (longest first, each secret cuts the pieces no earlier
    one masked; blanks and line ends alone are no secret) with each cut masked line by line."""
    ordered = sorted(dict.fromkeys(s for s in secrets if s and not s.isspace()),
                     key=len, reverse=True)

    def cut(piece: str, rest: list[str]) -> str:
        if not rest:
            return piece
        return _masked_by_lines(rest[0]).join(cut(part, rest[1:]) for part in piece.split(rest[0]))

    return cut(text, ordered)


@pytest.mark.parametrize("password", [
    "first line\r\nsecond line", "first\nsecond\nthird", "first\rsecond",
    "first\r\n\r\nafter a blank line", "mixed\r\n  indented\nflush\r end",
], ids=["crlf", "lf", "cr", "blank-line", "mixed"])
def test_multiline_password_echo_keeps_its_unindented_line_ends_on_both_paths(
    password: str,
) -> None:
    # Before: only obs-folds (a line end with indentation) were written back, so a multipart
    # password echoed with its own line ends became one mask and traffic.txt lost its lines.
    body = (
        "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n"
        f"{password}\r\n--b--\r\n"
    )
    text = f"POST /login HTTP/1.1\r\n\r\n{body}HTTP/1.1 200 OK\r\n\r\necho: {password}"
    masked = _masked_by_lines(password)
    expected = text.replace(password, masked)
    assert MASK in masked
    assert _redactor_paths(text, [password]) == dict.fromkeys(
        ("sequential", "token", "indexed"), expected,
    )
    assert har_sanitize._redact_traffic(text, [password]) == expected
    # Every line end of the traffic is still there, in order.
    assert re.findall(r"\r\n?|\n", expected) == re.findall(r"\r\n?|\n", text)
    # Artifacts other than traffic are masked as before: one mask for the occurrence.
    assert har_sanitize._redact_text(text, [password]) == text.replace(password, MASK)


@EOLS
@pytest.mark.parametrize("blank", [" ", "\t", "  ", " \t"], ids=["space", "tab", "two", "mixed"])
def test_blank_form_secret_never_masks_kept_indentation_on_either_path(
    blank: str, eol: str,
) -> None:
    # Before: a secret of blanks alone (a form parameter added by the caller, which the harvest
    # never gives) reached the sequential pass and masked the indentation a folded secret's
    # stand-in writes back; the indexed path kept it.
    folded = f"sid={TOKEN};{eol}{blank}other={OTHER}"
    text = f"X-Note: {folded}{eol}body a{blank}b {TOKEN}"
    expected = f"X-Note: {MASK}{eol}{blank}{MASK}{eol}body a{blank}b {MASK}"
    secrets = [folded, blank, TOKEN]
    assert _redactor_paths(text, secrets) == dict.fromkeys(
        ("sequential", "token", "indexed"), expected,
    )
    assert har_sanitize._redact_traffic(text, secrets) == expected
    # Paired: a secret that holds text with its blanks is still masked.
    assert har_sanitize._redact_text(f"a{blank}b x", [f"a{blank}b"]) == f"{MASK} x"


@pytest.mark.parametrize(("text", "secrets", "expected"), [
    ("x\ny", ["x\n", "\ny"], f"{MASK}\ny"),
    ("x\ny", ["\ny", "x\n"], f"x\n{MASK}"),
    ("a\r\nb", ["a\r", "\nb"], f"{MASK}\r\n{MASK}"),
    ("q\n z", ["q\n ", "\n z"], f"{MASK}\n z"),
], ids=["lf-after", "lf-before", "split-crlf", "fold-at-the-end"])
def test_line_end_at_an_end_of_a_masked_secret_is_not_matched_again(
    text: str, secrets: list[str], expected: str,
) -> None:
    # A line end the sequential path writes back at an end of a stand-in, beside the text
    # around it, matched a later secret with that text; the indexed path chooses the first
    # occurrence alone.
    assert _reference_by_lines(text, secrets) == expected
    assert _redactor_paths(text, secrets) == dict.fromkeys(
        ("sequential", "token", "indexed"), expected,
    )


@pytest.mark.parametrize("alphabet", ["x\r\n ", "xy\n\t", "\x00\x01x\n "],
                         ids=["crlf-fold", "lf-tab", "stand-in-characters"])
def test_both_paths_of_the_traffic_pass_agree_with_the_reference_on_random_input(
    alphabet: str,
) -> None:
    rng = random.Random(15)
    for _ in range(1500):
        secrets = [
            "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 6)))
            for _ in range(rng.randint(0, 6))
        ]
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        expected = _reference_by_lines(text, secrets)
        assert _redactor_paths(text, secrets) == dict.fromkeys(
            ("sequential", "token", "indexed"), expected,
        ), (text, secrets)


@EOLS
@pytest.mark.parametrize("scheme", ["Bearer", "Basic", "Digest", "Negotiate"])
def test_folded_har_authorization_does_not_harvest_its_scheme(scheme: str, eol: str) -> None:
    # Before: the first line of `Authorization: Bearer\r\n <tok>` in a HAR alone was read as a
    # value, and the public word "Bearer" was masked in every unrelated text.
    value = f"{scheme}{eol} {TOKEN}"
    body = f"Use {scheme} auth; {scheme} tokens expire. echo {TOKEN} keepme"
    for name in ("Authorization", "Proxy-Authorization"):
        secrets, published = _published_body(_har([{"name": name, "value": value}], [], body))
        assert TOKEN in secrets
        assert scheme not in secrets
        assert published == f"Use {scheme} auth; {scheme} tokens expire. echo {MASK} keepme"
        # The same field on the wire: its scheme stays public, its credential is masked.
        traffic = f"GET /x HTTP/1.1{eol}{name}: {value}{eol}{eol}{body}"
        secrets, redacted = _harvest_and_mask(traffic)
        assert scheme not in secrets
        assert redacted == (
            f"GET /x HTTP/1.1{eol}{name}: {MASK}{eol} {MASK}{eol}{eol}"
            f"Use {scheme} auth; {scheme} tokens expire. echo {MASK} keepme"
        )


def test_unfolded_one_word_authorization_is_still_a_secret() -> None:
    # The paired case: one word on one line may be a bare token, and is harvested as before.
    har = _har([{"name": "Authorization", "value": TOKEN}], [], f"echo {TOKEN} Bearer")
    secrets, published = _published_body(har)
    assert secrets == [TOKEN]
    assert published == f"echo {MASK} Bearer"


# --- cost --------------------------------------------------------------------------------------


def _measured(traffic: str) -> tuple[list[str], str, float, int]:
    tracemalloc.start()
    try:
        started = time.perf_counter()
        secrets, redacted = _harvest_and_mask(traffic)
        elapsed = time.perf_counter() - started
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return secrets, redacted, elapsed, peak


@pytest.mark.parametrize("fill", ["\r", "\r\n", "\n", "\r\n ", "\n\t", "\r "],
                         ids=["cr", "crlf", "lf", "crlf-fold", "lf-fold", "cr-fold"])
@pytest.mark.parametrize("name", [*FIXED, "Set-Cookie"])
def test_512_kib_of_line_ends_or_folds_after_a_header_name_is_read_once(
    name: str, fill: str,
) -> None:
    # A run of line ends (blank lines) ends the field; a run of folds leads to its value.
    run = fill * (512 * KIB // len(fill))
    folded = fill[-1] in " \t"
    value = f"srv={TOKEN}" if name == "Set-Cookie" else _value(name)
    masked = f"srv={MASK}" if name == "Set-Cookie" else MASK
    after = "\r\nX-Public: keepme\r\n\r\nbody"
    traffic = f"{name}:{run}{value}{after}"
    secrets, redacted, elapsed, peak = _measured(traffic)
    if folded:
        assert TOKEN in secrets
        assert redacted == f"{name}:{run}{masked}{after}"
    else:
        assert secrets == []
        assert redacted == traffic
    assert elapsed < 2.0  # under tracemalloc; hundredths of a second measured
    assert peak < 16 * len(traffic), f"{peak / len(traffic):.1f} bytes for each character"


@pytest.mark.parametrize("eol", ["\r\n", "\n", "\r"], ids=["crlf", "lf", "cr"])
@pytest.mark.parametrize("name", [*FIXED, "Set-Cookie"])
def test_128_k_populated_continuation_lines_are_masked_line_by_line_in_bounded_memory(
    name: str, eol: str,
) -> None:
    lines = 128 * KIB
    value = f"srv={TOKEN}" if name == "Set-Cookie" else _value(name)
    masked = (f"srv={MASK}" if name == "Set-Cookie" else MASK) + f"{eol} {MASK}" * lines
    after = f"{eol}X-Public: keepme{eol}{eol}body"
    traffic = f"{name}: {value}{(eol + ' x=1;') * lines}{after}"
    secrets, redacted, elapsed, peak = _measured(traffic)
    assert TOKEN in secrets
    assert redacted == f"{name}: {masked}{after}"
    assert elapsed < 4.0
    assert peak < 16 * len(traffic), f"{peak / len(traffic):.1f} bytes for each character"


@pytest.mark.parametrize("line", [
    "public\r", "Bearer\r", "Cookie\r", "Cookie:\r", "Set-Cookie: a\r", "Set-Cookie:\r\n ",
    "bearer \r\n",
], ids=["cr-lines", "scheme-words", "names", "empty-headers", "no-pair", "name-folds", "bare"])
def test_64_kib_of_public_lines_is_scanned_in_linear_time(line: str) -> None:
    traffic = line * (64 * KIB // len(line))
    started = time.perf_counter()
    found = har_sanitize._header_text_secrets(traffic)
    har_sanitize._malformed_section_secrets([{"name": "X-Note", "value": traffic}])
    redacted = har_sanitize._redact_traffic(traffic, [])
    assert time.perf_counter() - started < 1.0
    assert found == []
    assert redacted == traffic


_LIMITED = textwrap.dedent('''
    import resource, sys, time
    limit = 128 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    from base_harness.tools import har_sanitize
    MASK = har_sanitize._MASK
    head, value, masked, secret, shape = sys.argv[1:6]
    if shape == "folds":  # 4 MiB of indentation-only continuation lines before the value
        run = "\\r\\n " * (4 * 1024 * 1024 // 3)
        traffic = head + run + value
        expected = head + run + masked.replace("MASK", MASK)
    elif shape == "inside":  # the same run between the scheme and its credential: one value,
        # masked on the line of the scheme and on the line of the credential, the run kept
        run = "\\r\\n " * (4 * 1024 * 1024 // 3)
        traffic = head + run + value
        expected = masked.replace("MASK", MASK) + run + MASK
    elif shape == "digest":  # a Digest credential of 4 MiB of auth-params on folded lines
        count = 4 * 1024 * 1024 // 7
        traffic = head + "x=1," + "\\r\\n x=1," * count + "\\r\\n " + value
        expected = masked.replace("MASK", MASK) + ("\\r\\n " + MASK) * (count + 1)
    elif shape == "digest-line":  # the same auth-params on one line
        traffic = head + "x=1, " * (4 * 1024 * 1024 // 5) + value
        expected = masked.replace("MASK", MASK)
    else:  # the value, then 4 MiB of continuation lines that hold text, each masked
        count = 4 * 1024 * 1024 // 7
        traffic = head + value + "\\r\\n x=1;" * count
        expected = head + masked.replace("MASK", MASK) + ("\\r\\n " + MASK) * count
    after = "\\r\\nX-Public: keepme\\r\\n\\r\\nbody"
    started = time.perf_counter()
    secrets = har_sanitize._artifact_secrets(None, traffic + after)
    redacted = har_sanitize._redact_traffic(traffic + after, secrets)
    elapsed = time.perf_counter() - started
    assert secret in secrets, secrets[:4]
    assert redacted == expected + after, (len(redacted), redacted[:60], redacted[-60:])
    print(f"{elapsed:.3f}")
''')


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="RLIMIT_AS is enforced on Linux")
@pytest.mark.parametrize(("head", "value", "masked", "shape"), [
    ("Cookie:", f"sid={TOKEN}", "MASK", "folds"),
    ("Authorization: Bearer", TOKEN, "Authorization: MASK", "inside"),
    ("X-Api-Key: ", TOKEN, "MASK", "folds"),
    ("Set-Cookie: theme", f"={TOKEN}; Secure", "=MASK; Secure", "folds"),
    ("Cookie: ", f"sid={TOKEN};", "MASK", "lines"),
    ("Set-Cookie: ", f"sid={TOKEN}; Secure", "sid=MASK; Secure", "lines"),
    ("Authorization: Digest ", f'response="{TOKEN}"', "Authorization: MASK", "digest"),
    ("Proxy-Authorization: Digest ", f'cnonce="{TOKEN}"', "Proxy-Authorization: MASK",
     "digest-line"),
], ids=[
    "cookie", "bearer", "api-key", "set-cookie-name", "cookie-lines", "set-cookie-lines",
    "digest-folded", "digest-line",
])
def test_4_mib_of_folds_is_harvested_and_masked_under_128_mib_address_space(
    head: str, value: str, masked: str, shape: str,
) -> None:
    # The limit is set in a child process, where it bounds the interpreter and the imports too.
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    done = subprocess.run(
        [sys.executable, "-c", _LIMITED, head, value, masked, TOKEN, shape],
        capture_output=True, text=True, timeout=120, env=env, check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    assert float(done.stdout) < 10.0


# --- the markers of the sequential path ------------------------------------------------------


def test_one_character_stand_in_is_never_a_part_of_a_token_eraser() -> None:
    # The text holds `\x01` and `\ue000`, so the stand-in was `\x00` and the eraser of the
    # multiline secret a token, `\x000\x01`: masking the stand-in inside each eraser published
    # `0\x01` fragments (gpt-6.2-astra Iter15 15C R5 #1). Both markers are tokens now.
    text, secrets = "\x01\ue000a\nb", ["a\nb"]
    expected = f"\x01\ue000{MASK}\n{MASK}"
    redactor = har_sanitize._SecretRedactor(secrets, keep_folds=True)
    assert har_sanitize._absent_char(text) == "\x00"
    sentinel, eraser = redactor._markers(text, "\x00")
    assert sentinel not in eraser and eraser not in sentinel
    assert sentinel not in text and eraser not in text
    assert redactor._redact_sequential(text, "\x00") == expected
    assert redactor._redact_indexed(text, 10**9) == expected
    assert redactor.redact(text) == expected
    assert har_sanitize._redact_traffic(text, secrets) == expected
    assert "\x00" not in expected and "0\x01" not in har_sanitize._redact_traffic(text, secrets)


def test_token_markers_are_found_when_every_one_digit_token_is_held_or_taken() -> None:
    # Nine one-digit tokens, `\ue000` and a line end (29 characters: one-digit width), with the
    # tenth taken by the stand-in: the eraser had no free token and raised ValueError
    # (gpt-6.2-astra Iter15 15C R5 #2). The width is widened instead.
    nine = "".join(f"\x00{digit}\x01" for digit in range(9))
    text, secrets = nine + "\ue000\n", ["\ue000\n"]
    assert har_sanitize._absent_char(text) is None
    assert har_sanitize._absent_token(text) == "\x009\x01"
    assert har_sanitize._absent_token(text, taken="\x009\x01") == "\x0000\x01"
    every = "".join(f"\x00{digit}\x01" for digit in range(10))
    assert har_sanitize._absent_token(every[:27], taken="\x009\x01") == "\x0000\x01"
    expected = f"{nine}{MASK}\n"
    redactor = har_sanitize._SecretRedactor(secrets, keep_folds=True)
    assert redactor._redact_sequential(text, "\x009\x01") == expected
    assert redactor._redact_indexed(text, 10**9) == expected
    assert redactor.redact(text) == expected
    assert har_sanitize._redact_traffic(text, secrets) == expected
    # All ten one-digit tokens with `\ue000` and a line end: the text gives two-digit tokens.
    full = every + "\ue000a\nb"
    assert har_sanitize._redact_traffic(full, ["a\nb"]) == f"{every}\ue000{MASK}\n{MASK}"
    full = every + "\ue000\n"
    assert har_sanitize._absent_token(full) == "\x0000\x01"
    assert redactor._redact_sequential(full, "\x0000\x01") == f"{every}{MASK}\n"
    assert redactor.redact(full) == f"{every}{MASK}\n"


# --- one reading -------------------------------------------------------------------------------


def test_set_cookie_field_pattern_is_the_one_published_text_is_masked_with() -> None:
    # Two copies drifted once (Iter14 14B). Until the Set-Cookie field has a public owner in
    # `base_harness.types`, the copy here must stay the pattern of `base_harness.redaction`.
    assert har_sanitize._SET_COOKIE_FIELD.pattern == redaction._SET_COOKIE_LINE_RE.pattern
    assert har_sanitize._SET_COOKIE_FIELD.flags == redaction._SET_COOKIE_LINE_RE.flags


@EOLS
@pytest.mark.parametrize("name", FIXED)
def test_traffic_and_published_text_read_a_credential_field_the_same(name: str, eol: str) -> None:
    # The same field extent in both: traffic masks each line of a folded field and keeps its
    # line ends, published text (`redaction.mask_text`) writes one mask on its first line, so
    # the traffic reading with each run of masked continuation lines joined is the published one.
    text = (
        f"{name}:{eol} {_value(name)}{eol}\tmore-{OTHER}{eol}X-Public: keepme{eol}"
        f"{name}:{eol}X-Public: keepme{eol}"
    )
    traffic = har_sanitize._redact_traffic(text, [])
    assert traffic == (
        f"{name}:{eol} {MASK}{eol}\t{MASK}{eol}X-Public: keepme{eol}"
        f"{name}:{eol}X-Public: keepme{eol}"
    )
    joined = re.sub(rf"{re.escape(MASK)}(?:(?:\r\n?|\n)[ \t]+{re.escape(MASK)})+", MASK, traffic)
    assert joined == redaction.mask_text(text)
