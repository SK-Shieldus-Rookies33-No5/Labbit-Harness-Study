"""Contract of `base_harness.tools.har_sanitize` as a module of its own (Iteration 10, slice 10C;
Iteration 11, slice 11A).

The HAR 1.2 validation, body codec, dropped-item leaf harvester and artifact sanitizer were
moved out of `tools/builtin/sqli/sqlmap.py` with no behaviour change. Their behaviour stays
pinned where it was, through sqlmap's names (tests/test_sqlmap_characterization.py and
tests/test_sqlmap_attestation.py, unchanged). This file protects what the move added:

* the boundary. `har_sanitize` is a leaf (it loads without the sqlmap tool), `__all__` is
  exactly the surface sqlmap.py imports, no definition exists in both modules, and what is
  not in `__all__` is not reachable through sqlmap's name. If this breaks, a later edit has
  forked a rule the attestation and the sanitizer must share, or grown the coupling silently.
* re-export parity. Every name sqlmap.py offers is the object `har_sanitize` defines, so a
  test that reads the name from either module exercises the same code.
* the Iteration 5 and 6 invariants, read from the new module directly: the closed field
  allowlist shared with `sqlmap._attestable_entry`, harvesting before sanitizing, linear
  regexes, constant-time dedup and the single walk of nested containers.

Slice 11A moved the artifact harvest (`_artifact_secrets` and what it reads) and the redaction
(`_redact_text`, `_redact_json`, `_redact_traffic`) here as well, again with no behaviour
change, and fixed one defect: a Digest credential is read by its own grammar.

* Digest. The `response`, `cnonce` and `opaque` auth-params of an `Authorization` or
  `Proxy-Authorization` Digest credential are harvested apart from the header, quoted or not,
  and nothing else of it is: before, a dropped item harvested the text between two values
  (`", response="`) and never the response, so an echo of the response stayed in the artifacts
  and that fragment was masked wherever it stood. If this breaks, a Digest response hash is
  written to the scan's artifacts, or unrelated artifact text is masked.
* Digest grammar edges (round 2). A quoted value is an RFC 7230 quoted-string (an escaped quote
  never closes it; a secret holding one is harvested as written and decoded), and the scheme
  is split from its credential on spaces and tabs, the same in an ordinary header, a dropped
  leaf and raw traffic. If this breaks, a `cnonce` or `response` echo stays in the artifacts,
  or text inside a public value ("auth") is masked everywhere.

Slice 12A (Iteration 12) replaced the one-`str.replace`-per-secret loop of the redaction by
`_SecretRedactor` and kept the CR of a CRLF header line.

* redaction contract. Secrets are ranked longest first (equal lengths in harvest order), each
  masks its occurrences in what no earlier one masked, and an inserted mask is never matched
  again. Both paths of the redactor (sequential and indexed) are compared with a reference
  written from that sentence. If this breaks, part of a credential stays readable beside a
  mask, or `[masked]` itself is rewritten in an artifact.
* redaction cost. 37 000 secrets over 512 KB, and as many JSON leaves, are masked in well under
  a second (3.0 s and minutes before, on the machine that measured 0.16 s after). If this
  breaks, a scan with many harvested values stalls while it writes its artifacts.
* redaction memory. The indexed path holds a few objects for each character of the text,
  however many secrets occur at each position (64 KB of dense overlapping occurrences of
  20 032 secrets), and no more than a fixed number of them in all: past 65 536 positions an
  occurrence starts at, the text is left to the sequential path (512 KiB of the same). If
  this breaks, writing the artifacts of a scan raises MemoryError on input the sequential
  path masks.
* CRLF. Masking a credential header line of raw traffic keeps its `\r\n`. If this breaks,
  `traffic.txt` mixes LF and CRLF lines and is no longer the framing that was on the wire.
  (Iteration 15, slice 15C: a CR with no LF after it is a line end too and a header with no
  value is given no mask, as in `base_harness.types`; the cases below that pinned the other
  reading were changed, and tests/test_har_sanitize_framing.py holds the contract.)
* header line end. A credential header with an empty value ends at its own line end: the next
  line is neither harvested nor masked. If this breaks, the public header or body after
  `Cookie:\r\n` is masked in `traffic.txt`, and its text everywhere else in the artifacts.
* header line cost (round 3). Reading and masking a credential header line takes time linear
  in the line and memory that does not grow with it beyond the text itself, whatever fills the
  value (512 KiB of trailing spaces or of CR, a whitespace-only value of 64 KiB). If this
  breaks, one long header line in sqlmap's traffic raises MemoryError or stalls the scan for
  seconds while it writes its artifacts, and no artifact is written.

Owner: `src/base_harness/tools/har_sanitize.py`. Expected values come from the contract
comments in that module and from the cases already pinned in the characterization suite.
"""

from __future__ import annotations

import ast
import functools
import itertools
import json
import random
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path

import pytest

from base_harness.tools import har_sanitize
from base_harness.tools.builtin.sqli import sqlmap as sqlmap_module

HAR_SANITIZE = "base_harness.tools.har_sanitize"


def _top_level_names(module: object) -> set[str]:
    """Names a module's own source defines at top level (not the ones it imports)."""
    found: set[str] = set()
    for node in ast.parse(Path(module.__file__).read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            found.add(node.name)
        elif isinstance(node, ast.Assign):
            found.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            found.add(node.target.id)
    return found


def _imported_from_har_sanitize(module: object) -> set[str]:
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    return {
        alias.name
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module == HAR_SANITIZE
        for alias in node.names
    }


DEFINED = _top_level_names(har_sanitize) - {"__all__"}
INTERNAL = DEFINED - set(har_sanitize.__all__)


# --- boundary -------------------------------------------------------------------------------


def test_har_sanitize_loads_without_the_sqlmap_tool() -> None:
    # In a fresh interpreter: this process has already imported sqlmap.py.
    script = (
        "import sys\n"
        f"import {HAR_SANITIZE}\n"
        "print(sorted(m for m in sys.modules if m.startswith('base_harness.tools.builtin')))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True, timeout=60,
    )
    assert done.stdout.strip() == "[]"


def test_all_is_exactly_what_sqlmap_imports() -> None:
    assert len(har_sanitize.__all__) == len(set(har_sanitize.__all__))
    assert set(har_sanitize.__all__) <= DEFINED
    assert _imported_from_har_sanitize(sqlmap_module) == set(har_sanitize.__all__)


def test_no_definition_lives_in_both_modules() -> None:
    assert _top_level_names(sqlmap_module) & DEFINED == set()


def test_internal_names_are_not_reachable_through_sqlmap() -> None:
    # The allowed side of this pair is test_reexport_is_the_same_object.
    assert INTERNAL, "the module keeps helpers of its own"
    assert {"_list_frames", "_line_secrets", "_typed_body_member"} <= INTERNAL
    # What sqlmap.py read only to harvest left the surface with the harvest (slice 11A).
    assert {
        "_section_dropped_items", "_malformed_section", "_header_text_secrets", "_embedded_json",
        "_field_items", "_number_text", "_BEARER_TEXT", "_digest_params", "_auth_scheme",
    } <= INTERNAL
    assert sorted(name for name in INTERNAL if hasattr(sqlmap_module, name)) == []


@pytest.mark.parametrize("name", har_sanitize.__all__)
def test_reexport_is_the_same_object(name: str) -> None:
    assert getattr(sqlmap_module, name) is getattr(har_sanitize, name)


# --- closed HAR 1.2 allowlist, shared with the attestation ----------------------------------

TOKEN = "tok-9f8e7d6c5b4a"


def _entry(headers: list[object], *, content: dict | None = None) -> dict:
    return {
        "startedDateTime": "2026-12-01T00:00:00Z", "time": 2,
        "request": {"method": "GET", "url": "http://127.0.0.1:9/a", "httpVersion": "HTTP/1.1",
                    "headers": headers, "cookies": []},
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                     "headers": [], "cookies": [],
                     "content": {"text": "ok"} if content is None else content},
    }


def test_closed_field_is_attested_and_kept_whole() -> None:
    header = {"name": "Accept", "value": "*/*", "comment": "c"}
    entry = _entry([dict(header)])
    assert har_sanitize._is_valid_har_field(header, "headers") is True
    assert sqlmap_module._attestable_entry(entry) is True
    saved = har_sanitize._sanitize_har({"log": {"entries": [entry]}}, [])["log"]["entries"][0]
    assert saved["request"]["headers"] == [header]
    assert saved["response"]["content"] == {"text": "ok"}


def test_unclosed_field_is_unattested_harvested_then_dropped_and_its_response_withheld() -> None:
    header = {"name": "Accept", "value": "*/*", "sid": TOKEN}
    entry = _entry([dict(header)], content={"text": f"echo {TOKEN}"})
    assert har_sanitize._is_valid_har_field(header, "headers") is False
    assert sqlmap_module._attestable_entry(entry) is False
    # Harvest first: the sanitizer drops the item, so its value is unreadable afterwards.
    dropped = har_sanitize._section_dropped_items(entry["request"], request=True)
    harvested = [
        secret
        for field in dropped.values()
        for item in field.items
        for secret in har_sanitize._dropped_leaf_secrets(
            item, whole=field.whole, metadata=field.metadata)
    ]
    assert TOKEN in harvested
    saved = har_sanitize._sanitize_har({"log": {"entries": [entry]}}, harvested)
    saved_entry = saved["log"]["entries"][0]
    assert saved_entry["request"]["headers"] == []
    assert saved_entry["response"]["content"] == {"text": har_sanitize._MASK, "truncated": True}
    assert TOKEN not in repr(saved)
    assert har_sanitize._section_dropped_items(saved_entry["request"], request=True) == {}


@pytest.mark.parametrize(("kind", "member", "value", "extra"), [
    ("postData", "mimeType", "text/plain", False),
    ("postData", "mimeType", {"Authorization": f"Bearer {TOKEN}"}, True),
    ("postData", "sid", TOKEN, True),
    ("content", "size", 2, False),
    ("content", "size", True, True),
    ("content", "compression", {"sid": TOKEN}, True),
    ("content", "encoding", "base64", False),
    ("content", "encoding", "gzip", True),
    ("content", "truncated", True, False),
    ("content", "truncated", TOKEN, True),
])
def test_body_members_are_closed_by_name_and_type(
    kind: str, member: str, value: object, extra: bool,
) -> None:
    body = {"text": "ok", member: value}
    assert har_sanitize._extra_body_members(body, kind) == ({member: value} if extra else {})


# --- leaf harvest across authentication schemes ---------------------------------------------


@pytest.mark.parametrize(
    "scheme", ["Basic", "Bearer", "Token", "ApiKey", "Negotiate", "NTLM", "Digest"]
)
def test_scheme_credential_is_harvested_apart_from_its_scheme(scheme: str) -> None:
    found = har_sanitize._dropped_leaf_secrets({"Authorization": [f"{scheme} {TOKEN}"]}, whole=True)
    assert found == [TOKEN, f"{scheme} {TOKEN}"]


def test_metadata_benign_headers_and_labels_are_not_harvested() -> None:
    harvest = har_sanitize._dropped_leaf_secrets
    assert harvest({"Host": "127.0.0.1:9"}, whole=True) == []
    assert harvest([{"name": "Host", "value": "127.0.0.1:9"}], whole=False) == []
    cookie = {"name": "sid", "value": TOKEN, "domain": "127.0.0.1", "path": "/account"}
    assert harvest(cookie, whole=False) == [TOKEN]


# --- Digest credentials (slice 11A) ---------------------------------------------------------

RESPONSE = "deadbeef0123456789abcdef01234567"
CNONCE = "0a4f113b9c2e"
OPAQUE = "5ccc069c403ebaf9f0171e9517f40e41"
# The case of the defect report: a three-character value ("api", "abc", "/x") before a longer one
# made the quoted reading pair a closing quote with the next opening one.
DIGEST_QUOTED = (
    f'username="alice", realm="api", nonce="abc", uri="/x", response="{RESPONSE}"'
)
DIGEST_QUOTED_FULL = (
    f'username="alice", realm="api", nonce="abc", uri="/x", qop=auth, nc=00000001, '
    f'cnonce="{CNONCE}", response="{RESPONSE}", opaque="{OPAQUE}"'
)
DIGEST_UNQUOTED = (
    f"username=alice, realm=api, nonce=abc, uri=/x, qop=auth, nc=00000001, "
    f"cnonce={CNONCE}, response={RESPONSE}, opaque={OPAQUE}"
)
DIGEST_CASES = [
    pytest.param(DIGEST_QUOTED, [RESPONSE], id="quoted"),
    pytest.param(DIGEST_QUOTED_FULL, [CNONCE, RESPONSE, OPAQUE], id="quoted-full"),
    pytest.param(DIGEST_UNQUOTED, [CNONCE, RESPONSE, OPAQUE], id="unquoted"),
]
AUTH_HEADERS = ["Authorization", "Proxy-Authorization"]
# Text between two Digest values, and the values that are not credentials.
DIGEST_NOT_SECRETS = [
    '", response="', '", nonce="', '", uri="', '", realm="', "alice", "auth", "00000001", "/x",
]


@pytest.mark.parametrize("name", AUTH_HEADERS)
@pytest.mark.parametrize(("credential", "secrets"), DIGEST_CASES)
def test_digest_header_value_splits_into_its_secret_params(
    name: str, credential: str, secrets: list[str],
) -> None:
    value = f"Digest {credential}"
    assert har_sanitize._credential_parts(name, value) == [value, credential, *secrets]
    # The header as raw traffic and as a well-formed HAR header read the same parts.
    har = {"log": {"entries": [_entry([{"name": name, "value": value}])]}}
    for found in (
        har_sanitize._artifact_secrets(None, f"GET /x HTTP/1.1\r\n{name}: {value}\r\n\r\n"),
        har_sanitize._artifact_secrets(har, ""),
    ):
        assert found == [value, credential, *secrets]


@pytest.mark.parametrize("name", AUTH_HEADERS)
@pytest.mark.parametrize(("credential", "secrets"), DIGEST_CASES)
def test_digest_dropped_leaf_harvests_the_response_and_no_fragment(
    name: str, credential: str, secrets: list[str],
) -> None:
    value = f"Digest {credential}"
    harvest = har_sanitize._dropped_leaf_secrets
    # The credential, its secret params and itself; nothing the pair or quoted reading cut.
    assert harvest({name: [value]}, whole=True) == [credential, *secrets, value]
    assert harvest([value], whole=False) == [credential, *secrets, value]
    for found in (
        harvest([f"{name}: {value}"], whole=False),
        harvest([{"name": name, "value": [value]}], whole=False),
        harvest([[name, value]], whole=False),
    ):
        assert set(found) == {value, credential, *secrets}
        assert not set(found) & set(DIGEST_NOT_SECRETS)


def test_digest_param_grammar() -> None:
    params = har_sanitize._digest_params
    assert params('a="x, y" , B = z,c=""') == [("a", "x, y"), ("b", "z"), ("c", "")]
    # A quoted value is consumed whole: nothing inside it is a parameter.
    inner = 'uri="/x?response=notaparam1234&cnonce=alsonot5678", response="real12345678"'
    assert har_sanitize._digest_secrets(params(inner)) == ["real12345678"]
    # A truncated header still yields the response it holds.
    assert har_sanitize._digest_secrets(params('username="alice", response="dead0123')) == [
        "dead0123"
    ]
    # Shorter than _MIN_AUTH_CREDENTIAL: not told from ordinary text.
    assert har_sanitize._digest_secrets(params('response="abc", cnonce=xyz')) == []
    assert har_sanitize._digest_secrets(params("RESPONSE=abcd1234")) == ["abcd1234"]


# --- Digest quoted-pairs and tab-separated schemes (slice 11A round 2) ----------------------

EDGE_RESPONSE = "deadbeef01234567"
# The three probes of the round 1 review, as (scheme and separator, credential, secrets).
DIGEST_EDGE_CASES = [
    # An escaped quote inside a secret: harvested as written and decoded, never cut at it.
    pytest.param(
        "Digest ",
        r'username="alice", cnonce="ab\"cdefgh", response="deadbeef01234567"',
        [r"ab\"cdefgh", 'ab"cdefgh', EDGE_RESPONSE],
        id="escaped-cnonce",
    ),
    # A tab after the scheme: split as a space is, in every reading.
    pytest.param("Digest\t", 'response="deadbeef01234567"', [EDGE_RESPONSE], id="tab-scheme"),
    # An escaped quote inside a public value: what follows it is still that value, so the
    # `response=auth` it holds is no parameter.
    pytest.param(
        "Digest ",
        r'username="alice\", response=auth", response="deadbeef01234567"',
        [EDGE_RESPONSE],
        id="escaped-public",
    ),
]
EDGE_NOT_SECRETS = ["auth", "alice", "ab\\", r"alice\", response=auth", 'alice", response=auth']


@pytest.mark.parametrize("name", AUTH_HEADERS)
@pytest.mark.parametrize(("scheme", "credential", "secrets"), DIGEST_EDGE_CASES)
def test_digest_edge_credential_reads_the_same_in_every_representation(
    name: str, scheme: str, credential: str, secrets: list[str],
) -> None:
    value = f"{scheme}{credential}"
    assert har_sanitize._credential_parts(name, value) == [value, credential, *secrets]
    # An ordinary HAR header and a raw traffic header line.
    har = {"log": {"entries": [_entry([{"name": name, "value": value}])]}}
    for found in (
        har_sanitize._artifact_secrets(har, ""),
        har_sanitize._artifact_secrets(None, f"GET /x HTTP/1.1\r\n{name}: {value}\r\n\r\n"),
    ):
        assert found == [value, credential, *secrets]
    # Dropped leaves.
    harvest = har_sanitize._dropped_leaf_secrets
    assert harvest({name: [value]}, whole=True) == [credential, *secrets, value]
    assert harvest([value], whole=False) == [credential, *secrets, value]
    for found in (
        harvest([f"{name}: {value}"], whole=False),
        harvest([{"name": name, "value": [value]}], whole=False),
        harvest([[name, value]], whole=False),
    ):
        assert set(found) == {value, credential, *secrets}
        assert not set(found) & set(EDGE_NOT_SECRETS)


@pytest.mark.parametrize("name", AUTH_HEADERS)
@pytest.mark.parametrize(("scheme", "credential", "secrets"), DIGEST_EDGE_CASES)
@pytest.mark.parametrize("dropped", [False, True])
def test_digest_edge_secrets_are_redacted_from_the_sanitized_artifacts(
    name: str, scheme: str, credential: str, secrets: list[str], dropped: bool,
) -> None:
    value = f"{scheme}{credential}"
    header = {"name": name, "value": [value] if dropped else value}
    # The echo is in another entry (the response of an entry that drops a field is withheld).
    # What is not a credential stays: an always-masking reading fails on "ordinary auth".
    echo = "debug " + " | ".join(secrets) + r' ; ordinary auth alice ab\ end'
    masked = "debug " + " | ".join([har_sanitize._MASK] * len(secrets)) + (
        r' ; ordinary auth alice ab\ end'
    )
    har = {"log": {"entries": [_entry([header]), _entry([], content={"text": echo})]}}

    har_secrets = har_sanitize._artifact_secrets(har, "")
    assert set(secrets) <= set(har_secrets)
    assert not set(har_secrets) & set(EDGE_NOT_SECRETS)
    saved = har_sanitize._redact_json(har_sanitize._sanitize_har(har, har_secrets), har_secrets)
    first, second = saved["log"]["entries"]
    assert first["request"]["headers"] == (
        [] if dropped else [{"name": name, "value": har_sanitize._MASK}]
    )
    assert second["response"]["content"] == {"text": masked}
    for secret in secrets:
        assert secret not in repr(saved)

    # Raw traffic alone: the header line is masked whole, the echo by what the line gave.
    traffic = f"GET /x HTTP/1.1\r\n{name}: {value}\r\n\r\nHTTP/1.1 200 OK\r\n\r\n{echo}\r\n"
    traffic_secrets = har_sanitize._artifact_secrets(None, traffic)
    assert not set(traffic_secrets) & set(EDGE_NOT_SECRETS)
    assert har_sanitize._redact_traffic(traffic, traffic_secrets).splitlines() == [
        "GET /x HTTP/1.1", f"{name}: {har_sanitize._MASK}", "", "HTTP/1.1 200 OK", "", masked,
    ]


def test_digest_quoted_pair_grammar() -> None:
    params = har_sanitize._digest_params
    # A quoted-pair never closes its value; a value holding one is listed as written and decoded.
    assert params(r'a="x\\", b="y\"z", c="plain"') == [
        ("a", "x\\\\"), ("a", "x\\"), ("b", 'y\\"z'), ("b", 'y"z'), ("c", "plain"),
    ]
    # An escaped backslash before the closing quote closes the value: what follows is a param.
    assert har_sanitize._digest_secrets(params(r'username="a\\", response="real12345678"')) == [
        "real12345678"
    ]
    # A backslash is ordinary text in an unquoted value (a token holds no quoted-pair).
    assert params(r"response=ab\cd1234") == [("response", r"ab\cd1234")]
    # A truncated value ending in a lone backslash is read up to it.
    assert params('response="dead0123\\') == [("response", "dead0123")]


@pytest.mark.parametrize("name", AUTH_HEADERS)
@pytest.mark.parametrize("separator", [" ", "\t", " \t ", "\t\t"])
def test_scheme_is_split_from_its_credential_on_spaces_and_tabs(name: str, separator: str) -> None:
    value = f"Bearer{separator}{TOKEN}"
    assert har_sanitize._auth_scheme(value) == ("Bearer", TOKEN)
    assert har_sanitize._credential_parts(name, value) == [value, TOKEN]
    assert TOKEN in har_sanitize._artifact_secrets(None, f"{name}: {value}\r\n")
    # One word holds no credential apart from the header value itself.
    assert har_sanitize._auth_scheme("Bearer") == ("Bearer", "")
    assert har_sanitize._credential_parts(name, TOKEN) == [TOKEN]


def test_text_starting_with_the_word_digest_is_still_read_as_pairs() -> None:
    # No Digest auth-param: the pair reading stays, so the always-refusing reading (every
    # line starting with "digest" skips its pairs) fails here.
    found = har_sanitize._dropped_leaf_secrets(["digest password=hunter2hunter2"], whole=False)
    assert "hunter2hunter2" in found
    # Another scheme with the same shape is untouched by the Digest reading.
    hawk = f'Hawk id="dh37fgj492je", mac="{RESPONSE}"'
    assert RESPONSE in har_sanitize._dropped_leaf_secrets({"Authorization": [hawk]}, whole=True)


@pytest.mark.parametrize("name", AUTH_HEADERS)
@pytest.mark.parametrize("credential", [DIGEST_QUOTED_FULL, DIGEST_UNQUOTED])
@pytest.mark.parametrize("dropped", [False, True])
def test_digest_response_is_redacted_from_the_sanitized_artifacts(
    name: str, credential: str, dropped: bool,
) -> None:
    value = f"Digest {credential}"
    # A header whose value is a list is dropped (never a HAR field) and harvested leaf by leaf.
    header = {"name": name, "value": [value] if dropped else value}
    # The echo is in another entry: the response of an entry that drops a field is withheld.
    echo = f'debug: response={RESPONSE} cnonce={CNONCE} opaque={OPAQUE}; a", response="b auth'
    har = {"log": {"entries": [_entry([header]), _entry([], content={"text": echo})]}}
    traffic = f"GET /x HTTP/1.1\r\nX-Debug: {RESPONSE}\r\n\r\n"

    secrets = har_sanitize._artifact_secrets(har, "")
    assert {RESPONSE, CNONCE, OPAQUE} <= set(secrets)
    assert not set(secrets) & set(DIGEST_NOT_SECRETS)

    saved = har_sanitize._redact_json(har_sanitize._sanitize_har(har, secrets), secrets)
    first, second = saved["log"]["entries"]
    mask = har_sanitize._MASK
    assert first["request"]["headers"] == ([] if dropped else [{"name": name, "value": mask}])
    # Each secret masked where it stood; the text around them, the fragment included, kept.
    assert second["response"]["content"] == {
        "text": f'debug: response={mask} cnonce={mask} opaque={mask}; a", response="b auth'
    }
    for secret in (RESPONSE, CNONCE, OPAQUE):
        assert secret not in repr(saved)
    assert har_sanitize._redact_traffic(traffic, secrets) == (
        f"GET /x HTTP/1.1\r\nX-Debug: {mask}\r\n\r\n"
    )


SIZE = 64 << 10
ADVERSARIAL_DIGEST = {
    "name-run": "username=a, " + "a" * SIZE,
    "names-without-equals": "username=a, " + "a " * (SIZE // 2) + "b",
    "space-run-after-name": "username=a, a" + " " * SIZE + "b",
    "space-run-after-equals": "username=a, a=" + " " * SIZE + "b",
    "unclosed-quote": 'username=a, response="' + "a" * SIZE,
    "opening-quotes": 'username="' * (SIZE // 10 + 1),
    "quote-run": 'username=a, response=' + '"' * SIZE,
    "escaped-quotes": 'username="' + '\\"' * (SIZE // 2),
    "escaped-backslashes": 'username="' + "\\\\" * (SIZE // 2),
    "backslash-run": 'username="' + "\\" * SIZE,
    "escaped-quotes-in-secret": 'response="' + '\\"' * (SIZE // 2),
    "escaped-quote-params": ", ".join('cnonce="a\\"b"' for _ in range(SIZE // 12)),
    "mixed-escapes": 'username="' + 'a\\"\\\\' * (SIZE // 5) + f'", response="{RESPONSE}"',
    "equals-run": "username" + "=" * SIZE,
    "many-params": ", ".join(f'response="r{index:07d}"' for index in range(SIZE // 20)),
    "comma-run": "username=a" + "," * SIZE + f'response="{RESPONSE}"',
}


@pytest.mark.parametrize("shape", list(ADVERSARIAL_DIGEST))
def test_digest_reading_is_linear_on_64_kb_adversarial_input(shape: str) -> None:
    credential = ADVERSARIAL_DIGEST[shape]
    assert len(credential) >= SIZE
    value = f"Digest {credential}"
    started = time.perf_counter()
    params = har_sanitize._digest_params(credential)
    parts = har_sanitize._credential_parts("Authorization", value)
    found = har_sanitize._dropped_leaf_secrets({"Proxy-Authorization": [value]}, whole=True)
    assert time.perf_counter() - started < 0.5
    # Read as a Digest credential, by the same grammar in both readings.
    assert params and parts[:2] == [value, credential]
    assert parts[2:] == har_sanitize._digest_secrets(params)
    assert set(found) == set(parts)


@pytest.mark.parametrize("pair", [r"\"", r"\\"], ids=["escaped-quote", "escaped-backslash"])
def test_digest_quoted_pairs_are_read_whole_and_linearly_at_64_kb(pair: str) -> None:
    # 64 KB of quoted-pairs inside one value, public then secret: the value is one value (the
    # `response=fake1234` inside it is no parameter) and the real response after it is read.
    run = pair * (SIZE // 2)
    public = f'username="{run}, response=fake1234", response="{RESPONSE}"'
    secret = f'cnonce="{run}", response="{RESPONSE}"'
    started = time.perf_counter()
    public_params = har_sanitize._digest_params(public)
    public_parts = har_sanitize._credential_parts("Authorization", f"Digest {public}")
    secret_parts = har_sanitize._credential_parts("Proxy-Authorization", f"Digest\t{secret}")
    found = har_sanitize._dropped_leaf_secrets({"Authorization": [f"Digest {secret}"]}, whole=True)
    elapsed = time.perf_counter() - started
    assert elapsed < 0.5
    assert [name for name, _ in public_params] == ["username", "username", "response"]
    assert public_parts == [f"Digest {public}", public, RESPONSE]
    # The secret as written and decoded (each pair one character).
    assert secret_parts == [f"Digest\t{secret}", secret, run, pair[1] * (SIZE // 2), RESPONSE]
    assert found == [secret, run, pair[1] * (SIZE // 2), RESPONSE, f"Digest {secret}"]


# --- linear cost on hostile input -----------------------------------------------------------


def test_text_pair_is_linear_on_a_64_kb_run_without_equals() -> None:
    leaf = "a" * (64 << 10)
    started = time.perf_counter()
    assert list(har_sanitize._TEXT_PAIR.finditer(leaf)) == []
    assert time.perf_counter() - started < 0.5
    assert [m.groups() for m in har_sanitize._TEXT_PAIR.finditer("ab cd=ef")] == [("cd", "ef")]


def test_header_line_is_linear_on_a_64_kb_whitespace_run() -> None:
    line = "X-Trace: a" + " " * (64 << 10) + "b"
    started = time.perf_counter()
    match = har_sanitize._HEADER_LINE.fullmatch(line)
    assert time.perf_counter() - started < 0.5
    assert match is not None
    assert har_sanitize._header_line_value(match) == "a" + " " * (64 << 10) + "b"


def test_pair_values_dedup_is_not_quadratic_on_512_kb() -> None:
    values = [f"v{index:09d}" for index in range((512 << 10) // 14)]
    leaf = "&".join(f"k{index}={value}" for index, value in enumerate(values))
    assert len(leaf) >= 512 << 10
    started = time.perf_counter()
    found = har_sanitize._dropped_leaf_secrets([leaf], whole=False)
    assert time.perf_counter() - started < 1.0
    assert found == values


@pytest.mark.parametrize("with_dict", [False, True])
def test_nested_containers_are_walked_once_at_depth_900(with_dict: bool) -> None:
    node: object = TOKEN
    for _ in range(900):
        node = {"k": ["a", node]} if with_dict else ["a", node]
    payload: object = node if with_dict else {"k": node}
    started = time.perf_counter()
    found = har_sanitize._dropped_leaf_secrets(payload, whole=True)
    assert time.perf_counter() - started < 0.5
    assert TOKEN in found


# --- redaction contract: ranked, single pass, mask never matched again (slice 12A) -----------

MASK = har_sanitize._MASK


def _reference_redaction(text: str, secrets: list[str]) -> str:
    """The contract, written out: longest first (equal lengths in harvest order), each secret
    splits the pieces no earlier secret masked, and every cut is one mask. Blanks and line ends
    alone are never a secret (15C R4 #2: `_SecretRedactor` drops them, as the harvest does)."""
    pieces = [text]
    kept = (s for s in secrets if s and not s.isspace())
    for secret in sorted(dict.fromkeys(kept), key=len, reverse=True):
        pieces = [part for piece in pieces for part in piece.split(secret)]
    return MASK.join(pieces)


def _every_path(text: str, secrets: list[str]) -> dict[str, str]:
    """The text as each path of the redactor masks it."""
    redactor = har_sanitize._SecretRedactor(secrets)
    indexed = redactor._redact_indexed(text, sys.maxsize)
    assert indexed is not None, "a budget never spent, a text under the caps: no refusal"
    token = har_sanitize._absent_token(text)
    return {
        "public": har_sanitize._redact_text(text, secrets),
        "indexed": indexed,
        "sequential": redactor._redact_sequential(text, har_sanitize._absent_char(text) or token),
        # The stand-in of a text holding every candidate character, on any text.
        "token": redactor._redact_sequential(text, token),
    }


PATHS = ("public", "indexed", "sequential", "token")


REDACTION_CASES = [
    # A shorter secret inside a longer one: the longer is masked whole, no suffix left.
    pytest.param("x abcdef y", ["bcd", "abcdef"], f"x {MASK} y", id="substring-inside"),
    pytest.param("x bcd y abcdef", ["abcdef", "bcd"], f"x {MASK} y {MASK}", id="substring-alone"),
    pytest.param("secret123 secret", ["secret", "secret123"], f"{MASK} {MASK}", id="prefix"),
    pytest.param(
        f"Authorization: Bearer {TOKEN}; raw {TOKEN}", [TOKEN, f"Bearer {TOKEN}"],
        f"Authorization: {MASK}; raw {MASK}", id="bearer-and-its-token",
    ),
    # Overlapping, neither inside the other: the longer wins wherever it starts.
    pytest.param("abcde", ["abc", "bcde"], f"a{MASK}", id="overlap-longer-on-the-right"),
    pytest.param("abcde", ["abcd", "cde"], f"{MASK}e", id="overlap-longer-on-the-left"),
    # A shorter secret is still masked where the longer one at its start was refused.
    pytest.param("abcXYZW", ["ab", "abcX", "cXYZW"], f"{MASK}{MASK}", id="refused-longer"),
    # Equal lengths: harvest order decides, not the position in the text.
    pytest.param("abca", ["bca", "abc"], f"a{MASK}", id="same-length-first-harvested"),
    pytest.param("abca", ["abc", "bca"], f"{MASK}a", id="same-length-other-order"),
    # One secret overlapping itself: leftmost, non-overlapping, as str.replace reads it.
    pytest.param("aaaaa", ["aa"], f"{MASK}{MASK}a", id="self-overlap"),
    pytest.param("xyzw", ["xy", "zw"], f"{MASK}{MASK}", id="adjacent"),
    # The inserted mask is never matched again, whole, in part or across its edge.
    pytest.param("tok masked", ["tok", "masked"], f"{MASK} {MASK}", id="mask-word-is-a-secret"),
    pytest.param("tok ask", ["tok", "ask", "[", "]"], f"{MASK} {MASK}", id="mask-parts"),
    pytest.param("xtok", ["tok", "x["], f"x{MASK}", id="across-the-mask-edge"),
    # Nor is the stand-in of the sequential path, whole, in part, inside or across its edge:
    # these secrets are characters of the token (`\x00`, digits, `\x01`) and occur in the text.
    pytest.param(
        "tok \x00 0 \x01", ["tok", "\x00", "0", "\x01"], f"{MASK} {MASK} {MASK} {MASK}",
        id="stand-in-parts",
    ),
    pytest.param("xtok0", ["tok", "x\x00", "\x010"], f"x{MASK}0", id="across-the-stand-in-edge"),
    pytest.param("0tok0", ["tok", "0"], f"{MASK}{MASK}{MASK}", id="inside-the-stand-in"),
    pytest.param(
        "\x000\x01tok\x000\x01", ["tok", "\x000\x01"], f"{MASK}{MASK}{MASK}",
        id="stand-in-shaped-secret",
    ),
    # The end of the text: a slice cut short is not the shorter secret it happens to equal.
    pytest.param("zzabcde", ["abcdef", "abcde"], f"zz{MASK}", id="cut-short-at-the-end"),
    pytest.param("ab", ["abcdef", "a", "b"], f"{MASK}{MASK}", id="shorter-than-the-prefix"),
    # Nothing to mask: empty and duplicate secrets, an empty text, no occurrence.
    pytest.param("plain text", ["", "absent", "absent"], "plain text", id="no-occurrence"),
    pytest.param("", ["abc"], "", id="empty-text"),
    pytest.param("abc", [], "abc", id="no-secrets"),
]


@pytest.mark.parametrize(("text", "secrets", "expected"), REDACTION_CASES)
def test_redaction_is_ranked_longest_first_on_every_path(
    text: str, secrets: list[str], expected: str,
) -> None:
    assert _reference_redaction(text, secrets) == expected
    assert _every_path(text, secrets) == dict.fromkeys(
        PATHS, expected
    )
    assert har_sanitize._redact_json({text: [text, 7, None]}, secrets) == {
        text: [expected, 7, None]  # a key is never masked
    }


@pytest.mark.parametrize(
    "alphabet", ["xyz ", "[masked]x", "\x00\x0101x"],
    ids=["overlapping", "mask-characters", "stand-in-characters"],
)
def test_redaction_paths_agree_with_the_reference_on_random_overlapping_input(
    alphabet: str,
) -> None:
    rng = random.Random(12)
    masked = 0
    for _ in range(3000):
        secrets = [
            "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 7)))
            for _ in range(rng.randint(0, 8))
        ]
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 60)))
        expected = _reference_redaction(text, secrets)
        assert _every_path(text, secrets) == dict.fromkeys(
            PATHS, expected
        ), (text, secrets)
        masked += expected != text
    assert masked > 1000, "the cases mask something"


def test_redaction_stand_in_is_a_character_the_text_does_not_hold() -> None:
    assert har_sanitize._absent_char("plain") == "\x00"
    assert har_sanitize._absent_char("a\x00b") == "\x01"
    assert har_sanitize._absent_char("\x00\x01") == "\ue000"
    held = "\x00\x01\ue000\ue001"
    assert har_sanitize._absent_char(held) is None  # three candidates, each one scan of the text
    # A text holding the stand-in candidates is masked like any other.
    secrets = ["tok", "\x00tok", "\ue000"]
    assert har_sanitize._redact_text(f"{held} tok \x00tok", secrets) == (
        f"\x00\x01{MASK}\ue001 {MASK} {MASK}"
    )


def test_redaction_stand_in_token_is_one_the_text_does_not_hold() -> None:
    # `\x00`, digits, `\x01`: the fewest digits that leave a token free, the lowest free one.
    assert har_sanitize._absent_token("") == "\x000\x01"
    assert har_sanitize._absent_token("plain") == "\x000\x01"
    assert har_sanitize._absent_token("a\x000\x01b\x002\x01") == "\x001\x01"
    every_digit = "".join(f"\x00{digit}\x01" for digit in range(10))
    assert har_sanitize._absent_token(every_digit) == "\x0000\x01"
    assert har_sanitize._absent_token(every_digit + "\x0000\x01\x0002\x01") == "\x0001\x01"
    # Whatever the text holds, one is free (the counting argument, on a text built against it).
    rng = random.Random(12)
    for _ in range(300):
        text = "".join(rng.choice("\x00\x0101") for _ in range(rng.randint(0, 400)))
        token = har_sanitize._absent_token(text)
        assert token not in text and token[0] == "\x00" and token[-1] == "\x01"
        assert token[1:-1].isascii() and token[1:-1].isdigit()


def test_redactor_shared_by_many_texts_gives_what_one_for_each_gives() -> None:
    # The index is built part-way through (once the texts seen repay it): before and after
    # it, the same text is masked the same way.
    secrets = [f"s{index:05d}-{index * 7919:08x}" for index in range(3000)]
    texts = [f"echo {secret} and {secrets[-1 - index]}" for index, secret in enumerate(secrets)]
    redactor = har_sanitize._SecretRedactor(secrets)
    shared = [redactor.redact(text) for text in texts]
    assert redactor._rank is not None, "the shared redactor came to build its index"
    assert shared == [f"echo {MASK} and {MASK}"] * len(texts)
    assert [har_sanitize._redact_text(text, secrets) for text in texts[:50]] == shared[:50]


# --- redaction cost (slice 12A) --------------------------------------------------------------

MANY = 37_000


def _many_secrets() -> list[str]:
    rng = random.Random(6)
    return [f"{rng.getrandbits(128):032x}"[: rng.randint(8, 32)] for _ in range(MANY)]


def test_redaction_of_512_kb_by_37_000_secrets_is_a_single_pass() -> None:
    # Iter6 6A: one str.replace for each secret took 9.3 s here (3.0 s on the machine that
    # measures 0.16 s now).
    secrets = _many_secrets()
    line = " ".join(secrets)
    text = (line + "\n") * ((512 << 10) // len(line) + 1)
    assert len(text) >= 512 << 10
    started = time.perf_counter()
    redacted = har_sanitize._redact_text(text, secrets)
    elapsed = time.perf_counter() - started
    assert elapsed < 1.0
    # Every token masked where it stood (one inside a longer one with it), nothing else.
    assert set(redacted) <= set(MASK + " \n")
    assert redacted.count("\n") == text.count("\n")
    # Text holding none of them, and text of their alphabet (prefixes found, no secret).
    rng = random.Random(7)
    for alphabet in ("ghijklmnop \n", "0123456789abcdef "):
        noise = "".join(rng.choice(alphabet) for _ in range(512 << 10))
        expected = noise
        for secret in (s for s in secrets if s in noise[: 4 << 10]):  # none: 8 hex at least
            expected = expected.replace(secret, MASK)
        started = time.perf_counter()
        assert har_sanitize._redact_text(noise, secrets) == expected
        assert time.perf_counter() - started < 1.0


def test_redaction_of_json_leaves_prepares_the_secrets_once() -> None:
    # Sorting 37 000 secrets and replacing each, for each of 37 000 leaves, took minutes.
    secrets = _many_secrets()
    value = {"entries": [{"text": f"value {secret} end", "size": 3} for secret in secrets]}
    started = time.perf_counter()
    redacted = har_sanitize._redact_json(value, secrets)
    assert time.perf_counter() - started < 1.5
    assert redacted == {"entries": [{"text": f"value {MASK} end", "size": 3}] * MANY}


HOSTILE_REDACTION = {
    # A text of one shared prefix against secrets of 1400 lengths: every position is a
    # candidate for each length, so the indexed path refuses it and the sequential one runs.
    "prefix-run": ("a" * (512 << 10), ["aaaa" + "a" * extra for extra in range(1400)]),
    "prefix-run-no-match": (
        "aaaab" * (100 << 10), ["aaaa" + "c" * extra for extra in range(1, 1400)],
    ),
    # Every character is an occurrence of a short secret.
    "short-everywhere": (
        "ab" * (128 << 10), ["a", "b", *(f"c{index:06d}" for index in range(900))],
    ),
}


@pytest.mark.parametrize("shape", list(HOSTILE_REDACTION))
def test_redaction_cost_is_bounded_on_hostile_secrets(shape: str) -> None:
    text, secrets = HOSTILE_REDACTION[shape]
    expected = text
    for secret in sorted(secrets, key=len, reverse=True):  # no secret here holds a mask character
        expected = expected.replace(secret, "\x00")
    started = time.perf_counter()
    redacted = har_sanitize._redact_text(text, secrets)
    assert time.perf_counter() - started < 1.0
    assert redacted == expected.replace("\x00", MASK)
    assert redacted != text or shape == "prefix-run-no-match"


# --- redaction memory (slice 12A round 2) ----------------------------------------------------

DENSE_CHARS = 64 << 10
DENSE_SECRETS = 20_032


def _dense_prefix_run(chars: int = DENSE_CHARS) -> tuple[str, list[str]]:
    # One prefix under 32 lengths: 32 occurrences start at every character of the text. The
    # other 20 000 secrets occur nowhere; they are what makes the indexed path the cheaper one.
    filler = [f"f{index:05d}-{index * 7919:08x}" for index in range(20_000)]
    return "a" * chars, [*filler, *("a" * length for length in range(4, 36))]


def _dense_two_letters() -> tuple[str, list[str]]:
    # Every string of two letters up to 13 long, and some of 14: about eleven overlapping
    # occurrences start at every character, the short lengths (under the prefix) among them.
    rng = random.Random(12)
    words = (
        "".join(letters)
        for length in range(1, 15)
        for letters in itertools.product("ab", repeat=length)
    )
    secrets = list(itertools.islice(words, DENSE_SECRETS))
    rng.shuffle(secrets)  # harvest order decides between equal lengths
    return "".join(rng.choice("ab") for _ in range(DENSE_CHARS)), secrets


@pytest.mark.parametrize("dense", [_dense_prefix_run, _dense_two_letters])
def test_indexed_redaction_of_64_kb_of_dense_matches_holds_memory_linear_in_the_text(
    dense: object, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # gpt-6.2-astra Iter12 12A R1: every occurrence was listed before the ranked choice (2.1
    # million entries for the prefix run), a MemoryError under RLIMIT_AS 128 MiB.
    text, secrets = dense()  # type: ignore[operator]
    assert len(text) == DENSE_CHARS and len(set(secrets)) == DENSE_SECRETS
    expected = text
    for secret in sorted(secrets, key=len, reverse=True):  # no secret here holds a mask character
        expected = expected.replace(secret, "\x00")
    expected = expected.replace("\x00", MASK)
    assert expected.count(MASK) > DENSE_CHARS // 40, "dense: masked from end to end"

    redactor = har_sanitize._SecretRedactor(secrets)
    redactor._build_index()  # the index is the redactor's, not this text's: built untraced
    tracemalloc.start()
    try:
        indexed = redactor._redact_indexed(text, sys.maxsize)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert indexed == expected
    # Measured 13 MiB for each (214 bytes a character, CPython 3.12); with the list of every
    # occurrence it was 222 MiB and 102 MiB. A bound per character, whatever the secrets.
    assert peak < 384 * len(text), f"{peak / len(text):.0f} bytes for each character"

    # The public call takes that path here (the sequential one is not what was measured).
    def refuse(*_: object) -> str:
        raise AssertionError("sequential path taken")

    monkeypatch.setattr(har_sanitize._SecretRedactor, "_redact_sequential", refuse)
    assert har_sanitize._redact_text(text, secrets) == expected


CAPPED_CHARS = 512 << 10
CAPPED_MASKS = 14_980  # the 35-character secret end to end, and the 23 characters left over
ADDRESS_SPACE = 128 << 20


def _capped_expected(text: str, secrets: list[str]) -> str:
    assert len(text) == CAPPED_CHARS and len(set(secrets)) == DENSE_SECRETS
    expected = text
    for secret in sorted(secrets, key=len, reverse=True):  # no secret here holds a mask character
        expected = expected.replace(secret, "\x00")
    expected = expected.replace("\x00", MASK)
    assert expected == MASK * CAPPED_MASKS
    return expected


def test_public_redaction_of_512_kib_of_dense_matches_holds_memory_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # gpt-6.2-astra Iter12 12A R3: the heap held one entry for each character of the text
    # (110 MiB traced for these 512 KiB), a MemoryError under RLIMIT_AS 128 MiB on input the
    # sequential path masks.
    text, secrets = _dense_prefix_run(CAPPED_CHARS)
    expected = _capped_expected(text, secrets)
    assert len(text) > har_sanitize._MAX_INDEXED_HEADS, "occurrences at more positions than the cap"

    indexed_results: list[str | None] = []
    indexed_path = har_sanitize._SecretRedactor._redact_indexed

    def spy(redactor: object, text: str, budget: int | None) -> str | None:
        indexed_results.append(indexed_path(redactor, text, budget))  # type: ignore[arg-type]
        return indexed_results[-1]

    monkeypatch.setattr(har_sanitize._SecretRedactor, "_redact_indexed", spy)
    tracemalloc.start()
    try:
        started = time.perf_counter()
        redacted = har_sanitize._redact_text(text, secrets)
        elapsed = time.perf_counter() - started
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert redacted == expected
    # The indexed path was the cheaper one by its costs, and gave the text up at the cap.
    assert indexed_results == [None]
    # Measured 11 MiB (the capped heap; CPython 3.12), and the same for 4 MiB of text but its
    # coverage map. A bound whatever the text, not for each character of it.
    assert peak < 20 << 20, f"{peak / (1 << 20):.1f} MiB"
    assert elapsed < 4.0  # under tracemalloc; 0.5 s measured

    # No budget lifts the cap: the sequential path is always there to take the text.
    assert indexed_path(har_sanitize._SecretRedactor(secrets), text, sys.maxsize) is None


@pytest.mark.skipif(sys.platform != "linux", reason="RLIMIT_AS is enforced on Linux")
def test_public_redaction_of_512_kib_of_dense_matches_runs_in_128_mib_of_address_space() -> None:
    # The same input as the reviewer ran it: a process that may map 128 MiB in all.
    text, secrets = _dense_prefix_run(CAPPED_CHARS)
    expected = _capped_expected(text, secrets)
    code = (
        "import json, resource, sys\n"
        "from base_harness.tools import har_sanitize\n"
        "text, secrets = json.load(sys.stdin)\n"
        f"resource.setrlimit(resource.RLIMIT_AS, ({ADDRESS_SPACE}, {ADDRESS_SPACE}))\n"
        "sys.stdout.write(har_sanitize._redact_text(text, secrets))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], input=json.dumps([text, secrets]),
        capture_output=True, text=True, timeout=60, check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout == expected


# --- redaction memory (slice 12A round 5) ----------------------------------------------------


def _short_everywhere(chars: int) -> tuple[str, list[str]]:
    # Every character is an occurrence of a one-character secret. The 900 secrets that occur
    # nowhere make the indexed path the cheaper one by its costs.
    return "ab" * (chars // 2), ["a", "b", *(f"c{index:06d}" for index in range(900))]


def _short_everywhere_holding_the_stand_ins() -> tuple[str, list[str]]:
    # The same, after each stand-in character and the first token of the sequential path,
    # against secrets that are parts of the token it is left with.
    text, secrets = _short_everywhere(CAPPED_CHARS)
    return "\x00\x01\ue000 \x0000000\x01 7 " + text, [*secrets, "\x00", "\x01", "0", "7"]


def _dense_prefix_run_holding_every_character() -> tuple[str, list[str]]:
    # The prefix run, then every character from U+E000 up after `\x00` and `\x01`: 1.1 million
    # distinct characters (a set of them is 100 MiB), none left over to stand in for the mask.
    filler = [f"f{index:05d}-{index * 7919:08x}" for index in range(1000)]
    every = "\x00\x01" + "".join(map(chr, range(0xE000, 0x110000)))
    return "a" * CAPPED_CHARS + every, [*filler, *("a" * size for size in range(4, 36)), "\x00"]


# The shape, with how many masks the contract leaves in it and whether the text holds every
# stand-in character.
BOUNDED_REDACTION = {
    "short-everywhere-256-kib": (lambda: _short_everywhere(256 << 10), 256 << 10, False),
    "short-everywhere-512-kib": (lambda: _short_everywhere(CAPPED_CHARS), CAPPED_CHARS, False),
    # `\x00`, `\x01`, the seven characters of the token held and the `7`, before the run.
    "short-everywhere-token": (_short_everywhere_holding_the_stand_ins, CAPPED_CHARS + 10, True),
    "prefix-run-every-character": (
        _dense_prefix_run_holding_every_character, CAPPED_MASKS + 1, True,
    ),
}


@functools.cache
def _bounded_case(shape: str) -> tuple[str, list[str], str]:
    """The text and secrets of a shape, with the text as the contract masks it."""
    dense, masks, token = BOUNDED_REDACTION[shape]
    text, secrets = dense()
    assert (har_sanitize._absent_char(text) is None) == token
    expected = _reference_redaction(text, secrets)
    assert expected.count(MASK) == masks
    return text, secrets, expected


@pytest.mark.parametrize("shape", list(BOUNDED_REDACTION))
def test_public_redaction_of_dense_text_is_given_up_to_a_sequential_path_of_bounded_memory(
    shape: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # gpt-6.2-astra Iter12 12A R4. The matches of the short secrets were sorted and the spans
    # chosen kept, each without a cap: 48.7 MiB traced for 256 KiB of them. And a text holding
    # every stand-in character had no sequential path to be given up to, so no cap at all.
    text, secrets, expected = _bounded_case(shape)
    indexed_results: list[str | None] = []
    indexed_path = har_sanitize._SecretRedactor._redact_indexed

    def spy(redactor: object, text: str, budget: int | None) -> str | None:
        indexed_results.append(indexed_path(redactor, text, budget))  # type: ignore[arg-type]
        return indexed_results[-1]

    monkeypatch.setattr(har_sanitize._SecretRedactor, "_redact_indexed", spy)
    tracemalloc.start()
    try:
        started = time.perf_counter()
        redacted = har_sanitize._redact_text(text, secrets)
        elapsed = time.perf_counter() - started
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert redacted == expected
    # The indexed path was the cheaper one by its costs, and gave the text up at a cap.
    assert indexed_results == [None]
    # Measured 6.3, 6.5, 18.6 and 13.2 MiB (CPython 3.12): the capped matches, then copies of
    # the text with its stand-ins (seven characters each for a token). With every match kept,
    # the first two were 48.7 MiB and twice that.
    assert peak < 24 << 20, f"{peak / (1 << 20):.1f} MiB"
    assert elapsed < 6.0, f"{elapsed:.2f} s"  # under tracemalloc; 1.1 s measured at most


def _redact_in_128_mib_of_address_space(text: str, secrets: list[str]) -> str:
    """`_redact_text` in a process that may map 128 MiB in all, as the reviewer ran it. The
    text goes and comes as ASCII JSON: it may hold what the pipe's encoding does not."""
    code = (
        "import json, resource, sys\n"
        "from base_harness.tools import har_sanitize\n"
        "text, secrets = json.loads(sys.stdin.read())\n"
        f"resource.setrlimit(resource.RLIMIT_AS, ({ADDRESS_SPACE}, {ADDRESS_SPACE}))\n"
        "json.dump(har_sanitize._redact_text(text, secrets), sys.stdout)\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], input=json.dumps([text, secrets]),
        capture_output=True, text=True, timeout=120, check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


@pytest.mark.skipif(sys.platform != "linux", reason="RLIMIT_AS is enforced on Linux")
@pytest.mark.parametrize("shape", list(BOUNDED_REDACTION))
def test_public_redaction_of_dense_text_runs_in_128_mib_of_address_space(shape: str) -> None:
    text, secrets, expected = _bounded_case(shape)
    assert _redact_in_128_mib_of_address_space(text, secrets) == expected


# --- CRLF framing of raw traffic (slice 12A) -------------------------------------------------


@pytest.mark.parametrize("name", ["Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key"])
@pytest.mark.parametrize("harvested", [False, True])
def test_masked_credential_header_line_keeps_its_crlf(name: str, harvested: bool) -> None:
    value = f"sid={TOKEN}" if name == "Cookie" else f"Bearer {TOKEN}"
    traffic = (
        f"GET /x HTTP/1.1\r\nHost: 127.0.0.1:9\r\n{name}: {value}\r\nAccept: */*\r\n\r\n"
        f"HTTP/1.1 200 OK\r\nSet-Cookie: srv={TOKEN}; Path=/\r\nContent-Length: 2\r\n\r\nok"
    )
    secrets = har_sanitize._artifact_secrets(None, traffic) if harvested else []
    assert (TOKEN in secrets) is harvested
    # Byte for byte: only the credential values changed, every line still ends in CRLF.
    assert har_sanitize._redact_traffic(traffic, secrets) == (
        f"GET /x HTTP/1.1\r\nHost: 127.0.0.1:9\r\n{name}: {MASK}\r\nAccept: */*\r\n\r\n"
        f"HTTP/1.1 200 OK\r\nSet-Cookie: srv={MASK}; Path=/\r\nContent-Length: 2\r\n\r\nok"
    )


@pytest.mark.parametrize(("traffic", "expected"), [
    # LF-only traffic stays LF-only.
    ("Cookie: sid=abc\nHost: x\n", f"Cookie: {MASK}\nHost: x\n"),
    # Truncated traffic: a line with no end, and one cut after its CR.
    ("Cookie: sid=abc", f"Cookie: {MASK}"),
    ("Cookie: sid=abc\r", f"Cookie: {MASK}\r"),
    # A CR with no LF after it ends the line, as it does for `base_harness.types` (Iter15 15C;
    # until then it was part of the value and what followed it was masked with it).
    (
        "Authorization: Bearer a\rnext-line\r\nHost: x\r\n",
        f"Authorization: {MASK}\rnext-line\r\nHost: x\r\n",
    ),
    ("Authorization: a\r\r\nHost: x\r\n", f"Authorization: {MASK}\r\r\nHost: x\r\n"),
    # Not a credential header: untouched, CR included.
    ("X-Trace: abc\r\nAccept: */*\r\n", "X-Trace: abc\r\nAccept: */*\r\n"),
], ids=["lf", "no-line-end", "cut-after-cr", "bare-cr", "cr-cr-lf", "other-header"])
def test_credential_header_value_runs_to_the_end_of_its_line(traffic: str, expected: str) -> None:
    assert har_sanitize._redact_traffic(traffic, []) == expected


def test_credential_header_line_mask_is_linear_on_a_64_kb_cr_run() -> None:
    traffic = "Authorization: a" + "\r" * (64 << 10) + "b\r\nHost: x\r\n"
    started = time.perf_counter()
    redacted = har_sanitize._redact_traffic(traffic, [])
    assert time.perf_counter() - started < 0.5
    # Each CR is a line end (Iter15 15C): the value is masked and the run is written back.
    assert redacted == f"Authorization: {MASK}" + "\r" * (64 << 10) + "b\r\nHost: x\r\n"


# --- a header line ends at its own line end (slice 12A round 2) ------------------------------

EMPTY_VALUE_NAMES = ["Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "Set-Cookie"]


@pytest.mark.parametrize("name", EMPTY_VALUE_NAMES)
@pytest.mark.parametrize("line_end", ["\r\n", "\n"], ids=["crlf", "lf"])
def test_empty_credential_header_does_not_take_the_next_line(name: str, line_end: str) -> None:
    # gpt-6.2-astra Iter12 12A R1: `\s*` after the colon ran over the line end, so the next
    # line was the value: harvested (and masked wherever it stood) and masked in place.
    after = f"X-Public: keepme=public-{TOKEN}{line_end}{line_end}body keepme=public-{TOKEN}"
    traffic = f"{name}:{line_end}{after}"
    assert har_sanitize._header_text_secrets(traffic) == []
    assert har_sanitize._artifact_secrets(None, traffic) == []
    redacted = har_sanitize._redact_traffic(traffic, har_sanitize._artifact_secrets(None, traffic))
    # No value, nothing to mask (Iter15 15C; until then a fixed credential header was given a
    # mask for its empty value): the text is as it was.
    assert redacted == traffic


@pytest.mark.parametrize("name", EMPTY_VALUE_NAMES)
@pytest.mark.parametrize("gap", ["", " ", " \t "], ids=["none", "space", "spaces-and-tabs"])
def test_spaces_and_tabs_around_the_header_colon_are_still_read(name: str, gap: str) -> None:
    # The paired case: the value on the header's own line is harvested and masked as before.
    after = "X-Public: keepme\r\n\r\nbody"
    traffic = f"{name}{gap}:{gap}sid={TOKEN}\r\n{after}"
    secrets = har_sanitize._artifact_secrets(None, traffic)
    assert TOKEN in secrets or f"sid={TOKEN}" in secrets
    assert "keepme" not in "".join(secrets)
    masked = f"sid={MASK}" if name == "Set-Cookie" else MASK
    assert har_sanitize._redact_traffic(traffic, []) == f"{name}{gap}:{gap}{masked}\r\n{after}"
    assert har_sanitize._redact_traffic(traffic, secrets) == (
        f"{name}{gap}:{gap}{masked}\r\n{after}"
    )


# --- cost of one long credential header line (slice 12A round 3) -----------------------------

LONG_LINE = 512 << 10


@pytest.mark.parametrize("name", ["Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key"])
@pytest.mark.parametrize("fill", [" ", "\t", "\r"], ids=["spaces", "tabs", "cr"])
def test_masking_a_512_kib_credential_header_line_holds_memory_bounded(
    name: str, fill: str,
) -> None:
    # gpt-6.2-astra Iter12 12A R2: the value was a repeated group, and `re` saves a state for
    # each repetition: 77 MiB for 512 KiB of trailing spaces on a harvested Cookie line, a
    # MemoryError under RLIMIT_AS 128 MiB. A CR run cost the same.
    value = {"Cookie": f"sid={TOKEN}", "X-Api-Key": TOKEN}.get(name, f"Bearer {TOKEN}")
    after = "Host: 127.0.0.1:9\r\nSet-Cookie: srv=public\r\n\r\nbody"
    traffic = f"GET /x HTTP/1.1\r\n{name}: {value}{fill * LONG_LINE}\r\n{after}"
    secrets = har_sanitize._artifact_secrets(None, traffic)
    assert TOKEN in secrets
    tracemalloc.start()
    try:
        started = time.perf_counter()
        redacted = har_sanitize._redact_traffic(traffic, secrets)
        elapsed = time.perf_counter() - started
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    # The whole value is masked, a run of spaces or tabs with it; the CR that ends the line is
    # kept. A run of CR is a run of line ends (Iter15 15C) and is written back as it was.
    kept = fill * LONG_LINE if fill == "\r" else ""
    assert redacted == (
        f"GET /x HTTP/1.1\r\n{name}: {MASK}{kept}\r\n"
        f"Host: 127.0.0.1:9\r\nSet-Cookie: srv={MASK}\r\n\r\nbody"
    )
    # Measured 2.0 bytes for each character (the copies of the text and the coverage map of
    # the redactor), CPython 3.12; the repeated group took 150.
    assert peak < 16 * len(traffic), f"{peak / len(traffic):.1f} bytes for each character"
    assert elapsed < 2.0  # under tracemalloc; 0.02 s measured


@pytest.mark.parametrize("name", EMPTY_VALUE_NAMES)
@pytest.mark.parametrize("fill", [" ", "\t", " \t"], ids=["spaces", "tabs", "mixed"])
def test_whitespace_only_credential_header_value_is_read_in_linear_time(
    name: str, fill: str,
) -> None:
    # gpt-6.2-astra Iter12 12A R2: `[ \t]*` after the colon and the Set-Cookie name class both
    # matched the run, so every split of it was tried: 6.3 s to harvest and 11.6 s to mask
    # 64 KiB of spaces, four times as long per doubling. Milliseconds when linear.
    run = fill * (SIZE // len(fill))
    after = "X-Public: keepme=public\r\n\r\nbody"
    traffic = f"{name}: {run}\r\n{after}"
    started = time.perf_counter()
    found = har_sanitize._header_text_secrets(traffic)
    redacted = har_sanitize._redact_traffic(traffic, found)
    assert time.perf_counter() - started < 0.5
    assert found == []
    # A value of spaces and tabs alone is no value: nothing is masked (Iter15 15C).
    assert redacted == traffic


@pytest.mark.parametrize(("line", "masked", "secret"), [
    # The pair after a 64 KiB gap is still the cookie pair of the line.
    (
        f"Set-Cookie:{' ' * SIZE}sid={TOKEN}; Path=/",
        f"Set-Cookie:{' ' * SIZE}sid={MASK}; Path=/",
        TOKEN,
    ),
    # A name of spaces alone is a name, as it was; no name at all is no pair, as it was.
    (f"Set-Cookie:  ={TOKEN}; Path=/", f"Set-Cookie:  ={MASK}; Path=/", TOKEN),
    (f"Set-Cookie:={TOKEN}; Path=/", f"Set-Cookie:={TOKEN}; Path=/", None),
    # No `=` before the first `;`: no cookie pair.
    (f"Set-Cookie: {' ' * SIZE}; sid={TOKEN}", f"Set-Cookie: {' ' * SIZE}; sid={TOKEN}", None),
], ids=["wide-gap", "blank-name", "no-name", "no-pair"])
def test_set_cookie_pair_is_read_the_same_after_any_gap(
    line: str, masked: str, secret: str | None,
) -> None:
    traffic = f"HTTP/1.1 200 OK\r\n{line}\r\nContent-Length: 2\r\n\r\nok"
    started = time.perf_counter()
    found = har_sanitize._header_text_secrets(traffic)
    redacted = har_sanitize._redact_traffic(traffic, [])
    assert time.perf_counter() - started < 0.5
    assert found == ([] if secret is None else [secret])
    assert redacted == f"HTTP/1.1 200 OK\r\n{masked}\r\nContent-Length: 2\r\n\r\nok"


def test_mixed_long_and_short_matches_never_exceed_chosen_span_cap() -> None:
    # gpt-6.2-astra Iter12 12A R5: 65,536 long matches followed by 65,536 short matches used to
    # append all 131,072 chosen spans before checking len(chosen) > _MAX_INDEXED_HEADS.
    cap = har_sanitize._MAX_INDEXED_HEADS
    text = ("abcd" * cap) + ("x" * cap)
    secrets = ["abcd", "x"]
    redactor = har_sanitize._SecretRedactor(secrets)
    redactor._build_index()
    # Must bail out as soon as chosen would exceed cap (returning None for sequential fallback).
    assert redactor._redact_indexed(text, 10**18) is None
    # Public redactor falls back cleanly and masks every occurrence.
    assert har_sanitize._redact_text(text, secrets) == MASK * (2 * cap)
