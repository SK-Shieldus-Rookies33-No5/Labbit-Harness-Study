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

Owner: `src/base_harness/tools/har_sanitize.py`. Expected values come from the contract
comments in that module and from the cases already pinned in the characterization suite.
"""

from __future__ import annotations

import ast
import subprocess
import sys
import time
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
