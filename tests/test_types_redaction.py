r"""`redact_event_data` on raw HTTP text in UI event payloads: line framing of credential headers.

Iter14 14B. `types.py` carried its own copies of the auth-scheme and credential-header patterns
with the faults Iter13 13A removed from `base_harness.redaction`: `\s*:\s*` and `Bearer\s+` read
through a line end, and `.+` took the CR of a CRLF with the value. Both modules now read header
lines with the same patterns; the expected texts below are written out, not computed.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from base_harness.redaction import mask_text
from base_harness.types import credential_header_line_re, redact_event_data

MASK = "[masked]"
TOKEN = "tok-9f8e7d6c5b4a"
EVENT_HEADERS = ["Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-Api-Key"]
EOLS = pytest.mark.parametrize("eol", ["\r\n", "\n"], ids=["crlf", "lf"])


# --- A header line ends at its own line end ---------------------------------------------------


@EOLS
@pytest.mark.parametrize("pad", ["", " ", "\t"], ids=["none", "space", "tab"])
@pytest.mark.parametrize("name", EVENT_HEADERS)
def test_empty_credential_header_leaves_the_next_public_header(
    name: str, pad: str, eol: str,
) -> None:
    text = f"HTTP/1.1 200 OK{eol}{name}:{pad}{eol}X-Public: keepme{eol}{eol}body=public"
    assert redact_event_data(text) == text


@EOLS
def test_bare_auth_scheme_does_not_take_the_next_line_for_its_token(eol: str) -> None:
    text = f"Authorization: Bearer{eol}X-Public: keepme{eol}"
    assert redact_event_data(text) == f"Authorization: {MASK}{eol}X-Public: keepme{eol}"


def test_markdown_list_item_ending_in_a_scheme_word_is_kept() -> None:
    text = "- Plan: Basic\n  Includes storage and support.\n"
    assert redact_event_data(text) == text


@EOLS
@pytest.mark.parametrize("name", EVENT_HEADERS)
def test_masked_value_keeps_its_line_end(name: str, eol: str) -> None:
    # `.+` ended only at LF: the CR went with the value and CRLF framing became a bare LF.
    text = f"{name}: session={TOKEN}{eol}X-Public: keepme{eol}"
    assert redact_event_data(text) == f"{name}: {MASK}{eol}X-Public: keepme{eol}"


# --- A folded credential header is masked as one field ----------------------------------------


@EOLS
@pytest.mark.parametrize("indent", [" ", "\t", "   "], ids=["space", "tab", "spaces"])
@pytest.mark.parametrize("name", EVENT_HEADERS)
def test_folded_credential_header_is_masked_whole(name: str, indent: str, eol: str) -> None:
    text = f"{name}: session=first;{eol}{indent}theme={TOKEN}{eol}X-Public: keepme{eol}"
    assert redact_event_data(text) == f"{name}: {MASK}{eol}X-Public: keepme{eol}"


@EOLS
@pytest.mark.parametrize("name", EVENT_HEADERS)
def test_value_that_starts_on_a_continuation_line_is_masked(name: str, eol: str) -> None:
    text = f"{name}:{eol} {TOKEN}{eol}X-Public: keepme{eol}"
    assert redact_event_data(text) == f"{name}:{eol} {MASK}{eol}X-Public: keepme{eol}"


# --- Single-line credentials are still masked -------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"sent Bearer {TOKEN} to the API", f"sent Bearer {MASK} to the API"),
        ("retry with basic dXNlcjpwYXNz==", f"retry with basic {MASK}"),
        (f"Authorization: Bearer {TOKEN}", f"Authorization: {MASK}"),
        ("Authorization: Basic dXNlcjpwYXNz", f"Authorization: {MASK}"),
        (f"Proxy-Authorization: Digest username={TOKEN}", f"Proxy-Authorization: {MASK}"),
        (f"Cookie: session={TOKEN}; theme=dark", f"Cookie: {MASK}"),
        (f"Set-Cookie: session={TOKEN}; Path=/; HttpOnly", f"Set-Cookie: {MASK}"),
        (f"X-Api-Key: {TOKEN}", f"X-Api-Key: {MASK}"),
        (f"x-api-key : {TOKEN}", f"x-api-key : {MASK}"),
        (
            f"GET / HTTP/1.1\nCOOKIE:\t{TOKEN}\nAccept: */*",
            f"GET / HTTP/1.1\nCOOKIE:\t{MASK}\nAccept: */*",
        ),
    ],
)
def test_single_line_credentials_are_masked(text: str, expected: str) -> None:
    redacted = redact_event_data(text)
    assert redacted == expected
    assert TOKEN not in redacted


def test_public_text_and_headers_are_kept() -> None:
    text = "Accept: text/html\r\nX-Public: Basic\r\nDigest is not offered.\r\nCookies: none\r\n"
    assert redact_event_data(text) == text


# --- The same lines inside an event payload ---------------------------------------------------


def test_strings_nested_in_a_payload_are_framed_the_same_way() -> None:
    payload = {
        "stdout": f"Cookie:\r\nX-Public: keepme\r\nX-Api-Key: {TOKEN}\r\n",
        "rows": [f"Authorization: Bearer\n {TOKEN}\nX-Public: keepme\n", 7],
        "headers": [
            {"name": "Cookie", "value": f"session={TOKEN}"},
            {"name": "X-Public", "value": "keepme"},
        ],
        "password": TOKEN,
        "note": "public",
    }
    assert redact_event_data(payload) == {
        "stdout": f"Cookie:\r\nX-Public: keepme\r\nX-Api-Key: {MASK}\r\n",
        "rows": [f"Authorization: {MASK}\nX-Public: keepme\n", 7],
        "headers": [
            {"name": "Cookie", "value": MASK},
            {"name": "X-Public", "value": "keepme"},
        ],
        "password": MASK,
        "note": "public",
    }


def test_text_is_masked_before_it_is_cut_to_length() -> None:
    text = f"Cookie: session={TOKEN}\r\n" + "p" * 40
    assert redact_event_data(text, max_str_chars=20) == (
        f"Cookie: {MASK}\r\npp... [truncated 38 chars]"
    )


# --- One reading of a header line for events and for published text ---------------------------


@EOLS
@pytest.mark.parametrize("name", ["Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key"])
@pytest.mark.parametrize(
    "shape",
    [
        "{name}:{eol}X-Public: keepme{eol}",
        "{name}: Bearer{eol}X-Public: keepme{eol}",
        "{name}: first;{eol}\tsecond{eol}X-Public: keepme{eol}",
        "{name}:{eol} {eol}\tsecond{eol}{eol}body",
        "{name}: value\rX-Public: keepme",
    ],
    ids=["empty", "bare-scheme", "folded", "blank-fold", "bare-cr"],
)
def test_events_and_published_text_frame_a_credential_header_alike(
    name: str, shape: str, eol: str,
) -> None:
    text = shape.format(name=name, eol=eol)
    assert redact_event_data(text, max_str_chars=10_000) == mask_text(text)


@pytest.mark.parametrize(
    "names", [(), ("cookie", "x api key"), ("cookie|.*",), ("Cookie",), "cookie"],
)
def test_header_pattern_refuses_names_that_are_not_lowercase_tokens(names: object) -> None:
    with pytest.raises(ValueError):
        credential_header_line_re(names)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "order",
    [
        ("base_harness.types", "base_harness.redaction"),
        ("base_harness.redaction", "base_harness.types"),
    ],
    ids=["types-first", "redaction-first"],
)
def test_types_and_redaction_import_in_either_order(order: tuple[str, str]) -> None:
    src = Path(__file__).resolve().parent.parent / "src"
    env = {**os.environ, "PYTHONPATH": str(src), "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run(
        [sys.executable, "-c", f"import {order[0]}; import {order[1]}"],
        env=env, capture_output=True, text=True, check=False,
    )
    assert done.returncode == 0, done.stderr
