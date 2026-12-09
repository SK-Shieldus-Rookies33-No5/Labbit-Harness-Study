"""Header, Set-Cookie and auth lines in free text: framing, linear time, bounded memory.

Iter13 13A audit of `base_harness.redaction` for the three regex hazards gpt-6.2-astra found in
`har_sanitize` (Iter12 12A): a header colon that reads past its line end, a repeated group
that saves a state per repetition, and two neighbouring quantifiers that share a run.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import time
import tracemalloc

import pytest

from base_harness.redaction import (
    MASK,
    mask_text,
    private_metadata_is_sensitive,
    sanitize_output_markdown,
    sanitize_output_text,
)
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    ObjectiveSpec,
    RunLifecycleStatus,
)

TOKEN = "tok-9f8e7d6c5b4a"
KIB = 1024
CREDENTIAL_HEADERS = ["Cookie", "Authorization", "Proxy-Authorization", "X-Api-Key", "X-CSRF-Token"]
EOLS = pytest.mark.parametrize("eol", ["\r\n", "\n"], ids=["crlf", "lf"])


def _peak_bytes(call: object, text: str) -> tuple[str, int]:
    tracemalloc.start()
    try:
        result = call(text)  # type: ignore[operator]
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, peak


# --- A header line ends at its own line end ---------------------------------------------------


@EOLS
@pytest.mark.parametrize("pad", ["", " ", "\t", " \t "], ids=["none", "space", "tab", "mixed"])
@pytest.mark.parametrize("name", [*CREDENTIAL_HEADERS, "Set-Cookie"])
def test_empty_credential_header_leaves_the_next_public_header_and_body(
    name: str, pad: str, eol: str,
) -> None:
    # `\s*:\s*` read through the line end: `Cookie:\r\nX-Public: ...` became `Cookie:\r\n[masked]`
    # and an empty Set-Cookie masked `keepme=<value>` on the line after it.
    text = f"HTTP/1.1 200 OK{eol}{name}:{pad}{eol}X-Public: keepme=public{eol}{eol}body=public"
    assert mask_text(text) == text


@EOLS
@pytest.mark.parametrize("name", CREDENTIAL_HEADERS)
def test_empty_credential_header_before_a_blank_line_leaves_the_body(name: str, eol: str) -> None:
    text = f"{name}:{eol}{eol}first body line{eol}second body line"
    assert mask_text(text) == text


@EOLS
def test_bare_auth_scheme_does_not_take_the_next_header_for_its_token(eol: str) -> None:
    # `Bearer\s+` masked `X-Public` as the token and the two lines became `Authorization: [masked]`.
    text = f"Authorization: Bearer{eol}X-Public: keepme{eol}"
    assert mask_text(text) == f"Authorization: {MASK}{eol}X-Public: keepme{eol}"
    prose = f"Supported schemes: Basic{eol}Digest is not offered."
    assert mask_text(prose) == prose


@EOLS
@pytest.mark.parametrize("name", CREDENTIAL_HEADERS)
def test_header_name_alone_on_a_line_is_not_joined_to_the_next_line(name: str, eol: str) -> None:
    text = f"{name}{eol}: public note{eol}"
    assert mask_text(text) == text


# --- Paired positives: what was masked on one line still is ----------------------------------


@EOLS
@pytest.mark.parametrize("gap", ["", " ", "\t", "  \t "], ids=["none", "space", "tab", "mixed"])
@pytest.mark.parametrize("name", CREDENTIAL_HEADERS)
def test_credential_header_value_is_masked_and_line_framing_kept(
    name: str, gap: str, eol: str,
) -> None:
    text = f"GET / HTTP/1.1{eol}{name}:{gap}sid={TOKEN}; theme=dark{eol}X-Public: keepme{eol}{eol}"
    # The CR that ends the line stays (it was masked with the value: `Cookie: [masked]\n`).
    assert mask_text(text) == (
        f"GET / HTTP/1.1{eol}{name}:{gap}{MASK}{eol}X-Public: keepme{eol}{eol}"
    )
    assert private_metadata_is_sensitive(text)


@pytest.mark.parametrize(("line", "masked"), [
    (f"Cookie: sid={TOKEN}", f"Cookie: {MASK}"),                         # no line end at all
    (f"Cookie: sid={TOKEN}\r", f"Cookie: {MASK}\r"),                     # truncated after the CR
    (f"cookie : sid={TOKEN}\n", f"cookie : {MASK}\n"),                   # space before the colon
    (f"Cookie: sid={TOKEN}  \t\n", f"Cookie: {MASK}\n"),                 # trailing blanks are value
    (f"Authorization: Bearer {TOKEN}\r\n", f"Authorization: {MASK}\r\n"),
    (f"Authorization:\tBasic\t{TOKEN}==\r\n", f"Authorization:\t{MASK}\r\n"),
    (f"sent with Bearer {TOKEN} today", f"sent with Bearer {MASK} today"),
    (f"sent with bearer\t\t{TOKEN}", f"sent with bearer {MASK}"),
    # Blanks other than CR and LF separate as they did.
    (f"Cookie\xa0:\x0b{TOKEN}", f"Cookie\xa0:\x0b{MASK}"),
    (f"sent with Bearer\xa0{TOKEN}", f"sent with Bearer {MASK}"),
], ids=[
    "eof", "cr-eof", "name-gap", "trailing", "bearer", "basic-tab", "prose", "tabs",
    "unicode-blank", "bearer-unicode-blank",
])
def test_single_line_credentials_are_masked(line: str, masked: str) -> None:
    assert mask_text(line) == masked


@EOLS
@pytest.mark.parametrize(("line", "masked"), [
    (f"Set-Cookie: sid={TOKEN}; HttpOnly; Path=/", f"Set-Cookie: sid={MASK}; HttpOnly; Path=/"),
    (f"Set-Cookie:\tsid={TOKEN}", f"Set-Cookie:\tsid={MASK}"),
    (f"set-cookie :sid={TOKEN};Secure", f"set-cookie :sid={MASK};Secure"),
    ("Set-Cookie: sid=; Path=/", f"Set-Cookie: sid={MASK}; Path=/"),
    # A name of spaces alone is a name, as it was; no name at all is no pair, as it was.
    (f"Set-Cookie:  ={TOKEN}; Path=/", f"Set-Cookie:  ={MASK}; Path=/"),
    (f"Set-Cookie:={TOKEN}; Path=/", f"Set-Cookie:={TOKEN}; Path=/"),
    # No `=` before the first `;`: no cookie pair.
    (f"Set-Cookie: flag; sid={TOKEN}", f"Set-Cookie: flag; sid={TOKEN}"),
], ids=["attributes", "tab", "name-gap", "empty-value", "blank-name", "no-name", "no-pair"])
def test_set_cookie_value_is_masked_and_name_attributes_and_framing_kept(
    line: str, masked: str, eol: str,
) -> None:
    text = f"HTTP/1.1 200 OK{eol}{line}{eol}X-Public: keepme=public{eol}{eol}ok"
    tail = f"{eol}X-Public: keepme=public{eol}{eol}ok"
    assert mask_text(text) == f"HTTP/1.1 200 OK{eol}{masked}{tail}"
    if line != masked:
        assert private_metadata_is_sensitive(text)


@EOLS
@pytest.mark.parametrize(("lines", "masked"), [
    # RFC 9112 5.2 obs-fold: a line break followed by a space or tab continues the value. The
    # credential on the continuation line was masked before (by the same `\s` that read past an
    # empty header) and still is; an unindented next line is a new header (tests above).
    (("Cookie:", f" sid={TOKEN}"), ("Cookie:", f" {MASK}")),
    (("X-Api-Key: ", f"\t {TOKEN}"), ("X-Api-Key: ", f"\t {MASK}")),
    (("Authorization: Bearer", f" {TOKEN}"), (f"Authorization: {MASK}",)),
    (("Set-Cookie:", f" sid={TOKEN}; Path=/"), ("Set-Cookie:", f" sid={MASK}; Path=/")),
], ids=["cookie", "api-key", "bearer", "set-cookie"])
def test_obs_folded_credential_is_still_masked(
    lines: tuple[str, ...], masked: tuple[str, ...], eol: str,
) -> None:
    tail = f"{eol}X-Public: keepme{eol}"
    assert mask_text(eol.join(lines) + tail) == eol.join(masked) + tail


_FOLD_ARGS = ("head", "credential", "masked_head", "masked")
_FOLD_CASES = [
    ("X-Api-Key:", TOKEN, "X-Api-Key:", MASK),
    ("Cookie: ", f"sid={TOKEN}", "Cookie: ", MASK),
    ("Set-Cookie:", f"sid={TOKEN}; Path=/", "Set-Cookie:", f"sid={MASK}; Path=/"),
    # The scheme is the value of the first line; the token is masked with it or not at all.
    ("Authorization: Bearer", TOKEN, f"Authorization: {MASK}", None),
]
_FOLD_IDS = ["api-key", "cookie", "set-cookie", "bearer"]
REPEATED_FOLDS = pytest.mark.parametrize(_FOLD_ARGS, _FOLD_CASES, ids=_FOLD_IDS)
INDENT_ONLY = pytest.mark.parametrize(
    "blank_folds", [(" ",), ("\t",), (" \t ", " "), (" ", "\t", " ")],
    ids=["space", "tab", "two", "three"],
)


@EOLS
@INDENT_ONLY
@REPEATED_FOLDS
def test_credential_after_indentation_only_continuation_lines_is_masked(
    head: str, credential: str, masked_head: str, masked: str | None,
    blank_folds: tuple[str, ...], eol: str,
) -> None:
    # A single optional fold stopped at the indentation-only line and left the credential on
    # the continuation line after it visible; `\s*` masked it at a1acf1d (gpt-6.2-astra R1).
    folds = "".join(f"{eol}{indent}" for indent in blank_folds)
    tail = f"{eol}X-Public: keepme{eol}{eol}body=public"
    text = f"{head}{folds}{eol} {credential}{tail}"
    expected = masked_head + tail if masked is None else f"{head}{folds}{eol} {masked}{tail}"
    assert mask_text(text) == expected
    assert private_metadata_is_sensitive(text)


@EOLS
@INDENT_ONLY
@pytest.mark.parametrize("after", ["", "X-Next: "], ids=["blank-line", "unindented-line"])
@REPEATED_FOLDS
def test_indentation_only_continuation_ends_at_a_blank_or_unindented_line(
    head: str, credential: str, masked_head: str, masked: str | None,
    after: str, blank_folds: tuple[str, ...], eol: str,
) -> None:
    # The pair of the test above: the same lines, but a blank line (the body follows) or an
    # unindented line (the next header) ends the folded value before anything is read as it.
    folds = "".join(f"{eol}{indent}" for indent in blank_folds)
    rest = f"{eol}{after}{eol} {credential}{eol}X-Public: keepme{eol}"
    assert mask_text(f"{head}{folds}{rest}") == f"{masked_head}{folds}{rest}"


# --- A populated value and its continuation lines are one field ------------------------------

ALL_EOLS = pytest.mark.parametrize("eol", ["\r\n", "\n", "\r"], ids=["crlf", "lf", "cr"])
# The first line of a field that already holds a value, that line masked, and whether the mask
# of the continuation lines is written on a line of its own (Set-Cookie keeps its attributes,
# so its first line is not the whole mask).
POPULATED_FIELDS = pytest.mark.parametrize(("first", "masked_first", "own_line"), [
    ("Cookie: session=first;", f"Cookie: {MASK}", False),
    ("X-Api-Key: part-one", f"X-Api-Key: {MASK}", False),
    ("Authorization: Bearer part-one", f"Authorization: {MASK}", False),
    ("Proxy-Authorization: Basic", f"Proxy-Authorization: {MASK}", False),
    ("Set-Cookie: session=first;", f"Set-Cookie: session={MASK};", True),
    ("Set-Cookie: session=first; Path=/", f"Set-Cookie: session={MASK}; Path=/", True),
], ids=["cookie", "api-key", "authorization", "proxy-basic", "set-cookie", "set-cookie-attr"])
BETWEEN = pytest.mark.parametrize(
    "blank_folds", [(), (" ",), ("\t", " \t ")], ids=["direct", "one", "two"],
)


@ALL_EOLS
@BETWEEN
@pytest.mark.parametrize("more", [(), ("\tthird=3",), ("\t", " third=3")], ids=["1", "2", "gap"])
@POPULATED_FIELDS
def test_continuation_lines_after_a_populated_credential_value_are_masked(
    first: str, masked_first: str, own_line: bool,
    more: tuple[str, ...], blank_folds: tuple[str, ...], eol: str,
) -> None:
    # The folds were read only before the value, so `Cookie: session=first;\r\n theme=second`
    # published `theme=second` (gpt-6.2-astra 13A R3). The field is its first line and every
    # continuation line up to the next unindented or blank line.
    folds = "".join(f"{eol}{indent}" for indent in blank_folds)
    rest = "".join(f"{eol}{line}" for line in more)
    tail = f"{eol}X-Public: ok{eol}{eol}body=public"
    text = f"{first}{folds}{eol} theme={TOKEN}{rest}{tail}"
    own = f"{folds}{eol} {MASK}" if own_line else ""
    masked = mask_text(text)
    assert masked == f"{masked_first}{own}{tail}"
    assert private_metadata_is_sensitive(text)
    assert _markdown(text) == masked


@ALL_EOLS
@pytest.mark.parametrize("stop", ["", "X-Next: 1", " ", "\t"], ids=[
    "blank-line", "unindented-line", "indentation-only", "tab-only",
])
@POPULATED_FIELDS
def test_populated_credential_value_ends_at_a_blank_or_unindented_line(
    first: str, masked_first: str, own_line: bool, stop: str, eol: str,
) -> None:
    # The pair of the test above: a blank line or an unindented line ends the field, and the
    # indented public text after it is not its continuation. Indentation-only lines that no
    # text follows are no value either and stay where they are.
    rest = f"{eol}{stop}{eol}{'' if stop.strip() else eol} public={TOKEN}{eol}"
    text = f"{first}{rest}"
    assert mask_text(text) == f"{masked_first}{rest}"
    assert _markdown(f"{first}{eol}{stop}{eol}{eol}public note{eol}") == (
        f"{masked_first}{eol}{stop}{eol}{eol}public note{eol}"
    )


# --- The `=` of a Set-Cookie pair may come on a continuation line ----------------------------

NAME_FOLDS = pytest.mark.parametrize("name", [
    "theme{eol} ",                    # the reported line: `Set-Cookie: theme\r\n =value`
    "theme{eol}\t \t",
    "theme {eol} {eol}\t",            # indentation-only lines before the `=`
    "{eol} theme{eol} ",              # the name itself on a continuation line
    "the{eol} me",                    # the fold inside the name
    "the{eol} {eol} me{eol} ",
], ids=["reported", "tabs", "blank-folds", "name-folded", "inside-name", "inside-and-before"])


@ALL_EOLS
@pytest.mark.parametrize("rest", ["; Secure", "", "; Path=/; HttpOnly"], ids=["one", "none", "two"])
@NAME_FOLDS
def test_set_cookie_value_after_a_fold_before_the_equals_sign_is_masked(
    name: str, rest: str, eol: str,
) -> None:
    # The cookie name ended at the line end, so the field was no pair: it was published whole
    # by `mask_text` and the Markdown sanitizer and was not sensitive metadata (gpt-6.2-astra
    # 13A R4). The name and the folds are written back as they were.
    head = f"Set-Cookie: {name.format(eol=eol)}="
    tail = f"{eol}X-Public: keepme=public{eol}{eol}body=public"
    text = f"## Response{eol}{head}{TOKEN}{rest}{tail}"
    masked = f"## Response{eol}{head}{MASK}{rest}{tail}"
    assert mask_text(text) == masked
    assert _markdown(text) == masked
    assert private_metadata_is_sensitive(text) is True


@EOLS
def test_reported_set_cookie_fold_before_the_equals_sign(eol: str) -> None:
    text = f"Set-Cookie: theme{eol} =synthetic; Secure"
    masked = f"Set-Cookie: theme{eol} ={MASK}; Secure"
    assert mask_text(text) == masked
    assert _markdown(text) == masked
    assert private_metadata_is_sensitive(text) is True


@ALL_EOLS
@pytest.mark.parametrize("lines", [
    # The pair of the tests above: what ends the field before the `=` still ends it.
    ("Set-Cookie: theme", "=public"),                    # unindented line
    ("Set-Cookie: theme", "", " =public"),               # blank line
    ("Set-Cookie: theme", " ", "", " =public"),          # indentation-only, then blank line
    ("Set-Cookie: theme", " ", "X-Public: keepme=public"),
    ("Set-Cookie: theme; Path", " =public"),             # a `;` before the `=`: no pair
    ("Set-Cookie: theme", " ; a=public"),
    ("Set-Cookie", " : theme=public"),                   # the name of the header is not folded
], ids=["unindented", "blank-line", "indent-then-blank", "next-header", "semicolon",
        "folded-semicolon", "header-name"])
def test_set_cookie_name_fold_ends_at_a_blank_or_unindented_line(
    lines: tuple[str, ...], eol: str,
) -> None:
    text = eol.join(lines) + eol
    assert mask_text(text) == text
    assert _markdown(text) == text
    assert private_metadata_is_sensitive(text) is False


# --- A bare CR ends a line as CRLF and LF do --------------------------------------------------


@pytest.mark.parametrize("text", [
    # Each of these was read through the CR: the line after it was the value or the token.
    "Cookie:\r## Public heading\r",
    "Cookie: \t\rX-Public: keepme\r",
    "Set-Cookie:\rkeepme=public\r",
    "Supported schemes: Basic\rDigest is not offered.",
    "Authorization scheme is Bearer\rtokens are sent by the client.",
    "Cookie\r: public note\r",
    "Set-Cookie\r: keepme=public\r",
], ids=["cookie", "cookie-blanks", "set-cookie", "basic", "bearer", "name-alone", "set-name-alone"])
def test_cr_only_text_after_an_empty_header_or_bare_scheme_is_kept(text: str) -> None:
    assert mask_text(text) == text
    assert private_metadata_is_sensitive(text) is False
    assert _markdown(text) == text


@pytest.mark.parametrize(("text", "masked"), [
    (f"Cookie: sid={TOKEN}\r## Public heading\r", f"Cookie: {MASK}\r## Public heading\r"),
    # A header is found after a CR line end, not only after LF (it was published).
    (f"## Request\rX-Api-Key: {TOKEN}\rX-Public: keepme\r",
     f"## Request\rX-Api-Key: {MASK}\rX-Public: keepme\r"),
    (f"note\rSet-Cookie: theme={TOKEN}; Path=/\rX-Public: keepme",
     f"note\rSet-Cookie: theme={MASK}; Path=/\rX-Public: keepme"),
    # CR then a space or tab is a fold, before the value and after it.
    (f"Cookie:\r {TOKEN}\rX-Public: keepme\r", f"Cookie:\r {MASK}\rX-Public: keepme\r"),
    (f"Set-Cookie:\r theme={TOKEN}; Path=/", f"Set-Cookie:\r theme={MASK}; Path=/"),
    (f"Authorization: Bearer\r\t{TOKEN}\r\rbody", f"Authorization: {MASK}\r\rbody"),
    # CR CR LF is a blank line: the value ends at the first CR.
    (f"Cookie: sid={TOKEN}\r\r\n public\r\n", f"Cookie: {MASK}\r\r\n public\r\n"),
], ids=["value", "line-start", "set-cookie-line-start", "fold", "set-cookie-fold",
        "bearer-fold", "cr-crlf"])
def test_cr_only_credential_lines_are_masked_and_the_next_line_kept(
    text: str, masked: str,
) -> None:
    assert mask_text(text) == masked
    assert private_metadata_is_sensitive(text)
    assert _markdown(text) == masked


def test_markdown_keeps_the_heading_after_a_cr_only_credential_line() -> None:
    # The value ended at LF alone, so the heading was masked with it (gpt-6.2-astra 13A R3).
    assert _markdown("Cookie: private\r## Public heading\r") == (
        f"Cookie: {MASK}\r## Public heading\r"
    )


# --- An auth scheme in prose reads its own line only -------------------------------------------


@pytest.mark.parametrize("text", [
    # The token was looked for across an obs-fold in any text, so the indented second line of
    # a list item that ended in the scheme word lost its first word (gpt-6.2-astra 13A R3).
    "- Plan: Basic\n  Includes storage and support.\n",
    "- Plan: Basic\r\n  Includes storage and support.\r\n",
    "- Plan: Basic\r  Includes storage and support.\r",
    "1. Token type: Bearer\n\tExpires after one hour.\n",
    "> The scheme is Basic  \n> \n  and nothing else.\n",
], ids=["basic-lf", "basic-crlf", "basic-cr", "bearer-tab", "trailing-blanks"])
def test_markdown_list_item_ending_in_a_scheme_word_keeps_its_next_line(text: str) -> None:
    assert _markdown(text) == text
    assert mask_text(text) == text
    assert private_metadata_is_sensitive(text) is False


@ALL_EOLS
@pytest.mark.parametrize("name", ["Authorization", "Proxy-Authorization"])
@pytest.mark.parametrize("scheme", ["Bearer", "Basic", "bearer"])
def test_folded_authorization_token_is_masked_by_the_header_rule(
    name: str, scheme: str, eol: str,
) -> None:
    # The pair of the test above: the same fold after a credential header name is a field.
    text = f"## Request{eol}{name}: {scheme}{eol}  {TOKEN}{eol}X-Public: ok{eol}"
    masked = f"## Request{eol}{name}: {MASK}{eol}X-Public: ok{eol}"
    assert mask_text(text) == masked
    assert _markdown(text) == masked


# --- The same lines in a rendered Markdown report ---------------------------------------------

# `sid=` on a line of its own is also masked by the key=value rule of the output sanitizer, so
# the cookie cases above do not need the header to be read. A cookie name that is no secret key
# is masked only when its Set-Cookie line and the continuation line are read together.
MARKDOWN_CREDENTIALS = pytest.mark.parametrize(_FOLD_ARGS, [
    *_FOLD_CASES,
    ("Set-Cookie:", f"theme={TOKEN}; Path=/", "Set-Cookie:", f"theme={MASK}; Path=/"),
], ids=[*_FOLD_IDS, "set-cookie-plain-name"])
MARKDOWN_FOLDS = pytest.mark.parametrize(
    "blank_folds", [(), (" ",), (" \t ", " "), (" ", "\t", " ")],
    ids=["direct", "one", "two", "three"],
)


def _markdown(text: str) -> str:
    run_id = "framing-markdown"
    result = EngineRunResult(
        run_id,
        ObjectiveSpec("Inspect stored fixture"),
        RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED,
        ExplorationState(run_id=run_id),
    )
    return sanitize_output_markdown(text, result)


@EOLS
@MARKDOWN_FOLDS
@MARKDOWN_CREDENTIALS
def test_markdown_masks_a_credential_folded_onto_a_continuation_line(
    head: str, credential: str, masked_head: str, masked: str | None,
    blank_folds: tuple[str, ...], eol: str,
) -> None:
    # The Markdown sanitizer masked each line on its own, so the header name and the credential
    # on its continuation line were never seen together and the credential was published
    # (gpt-6.2-astra 13A R2). The lines around it keep their own rules: the heading and the
    # public header stay, the local path outside an evidence line is still removed.
    folds = "".join(f"{eol}{indent}" for indent in blank_folds)
    before = f"## Request{eol}"
    after = f"{eol}X-Public: keepme{eol}{eol}saved to /home/alice/run/out.txt{eol}"
    clean_after = f"{eol}X-Public: keepme{eol}{eol}saved to [path]{eol}"
    text = f"{before}{head}{folds}{eol} {credential}{after}"
    if masked is None:
        expected = f"{before}{masked_head}{clean_after}"
    else:
        expected = f"{before}{head}{folds}{eol} {masked}{clean_after}"
    clean = _markdown(text)
    assert clean == expected
    assert TOKEN not in clean


@EOLS
@MARKDOWN_FOLDS
@pytest.mark.parametrize("gap", ["", "blank"], ids=["unindented-line", "blank-line"])
@MARKDOWN_CREDENTIALS
def test_markdown_keeps_the_public_header_after_an_empty_credential_header(
    head: str, credential: str, masked_head: str, masked: str | None,
    gap: str, blank_folds: tuple[str, ...], eol: str,
) -> None:
    # The pair of the test above: an unindented or blank line ends the credential header, so
    # the public header after it, and that header's own continuation line, are published.
    folds = "".join(f"{eol}{indent}" for indent in blank_folds)
    rest = f"{eol if gap else ''}X-Public: keepme{eol} {TOKEN}{eol}"
    text = f"## Request{eol}{head}{folds}{eol}{rest}"
    assert _markdown(text) == f"## Request{eol}{masked_head}{folds}{eol}{rest}"


# --- Linear time ------------------------------------------------------------------------------


@pytest.mark.parametrize("fill", [" ", "\t", " \t"], ids=["spaces", "tabs", "mixed"])
@pytest.mark.parametrize("name", [*CREDENTIAL_HEADERS, "Set-Cookie"])
def test_64_kib_whitespace_only_header_value_is_scanned_in_linear_time(
    name: str, fill: str,
) -> None:
    # `\s*` and the cookie-name class shared the run and every split of it was tried: 4.2 s for
    # a Set-Cookie line with 64 KiB of spaces, four times as long per doubling. Milliseconds now.
    run = fill * (64 * KIB // len(fill))
    text = f"{name}:{run}\r\nX-Public: keepme=public\r\n\r\nbody"
    started = time.perf_counter()
    masked = mask_text(text)
    sensitive = private_metadata_is_sensitive(text)
    assert time.perf_counter() - started < 0.5
    assert masked == text
    assert sensitive is False


@pytest.mark.parametrize(("head", "tail", "masked_tail"), [
    ("Set-Cookie:", f"sid={TOKEN}; Path=/", f"sid={MASK}; Path=/"),
    ("Cookie:", f"sid={TOKEN}", MASK),
    ("Authorization: Bearer", TOKEN, None),
    ("Cookie", "x", "x"),          # no colon after the run: not a header line
    ("Set-Cookie", "x", "x"),
], ids=["set-cookie", "cookie", "bearer", "cookie-no-colon", "set-cookie-no-colon"])
def test_credential_after_a_64_kib_gap_is_read_the_same_in_linear_time(
    head: str, tail: str, masked_tail: str | None,
) -> None:
    gap = " " * (64 * KIB)
    started = time.perf_counter()
    masked = mask_text(f"{head}{gap}{tail}\r\nX-Public: keepme\r\n")
    assert time.perf_counter() - started < 0.5
    if masked_tail is None:  # the whole Authorization value, scheme and gap included
        assert masked == f"Authorization: {MASK}\r\nX-Public: keepme\r\n"
    else:
        assert masked == f"{head}{gap}{masked_tail}\r\nX-Public: keepme\r\n"


@pytest.mark.parametrize("size_kib", [64, 512])
@pytest.mark.parametrize("fold", ["\r\n ", "\n\t", "\n \t \r"], ids=["crlf", "lf", "mixed"])
@pytest.mark.parametrize("ending", ["credential", "unindented", "blank-line", "eof"])
@REPEATED_FOLDS
def test_run_of_indentation_only_continuation_lines_is_read_once_in_bounded_memory(
    head: str, credential: str, masked_head: str, masked: str | None,
    ending: str, fold: str, size_kib: int,
) -> None:
    # The fold repeat is a repeated group: possessive, so it is neither tried again from every
    # shorter length (quadratic) nor saved once per line (a state per repetition).
    folds = fold * (size_kib * KIB // len(fold))
    tail = "\nX-Public: keepme\n\nbody=public"
    if ending == "credential":
        text = f"{head}{folds}\n {credential}{tail}"
        expected = masked_head + tail if masked is None else f"{head}{folds}\n {masked}{tail}"
    else:
        after = {"unindented": "\nX-Next: 1", "blank-line": "\n\n body", "eof": ""}[ending]
        text = f"{head}{folds}{after}"
        expected = f"{masked_head}{folds}{after}"
    started = time.perf_counter()
    result, peak = _peak_bytes(mask_text, text)
    sensitive = private_metadata_is_sensitive(text)
    assert time.perf_counter() - started < 0.5  # traced; milliseconds measured
    assert result == expected
    assert sensitive is (ending == "credential" or masked is None)
    assert peak < 8 * len(text), f"{peak / len(text):.1f} bytes for each character"


@pytest.mark.parametrize("size_kib", [64, 512])
@pytest.mark.parametrize("line", ["\r\n part=2;", "\n\tx", "\r y", "\n \n\t\n z"], ids=[
    "crlf", "lf", "cr", "gaps",
])
@pytest.mark.parametrize("ending", ["unindented", "blank-line", "indentation-only", "eof"])
@POPULATED_FIELDS
def test_run_of_populated_continuation_lines_is_masked_once_in_bounded_memory(
    first: str, masked_first: str, own_line: bool, ending: str, line: str, size_kib: int,
) -> None:
    # The continuation repeat is a repeated group around a repeated group: both possessive, so
    # a field of many lines is read once and no state is saved for each line.
    lines = line * (size_kib * KIB // len(line))
    after = {
        "unindented": "\nX-Public: keepme\n\nbody=public",
        "blank-line": "\r\n\r\n body=public",
        "indentation-only": "\n \t" * (size_kib * KIB // 3) + "\nX-Public: keepme",
        "eof": "",
    }[ending]
    text = f"{first}{lines}{after}"
    # Set-Cookie keeps the line end and indentation before its first continuation line.
    own = line[: len(line) - len(line.lstrip())] + MASK if own_line else ""
    started = time.perf_counter()
    result, peak = _peak_bytes(mask_text, text)
    sensitive = private_metadata_is_sensitive(text)
    assert time.perf_counter() - started < 0.5  # traced; milliseconds measured
    assert result == f"{masked_first}{own}{after}"
    assert sensitive is True
    assert peak < 8 * len(text), f"{peak / len(text):.1f} bytes for each character"


@pytest.mark.parametrize("size_kib", [64, 512])
@pytest.mark.parametrize("text_of", [
    lambda size: "\r" * size,
    lambda size: "Cookie:\r" * (size // 8),
    lambda size: "- Plan: Basic\n  Includes storage.\n" * (size // 34),
    lambda size: "Bearer" + " " * size + "\n next",
], ids=["crs", "empty-cookie-lines", "basic-list", "bearer-gap"])
def test_public_text_of_many_cr_lines_or_scheme_words_is_scanned_in_linear_time(
    text_of: object, size_kib: int,
) -> None:
    # Every CR is a line start now, and the scheme rule fails on every line of the list.
    text = text_of(size_kib * KIB)  # type: ignore[operator]
    started = time.perf_counter()
    result, peak = _peak_bytes(mask_text, text)
    sensitive = private_metadata_is_sensitive(text)
    assert time.perf_counter() - started < 0.5  # traced; milliseconds measured
    assert result == text
    assert sensitive is False
    assert peak < 8 * len(text), f"{peak / len(text):.1f} bytes for each character"


@pytest.mark.parametrize("size_kib", [64, 512])
@pytest.mark.parametrize("fold", ["\r\n ", "\n\t", "\n name"], ids=["crlf", "lf", "name-parts"])
@pytest.mark.parametrize("ending", ["pair", "unindented", "blank-line", "semicolon", "eof"])
def test_run_of_continuation_lines_in_a_set_cookie_name_is_read_once_in_bounded_memory(
    ending: str, fold: str, size_kib: int,
) -> None:
    # The folds inside the cookie name are a possessive repeated group like the other two: read
    # once whether the `=` follows them or not, with no state saved for each line.
    head = "Set-Cookie: theme" + fold * (size_kib * KIB // len(fold))
    after = {
        "pair": f"\n ={TOKEN}; Secure\nX-Public: keepme",
        "unindented": f"\n={TOKEN}",
        "blank-line": f"\n\n ={TOKEN}",
        "semicolon": f"\n ; a={TOKEN}",
        "eof": "",
    }[ending]
    text = head + after
    expected = f"{head}\n ={MASK}; Secure\nX-Public: keepme" if ending == "pair" else text
    started = time.perf_counter()
    result, peak = _peak_bytes(mask_text, text)
    sensitive = private_metadata_is_sensitive(text)
    assert time.perf_counter() - started < 0.5  # traced; milliseconds measured
    assert result == expected
    assert sensitive is (ending == "pair")
    assert peak < 8 * len(text), f"{peak / len(text):.1f} bytes for each character"

# --- Bounded memory ---------------------------------------------------------------------------


@pytest.mark.parametrize("fill", [" ", "\t", "\r"], ids=["spaces", "tabs", "crs"])
@pytest.mark.parametrize("name", ["Cookie", "Set-Cookie"])
def test_512_kib_trailing_run_on_a_header_line_is_masked_in_bounded_memory(
    name: str, fill: str,
) -> None:
    run = fill * (512 * KIB)
    text = f"{name}: sid={TOKEN}{run}\r\nX-Public: keepme\r\n"
    started = time.perf_counter()
    masked, peak = _peak_bytes(mask_text, text)
    assert time.perf_counter() - started < 2.0  # traced; 0.1 s measured
    # Spaces and tabs are value up to the line end; a CR ends the line, so a run of them is a
    # run of empty lines and is kept.
    kept = run if fill == "\r" else ""
    pair = "" if name == "Cookie" else "sid="
    assert masked == f"{name}: {pair}{MASK}{kept}\r\nX-Public: keepme\r\n"
    # At most a few copies of the text (1 MiB measured); a state per character was 77 MiB in
    # har_sanitize for the same line.
    assert peak < 8 * len(text), f"{peak / len(text):.1f} bytes for each character"


@pytest.mark.parametrize(("text", "masked"), [
    ('{"token": "' + "\\a" * (256 * KIB) + '", "next": "public"}',
     '{"token": "' + MASK + '", "next": "public"}'),
    ('{"cookie": "' + "a" * (512 * KIB) + '", "next": "public"}',
     '{"cookie": "' + MASK + '", "next": "public"}'),
    ('{"auth_context_id": "' + "\\a" * (256 * KIB) + '", "next": "public"}',
     '{"auth_context_id": "' + MASK + '", "next": "public"}'),
    ('{"auth_context_id": "' + "a" * (512 * KIB) + '", "next": "public"}',
     '{"auth_context_id": "' + MASK + '", "next": "public"}'),
], ids=["pair-escapes", "pair-plain", "context-escapes", "context-plain"])
def test_512_kib_quoted_secret_value_is_masked_in_bounded_memory(text: str, masked: str) -> None:
    # A repeated group saved a state per repetition: 48 MiB for the escapes and 94 MiB for the
    # plain context value (CPython 3.12), a MemoryError under RLIMIT_AS 128 MiB.
    result, peak = _peak_bytes(sanitize_output_text, text)
    assert result == masked
    assert peak < 8 * len(text), f"{peak / len(text):.1f} bytes for each character"


@pytest.mark.parametrize(("text", "masked"), [
    (r'{"token": "a\"b\\", "next": "public"}', '{"token": "' + MASK + '", "next": "public"}'),
    (r'{"password" : "p\\\"w", "n": 1}', '{"password" : "' + MASK + '", "n": 1}'),
    (r'{"auth_context_id": "se\"cret", "n": 1}', '{"auth_context_id": "' + MASK + '", "n": 1}'),
    ('{"auth_context_id": "ctx-12", "n": 1}', '{"auth_context_id": "ctx-12", "n": 1}'),
    # Unterminated: no string to mask, as it was.
    (r'"token": "a\"b', r'"token": "a\"b'),
    ('"note": "public"', '"note": "public"'),
], ids=["escapes", "escaped-backslash", "context", "public-handle", "unterminated", "public"])
def test_quoted_secret_value_is_read_to_its_closing_quote(text: str, masked: str) -> None:
    assert sanitize_output_text(text) == masked


# --- The Markdown pass reads its lines one at a time -----------------------------------------


@pytest.mark.parametrize("text", [
    "",
    "one line",
    "a\nb\r\nc\rd\r\r\n\n",
    "\r\n\r\n",
    "form\x0cfeed\x0bvt\x1cfs\x1dgs\x1ers\x85nel\u2028ls\u2029ps",
    "- 대상: /home/alice/a\x0c- 대상: /home/alice/b\u2028saved to /home/alice/c\n",
    " \n\t\r \x0c \u2028 x \n",
], ids=["empty", "no-eol", "mixed", "blank", "splitlines-eols", "evidence", "blanks"])
def test_markdown_line_pass_splits_where_splitlines_does(text: str) -> None:
    # The lines were `str.splitlines(keepends=True)`; the lazy pass must give the same ones, so
    # that the same lines are evidence lines and the same paths are removed.
    from base_harness.redaction import _iter_lines

    assert list(_iter_lines(text)) == text.splitlines(keepends=True)
    assert _markdown(text) == "".join(
        _markdown(line) for line in text.splitlines(keepends=True)
    )


_LIMITED_MARKDOWN = textwrap.dedent('''
    import resource, sys, time
    limit = 128 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    from base_harness.redaction import MASK, sanitize_output_markdown
    from base_harness.types import (
        EngineRunResult, EngineStopReason, ExplorationState, ObjectiveSpec, RunLifecycleStatus,
    )
    head, value, masked = sys.argv[1:4]
    folds = "\\n " * (2 * 1024 * 1024)
    before, after = "## Request\\n", "\\nX-Public: keepme\\n\\nsaved to /home/alice/run/out.txt\\n"
    result = EngineRunResult(
        "framing-limit", ObjectiveSpec("Inspect stored fixture"), RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED, ExplorationState(run_id="framing-limit"),
    )
    started = time.perf_counter()
    clean = sanitize_output_markdown(before + head + folds + value + after, result)
    elapsed = time.perf_counter() - started
    expected = before + head + folds + masked.replace("MASK", MASK)
    expected += "\\nX-Public: keepme\\n\\nsaved to [path]\\n"
    assert clean == expected, (len(clean), len(expected), clean[:40], clean[-80:])
    print(f"{elapsed:.3f}")
''')


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="RLIMIT_AS is enforced on Linux")
@pytest.mark.parametrize(("head", "value", "masked"), [
    ("Cookie:", f"sid={TOKEN}", "MASK"),
    ("Cookie:", TOKEN, "MASK"),
    ("X-Api-Key: ", TOKEN, "MASK"),
    ("Set-Cookie:", f"theme={TOKEN}; Secure", "theme=MASK; Secure"),
    ("Set-Cookie: theme", f"={TOKEN}; Secure", "=MASK; Secure"),
], ids=["cookie", "cookie-plain", "api-key", "set-cookie", "set-cookie-name-fold"])
def test_markdown_masks_a_value_after_4_mib_of_folds_under_128_mib_address_space(
    head: str, value: str, masked: str,
) -> None:
    # `splitlines` held 2M line objects at once and the list of sanitized lines 2M more: a
    # MemoryError under RLIMIT_AS 128 MiB (gpt-6.2-astra 13A R4). The limit is set in a child
    # process, where it bounds the interpreter and the import as well.
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    done = subprocess.run(
        [sys.executable, "-c", _LIMITED_MARKDOWN, head, value, masked],
        capture_output=True, text=True, timeout=120, env=env, check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    assert float(done.stdout) < 10.0  # 4 MiB, 2M lines; 0.3 s measured
