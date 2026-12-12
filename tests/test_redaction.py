"""Multipart/form-data body redaction (Iter41 Astra 6.2 integrated review BLOCK).

Contract owner: `base_harness.redaction` (`public_transaction` -> `redact_traffic_record`),
which every durable `TrafficStore.append` and every public report copy goes through. What a
user would see if it broke: a password, token or CSRF value typed into a browser form and sent
as `multipart/form-data` is published in `traffic_entries.record_json` and in reports, while
the same value sent URL-encoded is masked.

Expected bodies come from the fixture text written here, with the synthetic secret replaced
by the literal mask; the sensitive-name predicate is the one shared with JSON and URL-encoded
bodies (`is_sensitive_name`), so every rejected case is paired with a kept control field
(and a non-sensitive form left byte for byte), which an always-mask implementation fails.
"""

from __future__ import annotations

import email
import email.policy
import json
import shutil
import sqlite3
import tracemalloc

import pytest

from base_harness.redaction import (
    MASK,
    harvest_record_secrets,
    is_sensitive_name,
    mask_text,
    public_transaction,
    sanitize_output,
)
from base_harness.traffic import TrafficStore

SECRET = "SynthPw-7c41e9b2"  # synthetic, never a real credential
TITLE = "Quarterly inquiry"
CONTENT = "first line\r\nsecond line -- not a delimiter\r\n--almost a delimiter"
BOUNDARY = "----WebKitFormBoundary7MA4YWxkTrZu0gW"
URL = "https://shop.example/api/inquiries"


def _form(*parts: tuple[str, str], boundary: str = BOUNDARY, eol: str = "\r\n",
          close: bool = True) -> str:
    """A browser-shaped body from (Content-Disposition parameters and extra headers, value)."""
    out = ""
    for headers, value in parts:
        out += f"--{boundary}{eol}Content-Disposition: form-data; {headers}{eol}{eol}{value}{eol}"
    return out + (f"--{boundary}--{eol}" if close else "")


def _record(body: str, content_type: str | None, *, response: str = "") -> dict:
    headers = [{"name": "Content-Type", "value": content_type}] if content_type else []
    record = {
        "transaction_id": "tx-multipart",
        "request": {"method": "POST", "url": URL, "headers": headers, "body": {"text": body}},
    }
    if response:
        record["response"] = {"status": 200, "headers": [], "body": {"text": response}}
    return record


def _public_body(body: str, content_type: str | None = None) -> str:
    if content_type is None:
        content_type = f"multipart/form-data; boundary={BOUNDARY}"
    return public_transaction(_record(body, content_type), "run-1")["request"]["body"]["text"]


SENSITIVE_NAMES = (
    "password", "passwd", "token", "secret", "csrf", "csrf_token", "_csrf", "api_key",
    "apiKey", "sessionid", "client_secret", "newPassword", "X-XSRF-TOKEN",
)


def test_sensitive_names_are_the_shared_predicate():
    # The fixture names are sensitive and the controls are not under the one predicate used
    # for JSON keys and URL-encoded names, so this file tests the multipart reading only.
    assert all(is_sensitive_name(name) for name in SENSITIVE_NAMES)
    assert not any(is_sensitive_name(name) for name in ("title", "content", "username"))


@pytest.mark.parametrize("name", SENSITIVE_NAMES)
def test_multipart_sensitive_field_is_masked_like_urlencoded(name):
    body = _form(('name="title"', TITLE), (f'name="{name}"', SECRET), ('name="content"', CONTENT))
    public = _public_body(body)
    assert public == body.replace(SECRET, MASK)
    assert SECRET not in public and TITLE in public and CONTENT in public

    # URL-encoded control with the same fields: the behaviour the multipart body must match.
    encoded = f"title=Quarterly&{name}={SECRET}&content=hello"
    control = _public_body(encoded, "application/x-www-form-urlencoded")
    assert control == f"title=Quarterly&{name}={MASK}&content=hello"


def test_non_sensitive_form_is_published_byte_for_byte():
    body = _form(
        ('name="title"', TITLE), ('name="username"', "alice"), ('name="content"', CONTENT),
        ('name="attachment"; filename="notes.txt"\r\nContent-Type: text/plain', "line one"),
    )
    assert _public_body(body) == body


def test_traffic_store_round_trip_publishes_no_secret(tmp_path):
    body = _form(('name="title"', TITLE), ('name="password"', SECRET), ('name="content"', CONTENT))
    response = f"<p>Saved {TITLE}</p><!-- echoed: {SECRET} -->"
    record = _record(body, f"multipart/form-data; boundary={BOUNDARY}", response=response)
    origin = tmp_path / "origin"
    origin.mkdir()
    with TrafficStore(origin / "run.sqlite3") as store:
        entry = store.append(run_id="run-1", worker_run_id="w-1", record=record)
        assert SECRET not in json.dumps(entry.record)

    # The closed database, copied away from its folder and read by plain SQLite.
    detached = tmp_path / "detached"
    shutil.copytree(origin, detached)
    for path in detached.iterdir():
        assert SECRET.encode() not in path.read_bytes(), path.name
    conn = sqlite3.connect(f"file:{detached / 'run.sqlite3'}?mode=ro", uri=True)
    try:
        rows = conn.execute("SELECT * FROM traffic_entries").fetchall()
        (record_json,) = conn.execute("SELECT record_json FROM traffic_entries").fetchone()
    finally:
        conn.close()
    assert len(rows) == 1
    assert all(SECRET not in str(column) for column in rows[0])
    stored = json.loads(record_json)
    assert stored["request"]["body"]["text"] == body.replace(SECRET, MASK)
    assert stored["response"]["body"]["text"] == response.replace(SECRET, MASK)

    with TrafficStore(detached / "run.sqlite3", read_only=True) as reader:
        again = reader.get("run-1", "w-1", "tx-multipart")
        assert again is not None and json.loads(json.dumps(again.record)) == stored


@pytest.mark.parametrize(
    ("content_type", "boundary", "disposition"),
    [
        # Case-insensitive media type, parameter name and part header.
        ("Multipart/Form-Data; BOUNDARY=" + BOUNDARY, BOUNDARY,
         'content-disposition: FORM-DATA; NAME="Password"'),
        # A quoted boundary holding tspecials, after another parameter.
        ('multipart/form-data; charset=utf-8; boundary="b:o/u=n?d a(r)y"', "b:o/u=n?d a(r)y",
         'Content-Disposition: form-data; name="password"'),
        # A quoted boundary with a quoted-pair.
        ('multipart/form-data; boundary="quo\\ted"', "quoted",
         'Content-Disposition: form-data; name="password"'),
        # Blanks around the colon and the parameters.
        ("multipart/form-data;boundary=" + BOUNDARY, BOUNDARY,
         'CONTENT-DISPOSITION :form-data ;name = "password" '),
    ],
)
def test_header_spelling_variants(content_type, boundary, disposition):
    body = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="title"\r\n\r\n{TITLE}\r\n'
        f"--{boundary}\r\n{disposition}\r\n\r\n{SECRET}\r\n--{boundary}--\r\n"
    )
    assert _public_body(body, content_type) == body.replace(SECRET, MASK)


@pytest.mark.parametrize(
    "parameters",
    [
        'name="pass\\word"',  # backslash-unescaped by the server: "password"
        'name="api\\_key"',
        "name=token",  # unquoted
        "name*=UTF-8''pass%77ord",  # RFC 2231
        'name="pass%77ord"',  # percent-encoded
        'name="=?utf-8?B?cGFzc3dvcmQ=?="',  # RFC 2047 "password"
        'name="title"; name="password"',  # two names: either may win
        'name="x\\"; name=\\"password"',  # a quote one reader escapes and another does not
        'name="password"; filename="secret.txt"',  # a file part named like a credential
    ],
)
def test_escaped_encoded_and_ambiguous_names_fail_closed(parameters):
    body = _form(('name="title"', TITLE), (parameters, SECRET), ('name="content"', CONTENT))
    assert _public_body(body) == body.replace(SECRET, MASK)


def test_filename_alone_is_not_a_field_name():
    body = _form(('name="upload"; filename="password.txt"', "plain text"), ('name="title"', TITLE))
    assert _public_body(body) == body


def test_lf_framing_and_missing_or_mismatched_content_type():
    body = _form(('name="title"', TITLE), ('name="password"', SECRET), eol="\n")
    expected = body.replace(SECRET, MASK)
    assert _public_body(body) == expected
    assert _public_body(body, "") == expected  # no Content-Type: the body alone is read
    assert _public_body(body, "multipart/form-data; boundary=other") == expected
    assert _public_body(body, "text/plain") == expected


def test_secret_value_with_dash_lines_and_fake_delimiters_is_masked_whole():
    value = f"{SECRET}\r\n--{BOUNDARY}-not\r\n--x\r\n{SECRET}-tail"
    body = _form(('name="title"', TITLE), ('name="password"', value), ('name="content"', CONTENT))
    public = _public_body(body)
    assert public == body.replace(value, MASK)
    assert _public_body(body, "") == public  # read from the body alone, the same result


def test_empty_sensitive_value_is_marked_masked():
    body = _form(('name="password"', ""), ('name="title"', TITLE))
    assert _public_body(body) == body.replace('"password"\r\n\r\n', f'"password"\r\n\r\n{MASK}')


@pytest.mark.parametrize(
    "body",
    [
        # Cut short inside the secret: no closing delimiter.
        f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="title"\r\n\r\n{TITLE}\r\n'
        f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="password"\r\n\r\n{SECRET}',
        # Cut short inside the part headers: no blank line before the value.
        f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="password"\r\n{SECRET}\r\n'
        f"--{BOUNDARY}--\r\n",
        # A part header line folded inside the name parameter.
        f'--{BOUNDARY}\r\nContent-Disposition: form-data;\r\n name="password"\r\n\r\n{SECRET}\r\n'
        f"--{BOUNDARY}--\r\n",
        # A preamble and a part smuggled after the closing delimiter.
        f'preamble\r\n--{BOUNDARY}\r\nContent-Disposition: form-data; name="title"\r\n\r\n'
        f'{TITLE}\r\n--{BOUNDARY}--\r\nContent-Disposition: form-data; name="token"\r\n\r\n'
        f"{SECRET}\r\n",
    ],
)
def test_malformed_or_truncated_forms_fail_closed(body):
    for content_type in (f"multipart/form-data; boundary={BOUNDARY}", ""):
        public = _public_body(body, content_type)
        assert SECRET not in public
        assert MASK in public


def test_truncated_form_keeps_fields_before_the_cut():
    body = _form(('name="title"', TITLE), ('name="password"', SECRET), close=False)[:-2]
    assert _public_body(body) == body.replace(SECRET, MASK)


def test_sensitive_part_header_and_nested_values_are_masked():
    nested = json.dumps({"note": "kept", "password": SECRET})
    body = _form(
        ('name="title"\r\nX-Secret-Key: ' + SECRET, TITLE),
        ('name="meta"\r\nContent-Type: application/json', nested),
        ('name="inner"\r\nContent-Type: application/x-www-form-urlencoded', f"a=1&token={SECRET}"),
    )
    public = _public_body(body)
    assert SECRET not in public
    assert TITLE in public and '"note": "kept"' in public and "a=1&token=" + MASK in public


def test_short_secret_masked_structurally_and_long_one_harvested_for_echoes():
    short = _form(('name="pin_password"', "1234"), ('name="title"', TITLE))
    assert _public_body(short) == short.replace("\r\n1234\r\n", f"\r\n{MASK}\r\n")

    body = _form(('name="title"', TITLE), ('name="password"', SECRET))
    record = _record(body, f"multipart/form-data; boundary={BOUNDARY}")
    assert SECRET in harvest_record_secrets([record])
    echoed = public_transaction(
        _record(body, f"multipart/form-data; boundary={BOUNDARY}", response=f"hi {SECRET}"),
        "run-1",
    )
    assert echoed["response"]["body"]["text"] == f"hi {MASK}"


def test_multipart_in_free_text_and_reports_is_masked():
    body = _form(('name="title"', TITLE), ('name="password"', SECRET))
    dump = (
        f"POST /api/inquiries HTTP/1.1\r\nHost: shop.example\r\n"
        f"Content-Type: multipart/form-data; boundary={BOUNDARY}\r\n\r\n{body}"
    )
    assert mask_text(dump) == dump.replace(SECRET, MASK)
    assert SECRET not in sanitize_output({"tool_output": dump})["tool_output"]
    assert SECRET not in json.dumps(sanitize_output(_record(body, None)))


def test_mask_text_leaves_prose_and_non_sensitive_forms_alone():
    prose = "Use Content-Disposition: attachment to download."
    assert mask_text(prose) == prose
    body = _form(('name="title"', TITLE), ('name="content"', CONTENT))
    assert mask_text(body) == body


def test_many_parts_stay_linear():
    parts = [(f'name="f{i}"', "v") for i in range(20_000)] + [('name="password"', SECRET)]
    body = _form(*parts)
    public = _public_body(body)
    assert SECRET not in public and public.count(MASK) == 1


def test_dense_sensitive_form_in_free_text_is_masked_in_bounded_memory():
    # 512 KiB of one-character token fields, each read by the framed and the loose pass: the
    # public text pass keeps a few copies of the text, never a state per character
    # (the bound `tests/test_redaction_framing.py` holds `sanitize_output_text` to).
    part = "--b\nContent-Disposition: form-data; name=token\n\nv\n"
    text = part * (512 * 1024 // len(part)) + "--b--\n"
    tracemalloc.start()
    try:
        masked = mask_text(text)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert masked == text.replace("\n\nv\n", f"\n\n{MASK}\n")
    assert peak < 8 * len(text), f"{peak / len(text):.1f} bytes for each character"


def _detached_store_record(tmp_path, record: dict) -> dict:
    """`record` appended to a TrafficStore, then read back from a detached copy of the closed DB.

    Every file of the copy is checked for the synthetic secret's bytes, and the row read by plain
    SQLite must equal the one the read-only store returns."""
    origin = tmp_path / "origin"
    origin.mkdir()
    with TrafficStore(origin / "run.sqlite3") as store:
        store.append(run_id="run-1", worker_run_id="w-1", record=record)
    detached = tmp_path / "detached"
    shutil.copytree(origin, detached)
    for path in detached.iterdir():
        assert SECRET.encode() not in path.read_bytes(), path.name
    conn = sqlite3.connect(f"file:{detached / 'run.sqlite3'}?mode=ro", uri=True)
    try:
        (record_json,) = conn.execute("SELECT record_json FROM traffic_entries").fetchone()
    finally:
        conn.close()
    stored = json.loads(record_json)
    with TrafficStore(detached / "run.sqlite3", read_only=True) as reader:
        again = reader.get("run-1", "w-1", "tx-multipart")
        assert again is not None and json.loads(json.dumps(again.record)) == stored
    return stored


# RFC 2231 continuations: one name split into ordered segments, each of which alone is not
# a sensitive name (asserted below), so only the reassembled name can be.
CONTINUED_NAMES = (
    'name*0="pass"; name*1="word"',  # quoted segments
    "name*0=pass; name*1=word",  # unquoted segments
    "name*0*=utf-8''pass%77; name*1*=ord",  # extended segments, charset on the first
    "name*0*=utf-8''api%5F; name*1=key",  # extended then plain
    'name*1="word"; name*0="pass"',  # out of order: the index orders them
    "name*0*=UTF-8'en'to; name*1*=k%65n",
)


@pytest.mark.parametrize("parameters", CONTINUED_NAMES)
def test_rfc2231_continued_name_is_reassembled_before_the_check(parameters, tmp_path):
    assert not any(is_sensitive_name(piece) for piece in ("pass", "word", "api_", "key", "to"))
    body = _form(('name="title"', TITLE), (parameters, SECRET), ('name="content"', CONTENT))
    expected = body.replace(SECRET, MASK)
    assert _public_body(body) == expected
    assert mask_text(body) == expected  # free text: boundary sniffed, no Content-Type

    record = _record(body, f"multipart/form-data; boundary={BOUNDARY}")
    assert _detached_store_record(tmp_path, record)["request"]["body"]["text"] == expected


def test_rfc2231_continued_non_sensitive_name_is_kept():
    # The allow control: reassembly reads the name, it does not mask every continued field.
    body = _form(('name*0="ti"; name*1="tle"', TITLE), ("name*0*=utf-8''con; name*1=tent", CONTENT))
    assert _public_body(body) == body
    assert mask_text(body) == body


def test_malformed_part_value_is_harvested_alone_for_a_standalone_echo(tmp_path):
    # No blank line ends the part headers: the framed reading masks the whole part and the
    # loose one the line after the header, so the merged masked span is a superset of the value.
    # The value alone must still be harvested, or a response that echoes it stays public.
    body = (
        f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="title"\r\n\r\n{TITLE}\r\n'
        f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="password"\r\n{SECRET}\r\n'
        f"--{BOUNDARY}--\r\n"
    )
    response = f"<p>Saved {TITLE}</p><!-- echoed: {SECRET} -->"
    record = _record(body, f"multipart/form-data; boundary={BOUNDARY}", response=response)
    assert SECRET in harvest_record_secrets([record])

    public = public_transaction(record, "run-1")
    assert SECRET not in public["request"]["body"]["text"]
    assert TITLE in public["request"]["body"]["text"]
    assert public["response"]["body"]["text"] == response.replace(SECRET, MASK)

    stored = _detached_store_record(tmp_path, record)
    assert stored["response"]["body"]["text"] == response.replace(SECRET, MASK)
    assert stored["request"]["body"]["text"] == public["request"]["body"]["text"]


def _stdlib_name(header_line: str) -> str:
    """The `name` Python's stdlib MIME parser (`email.policy.default`) reads from one header."""
    message = email.message_from_string(f"{header_line}\r\n\r\n", policy=email.policy.default)
    field, _, _ = header_line.partition(":")
    return str(message.get_param("name", header=field.strip()))


# RFC 2045/5322 comments in unquoted (and after quoted) continuation segments. Each one is read
# as a sensitive name by the stdlib, while its segments joined with the comments kept are not.
COMMENTED_CONTINUED_NAMES = (
    "name*0=pass(c); name*1=word",
    "name*0=pass(comment); name*1=word",
    "name*0=(c)pass; name*1=(x)word",
    'name*0="pass"(c); name*1=word',
    "name*0=pass(a(nested)b); name*1=word",
    "name*0=pass(a\\)b); name*1=word",  # a quoted-pair inside the comment
)


@pytest.mark.parametrize("parameters", COMMENTED_CONTINUED_NAMES)
def test_rfc2231_continuation_with_mime_comment_is_masked(parameters, tmp_path):
    assert is_sensitive_name(_stdlib_name(f"Content-Disposition: form-data; {parameters}"))
    joined = "".join(segment.split("=", 1)[1].strip() for segment in parameters.split(";"))
    assert not is_sensitive_name(joined)
    body = _form(('name="title"', TITLE), (parameters, SECRET), ('name="content"', CONTENT))
    expected = body.replace(SECRET, MASK)
    assert _public_body(body) == expected
    assert mask_text(body) == expected  # free text: boundary sniffed, no Content-Type

    record = _record(body, f"multipart/form-data; boundary={BOUNDARY}")
    assert _detached_store_record(tmp_path, record)["request"]["body"]["text"] == expected


def test_rfc2231_continuation_with_mime_comment_keeps_non_sensitive_names():
    body = _form(("name*0=ti(c); name*1=tle", TITLE), ("name*0=con(note); name*1=tent", CONTENT))
    assert _public_body(body) == body
    assert mask_text(body) == body


def _raw_form(*parts: tuple[str, str]) -> str:
    """A body from (whole part header block, value): headers written as given, CRLF framed."""
    out = "".join(f"--{BOUNDARY}\r\n{headers}\r\n\r\n{value}\r\n" for headers, value in parts)
    return out + f"--{BOUNDARY}--\r\n"


SENSITIVE_DISPOSITION = "Content-Disposition: form-data; name*0=pass; name*1=word"
# Another header of the same part with continuation segments of its own: read together with
# the Content-Disposition segments they hide the name (`passwordz`, `passyz`, `xyz`).
OTHER_SEGMENTED_HEADERS = (
    "Content-Type: text/plain; name*0=x; name*1=y; name*2=z",
    "Content-Disposition: form-data; name*1=y; name*2=z",
)


@pytest.mark.parametrize("other", OTHER_SEGMENTED_HEADERS)
@pytest.mark.parametrize("disposition_first", [False, True])
def test_rfc2231_continuations_are_read_per_header(other, disposition_first, tmp_path):
    assert is_sensitive_name(_stdlib_name(SENSITIVE_DISPOSITION))
    assert not is_sensitive_name(_stdlib_name(other))
    headers = [other, SENSITIVE_DISPOSITION]
    if disposition_first:
        headers.reverse()
    body = _raw_form(
        ('Content-Disposition: form-data; name="title"', TITLE),
        ("\r\n".join(headers), SECRET),
        ('Content-Disposition: form-data; name="content"', CONTENT),
    )
    expected = body.replace(SECRET, MASK)
    assert _public_body(body) == expected
    assert mask_text(body) == expected

    record = _record(body, f"multipart/form-data; boundary={BOUNDARY}")
    assert _detached_store_record(tmp_path, record)["request"]["body"]["text"] == expected


def test_rfc2231_segments_of_distinct_headers_are_not_joined():
    # The allow control: `pass` in one header and `word` in another form no name any parser
    # reads from a single header, so the field is published.
    headers = (
        "Content-Type: text/plain; name*0=pass\r\n"
        "Content-Disposition: form-data; name*0=x; name*1=word"
    )
    assert not any(is_sensitive_name(_stdlib_name(line)) for line in headers.split("\r\n"))
    body = _raw_form((headers, TITLE), ('Content-Disposition: form-data; name="content"', CONTENT))
    assert _public_body(body) == body


def test_long_filename_keeps_plain_fields_and_masks_sensitive_fields():
    filename = "a" * 8704
    body = _form(
        (f'name="title"; filename="{filename}"', TITLE),
        (f'name="password"; filename="{filename}"', SECRET),
        ("name=file; filename*=UTF-8''" + "%ED%95%9C" * 1000, CONTENT),
    )
    assert _public_body(body) == body.replace(SECRET, MASK)


@pytest.mark.parametrize(
    "parameters",
    [
        'name="title" (comment)',
        'name="title"; name*0=fi; name*1=le',
        'name="=?utf-8?Q?title?="',
        'name="title"; NAME=file',
        'name="title"extra',
        'filename="file.txt"',
        'filename="file; name=title; other.txt"',
        "x=other",
    ],
)
def test_oversized_header_without_one_clear_name_fails_closed(parameters):
    padding = "a" * 8704
    body = _form((f'{parameters}; x="{padding}"', SECRET), ('name="title"', TITLE))
    assert _public_body(body) == body.replace(SECRET, MASK)


@pytest.mark.parametrize("padding_size", [0, 8192])
def test_sensitive_continued_name_inside_filename_is_masked(padding_size):
    padding = "a" * padding_size
    parameters = f'name="title"; filename="x; name*0=pass; name*1=word; {padding}"'
    body = _form((parameters, SECRET), ('name="title"', TITLE))
    assert _public_body(body) == body.replace(SECRET, MASK)


def test_header_line_too_long_for_the_stdlib_reading_fails_closed():
    # The stdlib parameter parser is quadratic in the number of segments of one header.
    padding = "; ".join(f"name*{index}=a" for index in range(1, 800))
    body = _raw_form(
        ('Content-Disposition: form-data; name="title"', TITLE),
        (f"Content-Disposition: form-data; name*0=t; {padding}", CONTENT),
    )
    assert _public_body(body) == body.replace(CONTENT, MASK)


def test_rfc2231_segments_of_headers_split_by_a_bare_cr_are_not_joined():
    # The allow control under a bare CR: the stdlib parser (and any server that ends a header
    # line at CR) reads two headers here, so `pass` and `word` never form one name and the
    # benign field is published. Read as one LF-ended line, the segments would join to
    # `password` and mask the field.
    headers = (
        "Content-Type: text/plain; name*0=pass\r"
        "Content-Disposition: form-data; name*0=x; name*1=word"
    )
    assert not any(is_sensitive_name(_stdlib_name(line)) for line in headers.split("\r"))
    body = _raw_form((headers, TITLE), ('Content-Disposition: form-data; name="content"', CONTENT))
    assert _public_body(body) == body
    assert mask_text(body) == body


def test_header_line_byte_guard_counts_the_whole_unfolded_line():
    # Only the stdlib reading can clear a commented name at the limit. Count the field
    # and colon, count UTF-8 bytes, and unfold the continuation before measuring.
    head = 'Content-Disposition: form-data; name="title" (comment); x="한'
    padding = "a" * (8192 - len(head.encode("utf-8")) - 1)
    limit = (head + padding + '"').replace("; x=", ";\r\n x=")
    over = limit[:-1] + 'a"'
    assert len(over.replace("\r\n", "").encode("utf-8")) == 8193
    assert len(over.partition(":")[2].encode("utf-8")) < 8192
    title = ('Content-Disposition: form-data; name="title"', TITLE)
    over_body = _raw_form(title, (over, CONTENT))
    assert _public_body(over_body) == over_body.replace(CONTENT, MASK)
    limit_body = _raw_form(title, (limit, CONTENT))
    assert _public_body(limit_body) == limit_body
