"""Stored XSS writes in a multipart/form-data body (Iter41 BUG-18).

Contract owner: `xss_probe_plan` (mode stored, POST) and the strict multipart reader it
shares with `xss_verify_stored_flow`. What a user would see if it broke: a stored write
endpoint such as `POST /api/inquiries` (title/body plus an optional attachment) is never
probed (`probes: 0`), or a probe write changes a sibling field, a file part or the
boundary framing, or a credential field or file part becomes a probe target.

Expected bodies come from the fixture text written here (the recorded template with the
marker replaced by the fixed canary literal), and the sent body is read back with the
standard library's MIME parser, not with the code under test.
"""

from __future__ import annotations

import json
from email import policy
from email.parser import BytesParser
from typing import Any

import httpx
import pytest
from jsonschema import Draft202012Validator

from base_harness.config import ToolLimits
from base_harness.tools.builtin.common.http import send_recorded
from base_harness.tools.builtin.common.multipart_form import (
    multipart_boundary,
    parse_multipart,
    replace_text_field,
)
from base_harness.tools.builtin.oracle.baseline import (
    BaselineError,
    BaselineRequest,
    resolve_baseline,
)
from base_harness.tools.builtin.oracle.catalog import ORACLE_KINDS
from base_harness.tools.builtin.xss.probe_plan import xss_probe_plan_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

MARKER = "MARKER_XSS_2468"
ORIGIN = "https://shop.example"
READ = ORIGIN + "/inquiries"
WRITE = ORIGIN + "/api/inquiries"
PROBE = "__xss_probe_abcdef012345"
# The stored canary for the fixed id factory below, written out literally.
CANARY = '<img src="data:image/png;base64,AA" onerror="window.__xss_probe_abcdef012345=1">'
BOUNDARY = "----WebKitFormBoundary7MA4YWxkTrZu0gW"
CONTENT_TYPE = "multipart/form-data; boundary=" + BOUNDARY
ATTACHMENT = "line one\r\nline two -- not a delimiter\r\n"


def _form(*parts: tuple[str, str, str], boundary: str = BOUNDARY) -> str:
    """A browser-shaped multipart body from (part headers after the name, name, value)."""
    out = ""
    for extra, name, value in parts:
        out += (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"{extra}"
            f"\r\n\r\n{value}\r\n"
        )
    return out + f"--{boundary}--\r\n"


FILE_HEADERS = '; filename="notes.txt"\r\nContent-Type: text/plain'
# The accepted form: text fields only, one of them a typed UTF-8 text part.
BODY = _form(
    ("", "title", MARKER),
    ("", "body", "first line\r\nsecond line"),
    ("\r\nContent-Type: text/plain; charset=UTF-8", "category", "general"),
)
# The same form with a file sibling: never replayed (its bytes may be binary, and a text
# record of them is no proof of what was sent).
BODY_WITH_FILE = _form(
    ("", "title", MARKER),
    ("", "body", "first line\r\nsecond line"),
    (FILE_HEADERS, "attachment", ATTACHMENT),
    ("", "category", "general"),
)


def _mime_fields(content_type: str, body: str) -> list[tuple[str, str | None, bytes]]:
    message = BytesParser(policy=policy.HTTP).parsebytes(
        f"Content-Type: {content_type}\r\n\r\n".encode() + body.encode("utf-8"))
    assert message.is_multipart()
    return [
        (part.get_param("name", header="content-disposition"), part.get_filename(),
         part.get_payload(decode=True))
        for part in message.iter_parts()
    ]


def _baseline_read() -> dict[str, Any]:
    return {
        "run_id": "run",
        "transaction_id": "baseline",
        "request": {"method": "GET", "url": READ, "auth_context_id": "", "headers": []},
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "text": "<main>no inquiries</main>",
                     "truncated": False},
        },
        "execution": {"error": None, "timeout": False},
    }


def _plan(
    *, body: str = BODY, content_type: str = CONTENT_TYPE, parameter: str = "title",
    location: str = "multipart_body", write_url: str = WRITE,
    trusted_write: tuple[str, ...] = (WRITE,), auth_context_id: str = "",
    read_headers: list[dict[str, str]] | None = None, mode: str = "stored",
) -> tuple[dict[str, Any], TransactionStore]:
    store = TransactionStore()
    record = _baseline_read()
    record["request"]["auth_context_id"] = auth_context_id
    record["request"]["headers"] = read_headers or []
    store.add("run", record)
    tool = xss_probe_plan_tool(
        store, repeat_safe_targets=(READ,), stored_write_targets=trusted_write,
        id_factory=lambda: "abcdef0123456789",
    )
    arguments: dict[str, Any] = {
        "mode": mode, "marker_call_id": "baseline", "marker": MARKER,
        "parameter": parameter, "input_location": location,
    }
    if mode == "stored":
        arguments.update({
            "stored_write_url": write_url, "stored_write_method": "POST",
            "stored_write_body": body, "stored_write_content_type": content_type,
        })
    output = tool.handler(arguments, ToolContext("run", "plan", frozenset({"baseline"})))
    assert not output.is_error and output.findings == ()
    return json.loads(output.content), store


# --------------------------------------------------------------------------- the reader


def test_reader_keeps_every_other_character_when_one_text_field_changes() -> None:
    assert multipart_boundary(CONTENT_TYPE) == BOUNDARY
    assert multipart_boundary(f'Multipart/Form-Data; boundary="{BOUNDARY}"') == BOUNDARY
    parts = parse_multipart(BODY, BOUNDARY)
    assert parts is not None
    assert [(p.name, p.filename, p.is_text_field, p.value(BODY)) for p in parts] == [
        ("title", None, True, MARKER),
        ("body", None, True, "first line\r\nsecond line"),
        ("category", None, True, "general"),
    ]
    replaced = replace_text_field(BODY, CONTENT_TYPE, "title", MARKER, CANARY)
    assert replaced == BODY.replace(MARKER, CANARY)
    # The reader still reads a file part (so a planner can name why it refuses the form).
    with_file = parse_multipart(BODY_WITH_FILE, BOUNDARY)
    assert with_file is not None
    assert [(p.name, p.filename, p.is_text_field) for p in with_file] == [
        ("title", None, True), ("body", None, True), ("attachment", "notes.txt", False),
        ("category", None, True),
    ]


@pytest.mark.parametrize("content_type", [
    "multipart/form-data",  # no boundary
    "multipart/form-data; boundary=",
    f"multipart/form-data; boundary={BOUNDARY}; boundary=other",
    f"multipart/form-data; boundary={BOUNDARY}; charset=utf-8",
    "multipart/form-data; boundary=has space",
    "multipart/form-data; boundary=" + "x" * 71,
    f"multipart/mixed; boundary={BOUNDARY}",
    f"multipart/form-data; boundary={BOUNDARY}\r\nX-Injected: 1",
    "application/x-www-form-urlencoded",
])
def test_reader_refuses_a_content_type_without_one_valid_boundary(content_type: str) -> None:
    assert multipart_boundary(content_type) is None
    assert replace_text_field(BODY, content_type, "title", MARKER, CANARY) is None


@pytest.mark.parametrize("body", [
    BODY[: BODY.rindex("--" + BOUNDARY + "--")],  # cut before the closing delimiter
    BODY[:-len("--\r\n")],  # closing delimiter without its final "--"
    BODY[: len(BODY) // 2],  # cut inside a part
    "preamble\r\n" + BODY,
    BODY + "epilogue",
    BODY.replace("\r\n", "\n"),  # LF framing
    BODY.replace('name="body"', 'name="body"\r\nContent-Transfer-Encoding: base64'),
    BODY.replace('name="body"', 'name="body"; name="other"'),
    BODY.replace('name="body"', 'name*=UTF-8\'\'body'),
    BODY.replace("first line", f"--{BOUNDARY}inline"),  # the delimiter inside a value
    "",
])
def test_reader_refuses_a_truncated_or_ambiguous_body(body: str) -> None:
    assert parse_multipart(body, BOUNDARY) is None
    assert replace_text_field(body, CONTENT_TYPE, "title", MARKER, CANARY) is None


def test_reader_refuses_a_value_that_would_change_the_framing() -> None:
    assert replace_text_field(
        BODY, CONTENT_TYPE, "title", MARKER, f"x\r\n--{BOUNDARY}--\r\n") is None
    assert replace_text_field(BODY, CONTENT_TYPE, "title", "other", CANARY) is None
    assert replace_text_field(
        BODY_WITH_FILE, CONTENT_TYPE, "attachment", ATTACHMENT, CANARY) is None


# --------------------------------------------------------------------------- xss_probe_plan


def test_multipart_stored_write_replaces_only_the_marked_text_field() -> None:
    result, store = _plan()

    assert (result["plan_status"], result["reason_code"], result["xss_verdict"]) == (
        "approval_required", "XSS_STORED_EXACT_WRITE_APPROVAL_REQUIRED", "REVIEW")
    assert result["input"] == {
        "method": "POST", "location": "multipart_body", "parameter": "title"}
    (probe,) = result["probes"]
    assert probe["template_id"] == "stored_post_multipart_body_img_onerror_variable_v1"
    assert (probe["probe_id"], probe["value"]) == (PROBE, CANARY)
    assert probe["request_tool"] == "http_send"
    expected = BODY.replace(MARKER, CANARY)
    assert BODY.count(MARKER) == 1 and expected != BODY
    # The exact write: the recorded Content-Type with its boundary, and the recorded body
    # with only the title value changed.
    assert probe["request_arguments"] == {
        "url": WRITE, "method": "POST",
        "headers": {"Content-Type": CONTENT_TYPE}, "body": expected,
    }
    assert probe["read_request_arguments"] == {"url": READ, "method": "GET"}
    # As a server's MIME parser reads it: title holds the canary, the sibling fields are
    # the recorded ones, in recorded order.
    assert _mime_fields(CONTENT_TYPE, probe["request_arguments"]["body"]) == [
        ("title", None, CANARY.encode()),
        ("body", None, b"first line\r\nsecond line"),
        ("category", None, b"general"),
    ]
    # Planning is read-only.
    assert store.ids("run") == ["baseline"]


def test_multipart_stored_write_keeps_the_authenticated_context_handoff() -> None:
    result, _ = _plan(auth_context_id="customer")
    (probe,) = result["probes"]
    assert result["plan_status"] == "approval_required"
    assert probe["request_arguments"]["auth_context_id"] == "customer"
    assert probe["read_request_arguments"] == {
        "url": READ, "method": "GET", "auth_context_id": "customer"}


def _sensitive_target() -> str:
    return _form(("", "password", MARKER), ("", "body", "text"))


def _sensitive_sibling() -> str:
    return _form(("", "title", MARKER), ("", "csrf_token", "abc123"))


def _marker_in_file_part() -> str:
    return _form(("", "title", "hello"), (FILE_HEADERS, "attachment", MARKER))


def _marker_in_filename() -> str:
    return _form(
        ("", "title", MARKER), (f'; filename="{MARKER}.txt"', "attachment", "data"))


def _marker_in_sibling() -> str:
    return _form(("", "title", MARKER), ("", "body", "see " + MARKER))


def _repeated_field() -> str:
    return _form(("", "title", MARKER), ("", "title", "second"))


def _marker_inside_value() -> str:
    return _form(("", "title", "prefix " + MARKER))


@pytest.mark.parametrize(("changes", "reason"), [
    ({"content_type": "multipart/form-data"}, "XSS_STORED_MULTIPART_INVALID"),
    ({"content_type": "multipart/form-data; boundary=OtherBoundary123"},
     "XSS_STORED_MULTIPART_INVALID"),
    ({"content_type": "application/x-www-form-urlencoded"}, "XSS_STORED_MULTIPART_INVALID"),
    ({"body": BODY[: BODY.rindex("--" + BOUNDARY + "--")]}, "XSS_STORED_MULTIPART_INVALID"),
    ({"body": BODY.replace("\r\n", "\n")}, "XSS_STORED_MULTIPART_INVALID"),
    ({"body": _marker_in_file_part(), "parameter": "attachment"},
     "XSS_STORED_MULTIPART_FILE_PART_UNSUPPORTED"),
    ({"body": _sensitive_target(), "parameter": "password"}, "XSS_MARKER_INPUT_MISMATCH"),
    ({"body": _marker_in_filename()}, "XSS_STORED_MULTIPART_FILE_PART_UNSUPPORTED"),
    ({"body": _marker_in_sibling()}, "XSS_MARKER_INPUT_MISMATCH"),
    ({"body": _repeated_field()}, "XSS_MARKER_INPUT_MISMATCH"),
    ({"body": _marker_inside_value()}, "XSS_MARKER_INPUT_MISMATCH"),
    ({"parameter": "category"}, "XSS_MARKER_INPUT_MISMATCH"),
    ({"write_url": WRITE + "?title=" + MARKER}, "XSS_MARKER_INPUT_MISMATCH"),
    ({"body": _sensitive_sibling()}, "XSS_STORED_BODY_SECRET_UNSAFE"),
    ({"trusted_write": ()}, "XSS_STORED_WRITE_TARGET_UNTRUSTED"),
    ({"write_url": "https://elsewhere.example/api/inquiries",
      "trusted_write": ("https://elsewhere.example/api/inquiries",)},
     "XSS_STORED_ORIGIN_MISMATCH"),
    ({"read_headers": [{"name": "Cookie", "value": "session=secret"}]},
     "XSS_STORED_AUTH_CONTEXT_UNSUPPORTED"),
])
def test_multipart_stored_write_fails_closed(changes: dict[str, Any], reason: str) -> None:
    """Each case differs from the accepted plan above in one respect."""
    result, store = _plan(**changes)
    assert (result["plan_status"], result["reason_code"]) == ("REVIEW", reason)
    assert result["probes"] == [] and result["xss_verdict"] == "REVIEW"
    assert store.ids("run") == ["baseline"]


def test_multipart_body_is_not_a_reflected_post_location() -> None:
    result, _ = _plan(mode="reflected")
    assert (result["plan_status"], result["reason_code"]) == (
        "REVIEW", "XSS_INVALID_INPUT_LOCATION")


def test_schema_admits_only_an_exact_multipart_content_type_with_a_boundary() -> None:
    tool = xss_probe_plan_tool(TransactionStore())
    validator = Draft202012Validator(tool.parameters)
    base = {"mode": "stored", "marker_call_id": "b", "marker": MARKER, "parameter": "title",
            "input_location": "multipart_body", "stored_write_method": "POST"}
    for accepted in (CONTENT_TYPE, f'multipart/form-data; boundary="{BOUNDARY}"',
                     "application/json", "application/x-www-form-urlencoded"):
        assert validator.is_valid({**base, "stored_write_content_type": accepted}), accepted
    for refused in ("multipart/form-data", "text/plain", f"{CONTENT_TYPE}\r\nX: 1",
                    "multipart/form-data; boundary=a b"):
        assert not validator.is_valid({**base, "stored_write_content_type": refused}), refused


# --------------------------------------------------------------------------- form and JSON


@pytest.mark.parametrize(("location", "content_type", "body", "expected"), [
    (
        "form_body", "application/x-www-form-urlencoded",
        f"title={MARKER}&category=general",
        "title=%3Cimg+src%3D%22data%3Aimage%2Fpng%3Bbase64%2CAA%22+onerror%3D%22window."
        "__xss_probe_abcdef012345%3D1%22%3E&category=general",
    ),
    (
        "json_body", "application/json",
        f'{{"title": "{MARKER}", "category": "general"}}',
        '{"title": "<img src=\\"data:image/png;base64,AA\\" '
        'onerror=\\"window.__xss_probe_abcdef012345=1\\">", "category": "general"}',
    ),
])
def test_form_and_json_stored_writes_are_unchanged(
    location: str, content_type: str, body: str, expected: str,
) -> None:
    result, _ = _plan(location=location, content_type=content_type, body=body)
    (probe,) = result["probes"]
    assert probe["template_id"] == f"stored_post_{location}_img_onerror_variable_v1"
    assert probe["request_arguments"] == {
        "url": WRITE, "method": "POST", "headers": {"Content-Type": content_type},
        "body": expected,
    }


def test_form_location_still_refuses_a_multipart_content_type() -> None:
    result, _ = _plan(location="form_body", body=f"title={MARKER}")
    assert (result["plan_status"], result["reason_code"]) == (
        "REVIEW", "XSS_MARKER_INPUT_MISMATCH")


# --------------------------------------------------------------------------- review BLOCKs
#
# Iter41 BUG-18 cross-review. Each refusal is checked at the shared reader, at the planner
# (read-only: it records nothing and no approval exists for it to spend) and at the recorded
# baseline the stored flow resolves before it sends or spends anything. Each is paired with
# an accepted case, so an implementation that always refuses fails here too. The stored
# flow's own "nothing sent, approval unspent" checks are in test_xss_stored_flow.py.


def _recorded(body: str, content_type: str, extra_types: tuple[str, ...]) -> TransactionStore:
    """The worker's normal write as the HTTP tools record it, with any further Content-Type
    header lines appended to the recorded request as a proxy or HAR import could leave them."""
    store = TransactionStore()
    send_recorded(
        {"method": "POST", "url": WRITE, "headers": {"Content-Type": content_type}},
        body, ToolContext("run", "write", timeout_s=1.0), store=store, limits=ToolLimits(),
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"ok": 1})),
        proxy=None, auth_store=None,
    )
    headers = store.get("run", "write")["request"]["headers"]
    headers.extend({"name": "Content-Type", "value": value} for value in extra_types)
    return store


def _resolved(
    body: str, content_type: str = CONTENT_TYPE, *, extra_types: tuple[str, ...] = (),
    location: str = "multipart_body", param: str = "title",
) -> BaselineRequest | BaselineError:
    return resolve_baseline(
        _recorded(body, content_type, extra_types), ToolContext("run", "flow"),
        {"baseline_call_id": "write", "target_param": param, "location": location},
        ORACLE_KINDS["reflection"], approval_url=WRITE, methods=("POST",),
    )


def _refused(got: BaselineRequest | BaselineError) -> str:
    assert isinstance(got, BaselineError), got
    return got.code


def test_a_text_only_form_is_a_baseline_whose_one_field_is_replaced() -> None:
    baseline = _resolved(BODY)
    assert isinstance(baseline, BaselineRequest)
    assert baseline.body_content_type == CONTENT_TYPE
    assert baseline.rebuilt("title", CANARY) == (WRITE, BODY.replace(MARKER, CANARY))


def _with_sibling(extra: str, value: str = "data") -> str:
    return _form(("", "title", MARKER), (extra, "attachment", value))


# BLOCK 1: a file or binary sibling is never resent, whichever part the marker is in.
FILE_SIBLINGS = {
    "text_file": _with_sibling('; filename="notes.txt"\r\nContent-Type: text/plain'),
    "empty_file_input": _with_sibling(
        '; filename=""\r\nContent-Type: application/octet-stream', ""),
    "file_without_type": _with_sibling('; filename="a.bin"'),
    "binary_part_without_filename": _with_sibling(
        "\r\nContent-Type: application/octet-stream"),
    "image_part_without_filename": _with_sibling("\r\nContent-Type: image/png", "\x89PNG"),
}


@pytest.mark.parametrize("body", list(FILE_SIBLINGS.values()), ids=list(FILE_SIBLINGS))
def test_a_form_with_any_file_or_binary_part_is_refused(body: str) -> None:
    parts = parse_multipart(body, BOUNDARY)
    assert parts is not None
    assert [part.is_text_field for part in parts] == [True, False]
    assert replace_text_field(body, CONTENT_TYPE, "title", MARKER, CANARY) is None

    result, store = _plan(body=body)
    assert (result["plan_status"], result["reason_code"]) == (
        "REVIEW", "XSS_STORED_MULTIPART_FILE_PART_UNSUPPORTED")
    assert result["probes"] == [] and store.ids("run") == ["baseline"]

    assert _refused(_resolved(body)) == "BASELINE_BODY_UNSUPPORTED"


# BLOCK 2: unquoted, a boundary is an RFC 2045 token, so no tspecial; quoted, any bchars.
@pytest.mark.parametrize("boundary", ["a:b", "x(y", "x)y", "x,y", "x/y", "x=y", "x?y"])
def test_an_unquoted_boundary_with_a_tspecial_is_refused_and_the_quoted_one_accepted(
    boundary: str,
) -> None:
    body = _form(("", "title", MARKER), ("", "body", "text"), boundary=boundary)
    quoted = f'multipart/form-data; boundary="{boundary}"'
    unquoted = f"multipart/form-data; boundary={boundary}"

    assert multipart_boundary(quoted) == boundary
    assert replace_text_field(body, quoted, "title", MARKER, CANARY) == body.replace(
        MARKER, CANARY)
    accepted, _ = _plan(body=body, content_type=quoted)
    assert accepted["plan_status"] == "approval_required"
    assert accepted["probes"][0]["request_arguments"]["headers"] == {"Content-Type": quoted}
    assert isinstance(_resolved(body, quoted), BaselineRequest)

    assert multipart_boundary(unquoted) is None
    assert replace_text_field(body, unquoted, "title", MARKER, CANARY) is None
    refused, store = _plan(body=body, content_type=unquoted)
    assert (refused["plan_status"], refused["reason_code"]) == (
        "REVIEW", "XSS_STORED_MULTIPART_INVALID")
    assert refused["probes"] == [] and store.ids("run") == ["baseline"]
    assert _refused(_resolved(body, unquoted)) == "BASELINE_BODY_UNSUPPORTED"

    validator = Draft202012Validator(xss_probe_plan_tool(TransactionStore()).parameters)
    base = {"mode": "stored", "marker_call_id": "b", "marker": MARKER, "parameter": "title",
            "input_location": "multipart_body", "stored_write_method": "POST"}
    assert validator.is_valid({**base, "stored_write_content_type": quoted})
    assert not validator.is_valid({**base, "stored_write_content_type": unquoted})


# BLOCK 3: a record whose request names more than one Content-Type has no single reading.
@pytest.mark.parametrize("extra", [
    CONTENT_TYPE,  # the same value twice
    f'multipart/form-data; boundary="{BOUNDARY}"',
    "multipart/form-data; boundary=OtherBoundary123",
    "text/plain",
])
def test_a_record_with_competing_content_types_is_refused(extra: str) -> None:
    assert isinstance(_resolved(BODY), BaselineRequest)
    got = _resolved(BODY, extra_types=(extra,))
    assert _refused(got) == "BASELINE_BODY_UNSUPPORTED"
    assert isinstance(got, BaselineError) and "Content-Type" in got.detail


@pytest.mark.parametrize(("location", "content_type", "body"), [
    ("json_body", "application/json", '{"title": "hello"}'),
    ("form_body", "application/x-www-form-urlencoded", "title=hello"),
])
def test_competing_content_types_are_refused_for_every_body_location(
    location: str, content_type: str, body: str,
) -> None:
    assert isinstance(_resolved(body, content_type, location=location), BaselineRequest)
    assert _refused(_resolved(
        body, content_type, location=location, extra_types=(content_type,),
    )) == "BASELINE_BODY_UNSUPPORTED"


# BLOCK 4: a part Content-Type is type/subtype with well-formed parameters, or the form is
# unreadable.
@pytest.mark.parametrize("value", [
    "", "text", "text/", "/plain", "text/plain;", "text/plain; charset", "text/plain; charset=",
    'text/plain; charset="utf-8', 'text/plain; charset=utf-8"', "text/plain charset=utf-8",
    "text/plain; charset=utf-8; charset=latin1", "text/plain; charset=utf 8", "t\u00ebxt/plain",
    "text/plain, text/html", "text/plain;; charset=utf-8", "text/plain; charset=\"a\\\"b\"",
])
def test_a_part_with_a_malformed_content_type_makes_the_form_unreadable(value: str) -> None:
    body = _form(("", "title", MARKER), (f"\r\nContent-Type: {value}", "body", "text"))
    assert parse_multipart(body, BOUNDARY) is None
    assert replace_text_field(body, CONTENT_TYPE, "title", MARKER, CANARY) is None

    result, store = _plan(body=body)
    assert (result["plan_status"], result["reason_code"]) == (
        "REVIEW", "XSS_STORED_MULTIPART_INVALID")
    assert result["probes"] == [] and store.ids("run") == ["baseline"]

    assert _refused(_resolved(body)) == "BASELINE_BODY_UNSUPPORTED"


@pytest.mark.parametrize("value", [
    "text/plain", "text/plain; charset=utf-8", 'Text/Plain; Charset="UTF-8"',
    "text/plain;charset=utf8",
])
def test_a_part_with_a_well_formed_utf8_text_type_is_a_text_field(value: str) -> None:
    body = _form(("", "title", MARKER), (f"\r\nContent-Type: {value}", "body", "text"))
    parts = parse_multipart(body, BOUNDARY)
    assert parts is not None and [part.content_type for part in parts] == ["", value]
    assert all(part.is_text_field for part in parts)
    result, _ = _plan(body=body)
    assert result["plan_status"] == "approval_required"
    assert isinstance(_resolved(body), BaselineRequest)


# Astra re-review BLOCK: header multiplicity is kept from the wire to the baseline. A
# transport that sends a second Content-Type line used to be recorded as one comma-joined
# value (httpx Headers.items()), which a JSON or form reading still accepted.
class _SendsSecondContentType(httpx.BaseTransport):
    """Sends the request with one more Content-Type line after the caller's own, as an
    intermediary that adds its own header would; the application answers 200."""

    def __init__(self, value: str) -> None:
        self.value = value

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        request.headers = httpx.Headers(
            [*request.headers.multi_items(), ("Content-Type", self.value)])
        return httpx.Response(200, json={"ok": 1})


SECOND_TYPE = "text/plain"
# Each first value has a parameter, so the old joined value still started with the right
# media type and failed no charset check: "application/json; v=1, text/plain".
WIRE_CASES = {
    "json_body": ("application/json; v=1", '{"title": "hello"}'),
    "form_body": ("application/x-www-form-urlencoded; v=1", "title=hello"),
    "multipart_body": (CONTENT_TYPE, BODY),
}


def _captured(body: str, content_type: str, transport: httpx.BaseTransport) -> TransactionStore:
    store = TransactionStore()
    send_recorded(
        {"method": "POST", "url": WRITE, "headers": {"Content-Type": content_type}},
        body, ToolContext("run", "write", timeout_s=1.0), store=store, limits=ToolLimits(),
        transport=transport, proxy=None, auth_store=None,
    )
    return store


def _resolve(store: TransactionStore, location: str) -> BaselineRequest | BaselineError:
    return resolve_baseline(
        store, ToolContext("run", "flow"),
        {"baseline_call_id": "write", "target_param": "title", "location": location},
        ORACLE_KINDS["reflection"], approval_url=WRITE, methods=("POST",),
    )


@pytest.mark.parametrize("location", list(WIRE_CASES))
def test_a_second_content_type_line_on_the_wire_is_recorded_and_refused(location: str) -> None:
    content_type, body = WIRE_CASES[location]
    single = _captured(
        body, content_type, httpx.MockTransport(lambda request: httpx.Response(200)))
    assert isinstance(_resolve(single, location), BaselineRequest)

    store = _captured(body, content_type, _SendsSecondContentType(SECOND_TYPE))
    recorded = [
        item["value"] for item in store.get("run", "write")["request"]["headers"]
        if item["name"].lower() == "content-type"
    ]
    assert recorded == [content_type, SECOND_TYPE]  # one entry per line, in wire order
    got = _resolve(store, location)
    assert _refused(got) == "BASELINE_BODY_UNSUPPORTED"
    assert isinstance(got, BaselineError) and "more than one Content-Type" in got.detail


def test_other_request_headers_are_recorded_as_sent() -> None:
    store = _captured(
        "title=hello", "application/x-www-form-urlencoded",
        httpx.MockTransport(lambda request: httpx.Response(200)))
    names = [item["name"].lower() for item in store.get("run", "write")["request"]["headers"]]
    assert len(names) == len(set(names)) and "content-type" in names


def _historical(content_type: str, body: str) -> TransactionStore:
    """A record kept before the capture preserved repeated lines: one joined value."""
    store = _captured(
        body, "application/octet-stream",
        httpx.MockTransport(lambda request: httpx.Response(200)))
    for item in store.get("run", "write")["request"]["headers"]:
        if item["name"].lower() == "content-type":
            item["value"] = content_type
    return store


@pytest.mark.parametrize(("location", "joined"), [
    ("json_body", "application/json; v=1, text/plain"),
    ("json_body", "application/json; charset=utf-8, application/json"),
    ("form_body", "application/x-www-form-urlencoded; v=1, text/plain"),
    ("form_body", 'application/x-www-form-urlencoded; v="1", text/plain'),
    ("multipart_body", f"{CONTENT_TYPE}, text/plain"),
    ("multipart_body", f'multipart/form-data; boundary="{BOUNDARY}", text/plain'),
    # An open quoted-string: no single media type ends inside one.
    ("json_body", 'application/json; v="1'),
])
def test_a_historical_comma_joined_content_type_is_refused(location: str, joined: str) -> None:
    body = WIRE_CASES[location][1]
    got = _resolve(_historical(joined, body), location)
    assert _refused(got) == "BASELINE_BODY_UNSUPPORTED"
    assert isinstance(got, BaselineError) and "Content-Type" in got.detail


@pytest.mark.parametrize(("location", "content_type"), [
    ("json_body", 'application/json; profile="a,b"'),
    ("form_body", 'application/x-www-form-urlencoded; v="a\\",b"'),
    ("multipart_body", 'multipart/form-data; boundary="x,y"'),
])
def test_a_comma_inside_a_quoted_parameter_is_one_value(location: str, content_type: str) -> None:
    body = WIRE_CASES[location][1]
    if location == "multipart_body":
        body = _form(("", "title", "hello"), boundary="x,y")
    got = _resolve(_historical(content_type, body), location)
    assert isinstance(got, BaselineRequest), got
    assert got.body_content_type == content_type


# Astra re-review BLOCK: a semicolon inside a quoted-string is part of one parameter value,
# so it neither starts a parameter nor hides one. "charset=example" in a quoted profile is
# not a charset; a real non-UTF-8 charset or a malformed parameter still fails closed.
QUOTED_SEMICOLON = {
    "json_body": 'application/json; profile="a,b;charset=example"',
    "form_body": 'application/x-www-form-urlencoded; profile="a,b;charset=example"',
}


@pytest.mark.parametrize(("location", "content_type"), [
    *QUOTED_SEMICOLON.items(),
    ("json_body", 'application/json; profile="a;charset=latin1"; charset=utf-8'),
    ("form_body", 'application/x-www-form-urlencoded;profile="a\\";charset=latin1"'),
    ("json_body", 'application/json; profile="a;b" ; charset="UTF-8"'),
    ("form_body", 'application/x-www-form-urlencoded; charset="utf\\-8"'),
])
def test_a_semicolon_inside_a_quoted_parameter_is_one_value(
    location: str, content_type: str,
) -> None:
    body = WIRE_CASES[location][1]
    got = _resolve(_historical(content_type, body), location)
    assert isinstance(got, BaselineRequest), got
    assert got.body_content_type == content_type


@pytest.mark.parametrize("location", list(QUOTED_SEMICOLON))
@pytest.mark.parametrize("parameters", [
    # An open quoted-string, also one whose only closing quote is escaped.
    'profile="a,b;charset=example',
    'profile="a,b\\";charset=example',
    # A real charset that is not UTF-8, after or instead of a quoted semicolon.
    'profile="a,b;charset=example"; charset=latin1',
    'profile="a;b";charset="ISO-8859-1"',
    'charset="latin1;utf-8"',
    'charset=utf-8; charset=latin1',
    # A quote inside a token: a server that splits on every ";" reads charset=latin1.
    'profile=a"b;charset=latin1"',
    # Text after a closing quote, a parameter with no value and an empty name.
    'profile="a;b"x; charset=utf-8',
    'profile="a;b"; charset',
    '="a;b"',
])
def test_a_malformed_or_non_utf8_quoted_parameter_is_refused(
    location: str, parameters: str,
) -> None:
    media, body = QUOTED_SEMICOLON[location].split(";")[0], WIRE_CASES[location][1]
    accepted = _resolve(_historical(QUOTED_SEMICOLON[location], body), location)
    assert isinstance(accepted, BaselineRequest), accepted

    got = _resolve(_historical(f"{media}; {parameters}", body), location)
    assert _refused(got) == "BASELINE_BODY_UNSUPPORTED"
