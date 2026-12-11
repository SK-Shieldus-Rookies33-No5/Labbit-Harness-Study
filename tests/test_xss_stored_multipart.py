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

import pytest
from jsonschema import Draft202012Validator

from base_harness.tools.builtin.common.multipart_form import (
    multipart_boundary,
    parse_multipart,
    replace_text_field,
)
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
BODY = _form(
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
        ("attachment", "notes.txt", False, ATTACHMENT),
        ("category", None, True, "general"),
    ]
    replaced = replace_text_field(BODY, CONTENT_TYPE, "title", MARKER, CANARY)
    assert replaced == BODY.replace(MARKER, CANARY)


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
    assert replace_text_field(BODY, CONTENT_TYPE, "attachment", ATTACHMENT, CANARY) is None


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
    # As a server's MIME parser reads it: title holds the canary, siblings and the file
    # part (name, filename, bytes) are the recorded ones, in recorded order.
    assert _mime_fields(CONTENT_TYPE, probe["request_arguments"]["body"]) == [
        ("title", None, CANARY.encode()),
        ("body", None, b"first line\r\nsecond line"),
        ("attachment", "notes.txt", ATTACHMENT.encode()),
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
    ({"body": _marker_in_filename()}, "XSS_MARKER_INPUT_MISMATCH"),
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
