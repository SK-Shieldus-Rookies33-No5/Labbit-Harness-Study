"""BUG-31: multipart/form-data writes under the ENH-08 write policy.

Contracts protected here (docs/engineering/coverage-unlock-rfc.md Rev 2, rule W4):

- Root cause in run `bank-full-checklist-basalt-qwen4-c1-coverage-0acb0156`: the workers
  `xss-inquiries-stored-r10` and `xss-stored-write-contract-r19` sent `http_send` multipart
  bodies with LF-only line breaks (and, on retry, the escaped text `\\r\\n`). The strict CRLF
  reader refused both with one generic reason, so the stored-XSS write never left the host.
- Fix: under an active write policy, `http_send` resolves an LF-only multipart body to CRLF
  before the guard; the guard screens, and the transport receives, the same bytes.
- Every W4 screen still holds on what is sent: credential part names, names nested in a typed
  (JSON, form) or JSON-looking part, ambiguous or smuggled structure, `name*`, nested
  multipart, `max_body_bytes` after the respelling, and time-delay payloads.
- Each refusal carries a fixed remediation hint that echoes no body byte, boundary or URL.

The 0acb0156 bodies below are copied from the run's `events.jsonl` `tool_call` records.
HTTP stays inside httpx.MockTransport; no socket is opened.
"""

from __future__ import annotations

import base64
from typing import Any

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.policy.write_policy import (
    WRITE_POLICY_BODY_DENIED,
    body_field_names,
    canonical_multipart_body,
    screen_write,
)
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext, ToolStatus
from tests.test_write_policy import (
    CTX_TEST1,
    ORIGIN,
    RUN,
    SEND,
    WORKER,
    Run,
    denied,
    policy,
)

URL = ORIGIN + "/api/inquiries"
ALLOW = [{"path": "/api/inquiries", "methods": ["POST"]}]

# xss-stored-write-contract-r19, call_c016e6ec108049f7acbbad67 (first attempt): LF only.
R19_TYPE = "multipart/form-data; boundary=XSSR19BOUNDARY"
R19_BODY = (
    "--XSSR19BOUNDARY\nContent-Disposition: form-data; name=\"category\"\n\nETC\n"
    "--XSSR19BOUNDARY\nContent-Disposition: form-data; name=\"title\"\n\n"
    "Test inquiry xssevenrf19k7q2\n"
    "--XSSR19BOUNDARY\nContent-Disposition: form-data; name=\"content\"\n\n"
    " harmless marker check xssevenrf19k7q2\n--XSSR19BOUNDARY--"
)
# The same worker's retries (call_52ecc7b15fdb4ce6b1cda654): the escaped text, no line break.
R19_ESCAPED = (
    "--XSSR19BOUNDARY\\r\\nContent-Disposition: form-data; name=\"category\"\\r\\n\\r\\nETC"
    "\\r\\n--XSSR19BOUNDARY\\r\\nContent-Disposition: form-data; name=\"title\"\\r\\n\\r\\n"
    "Test inquiry xssevenrf19k7q2\\r\\n--XSSR19BOUNDARY--\\r\\n"
)
# xss-inquiries-stored-r10, call_96250aaeedd0428387f726ff: LF only, Korean text values.
R10_TYPE = "multipart/form-data; boundary=XssStoredBoundary9k"
R10_BODY = (
    "--XssStoredBoundary9k\nContent-Disposition: form-data; name=\"category\"\n\nETC\n"
    "--XssStoredBoundary9k\nContent-Disposition: form-data; name=\"title\"\n\n"
    "benignStoredXss01 테스트 문의\n"
    "--XssStoredBoundary9k\nContent-Disposition: form-data; name=\"content\"\n\n"
    "무해한 저장형 XSS 검증 테스트 문의입니다. 무시해 주세요.\n--XssStoredBoundary9k--"
)


def _resolve(arguments: dict[str, Any], write_policy: Any = "default") -> dict[str, Any]:
    """`http_send` arguments as the executor hands them to the guard and the handler."""
    wp = policy(allow=ALLOW) if write_policy == "default" else write_policy
    tools = http_tools(TransactionStore(), ToolLimits(), write_policy=wp)
    spec = next(spec for spec in tools if spec.name == "http_send")
    assert spec.resolve_arguments is not None
    return spec.resolve_arguments(dict(arguments), ToolContext(WORKER, "c"))


def _call(body: str, content_type: str | None) -> dict[str, Any]:
    arguments: dict[str, Any] = {
        "method": "POST", "url": URL, "body": body, "auth_context_id": CTX_TEST1,
    }
    if content_type is not None:
        arguments["headers"] = {"Content-Type": content_type}
    return arguments


def _crlf(*lines: str) -> str:
    return "\r\n".join(lines)


def _part(boundary: str, name: str, value: str, *extra: str) -> list[str]:
    return [f"--{boundary}", f'Content-Disposition: form-data; name="{name}"', *extra, "", value]


# ------------------------------------------------------------------ the 0acb0156 shapes


@pytest.mark.parametrize(("body", "content_type"), [(R19_BODY, R19_TYPE), (R10_BODY, R10_TYPE)])
def test_0acb0156_lf_only_multipart_write_is_respelled_and_passes_screen_write(
    body, content_type,
):
    wp = policy(allow=ALLOW)
    raw = _call(body, content_type)
    # Root cause: the strict CRLF reader refused the body as the model wrote it.
    before = screen_write(wp, raw)
    assert denied(before, WRITE_POLICY_BODY_DENIED)
    assert "bare LF" in before.reason
    resolved = _resolve(raw, wp)
    assert resolved["body"] == body.replace("\n", "\r\n")
    assert body_field_names(resolved["body"], resolved["headers"]) == [
        "category", "title", "content",
    ]
    assert screen_write(wp, resolved) == 0  # charged to the allow entry, W7-W9 decide next


def test_escaped_crlf_text_is_never_decoded_and_gets_a_specific_hint():
    resolved = _resolve(_call(R19_ESCAPED, R19_TYPE))
    assert resolved["body"] == R19_ESCAPED  # no guessing at backslash escapes
    decision = screen_write(policy(allow=ALLOW), resolved)
    assert denied(decision, WRITE_POLICY_BODY_DENIED)
    assert "escaped text" in decision.reason and "real" in decision.reason


def test_without_an_active_policy_http_send_keeps_the_body_bytes():
    resolved = _resolve(_call(R19_BODY, R19_TYPE), None)
    assert resolved["body"] == R19_BODY  # I5: the approval flow sends what the model wrote


@pytest.mark.parametrize(
    ("body", "headers"),
    [
        (R19_BODY, {"Content-Type": "application/json"}),  # not multipart
        (R19_BODY, {"Content-Type": R19_TYPE, "content-type": R19_TYPE}),  # ambiguous
        (R19_BODY.replace("\n", "\r\n", 1), {"Content-Type": R19_TYPE}),  # already has CR
        (R19_BODY, None),
        ("--b--", {"Content-Type": "multipart/form-data; boundary=b"}),  # no LF
    ],
)
def test_canonical_multipart_body_leaves_every_other_body_unchanged(body, headers):
    assert canonical_multipart_body(body, headers) == body


def test_executor_sends_exactly_the_screened_crlf_bytes_once():
    wp = policy(allow=ALLOW)
    run = Run(wp)
    sent: list[httpx.Request] = []

    def target(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(201, json={"inquiryId": 7})

    traffic = TransactionStore()
    traffic.bind_worker(WORKER, RUN)
    registry = ToolRegistry()
    registry.register_all(default_tools(
        traffic, ToolLimits(), auth_store=run.store, transport=httpx.MockTransport(target),
        write_policy=wp,
    ))
    executor = DefaultToolExecutor(registry, run.guard, ToolLimits())
    result = executor.execute(
        ToolCall("w-1", "http_send", _call(R10_BODY, R10_TYPE)), ToolContext(WORKER, "w-1"),
    )
    assert result.status == ToolStatus.OK, result.content
    assert result.approval_ref == "WRITE-POLICY-0"
    assert len(sent) == 1
    assert sent[0].content == R10_BODY.replace("\n", "\r\n").encode("utf-8")
    assert sent[0].headers["content-type"] == R10_TYPE
    assert run.ledger.usage()["total"] == 1


def test_executor_refusal_of_a_credential_part_spends_and_sends_nothing():
    wp = policy(allow=ALLOW)
    run = Run(wp)
    sent: list[httpx.Request] = []
    traffic = TransactionStore()
    traffic.bind_worker(WORKER, RUN)
    registry = ToolRegistry()
    registry.register_all(default_tools(
        traffic, ToolLimits(), auth_store=run.store,
        transport=httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(201)),
        write_policy=wp,
    ))
    executor = DefaultToolExecutor(registry, run.guard, ToolLimits())
    body = R19_BODY.replace('name="title"', 'name="newPassword"')
    result = executor.execute(
        ToolCall("w-1", "http_send", _call(body, R19_TYPE)), ToolContext(WORKER, "w-1"),
    )
    assert result.status == ToolStatus.BLOCKED
    assert "write_policy:WRITE_POLICY_BODY_DENIED" in result.content
    assert sent == [] and run.ledger.usage()["total"] == 0


# ------------------------------------------------------------------ security twins (W4)

_B = "B"
_TYPE = f"multipart/form-data; boundary={_B}"
_B64_CREDENTIAL = base64.b64encode(b'{"newPassword":"x"}').decode()
_JSON_257 = "[" * 256 + '{"title":"t"}' + "]" * 256  # 256 arrays + one object
_HUGE_INT_JSON = '{"n":' + "9" * 5_000 + ',"newPassword":"x"}'  # > int_max_str_digits
_DEEP_JSON = "[" * 6_000 + '{"password":"x"}' + "]" * 6_000  # past _JSON_MAX_DEPTH


def _body(*parts: list[str], closing: str = f"--{_B}--") -> str:
    return _crlf(*[line for part in parts for line in part], closing)


@pytest.mark.parametrize(
    ("body", "content_type", "hint"),
    [
        # Credential-change field as a part name, in the 0acb0156 LF shape and in CRLF.
        (R19_BODY.replace('name="title"', 'name="password"'), R19_TYPE, "credential"),
        (_body(_part(_B, "user_pin", "x")), _TYPE, "credential"),
        # ... nested inside a JSON, +json, form or XML part.
        (_body(_part(_B, "data", '{"profile":{"newPassword":"x"}}',
                     "Content-Type: application/json; charset=utf-8")), _TYPE, "credential"),
        (_body(_part(_B, "data", '[{"otp":"x"}]', "Content-Type: application/vnd.api+json")),
         _TYPE, "credential"),
        (_body(_part(_B, "data", "nickname=x&passcode=y",
                     "Content-Type: application/x-www-form-urlencoded")), _TYPE, "credential"),
        (_body(_part(_B, "data", "<p><secret>x</secret></p>", "Content-Type: text/xml")),
         _TYPE, "credential"),
        # ... or a JSON-looking untyped value a server may decode itself.
        (_body(_part(_B, "data", ' {"password":"x"}')), _TYPE, "credential"),
        # A typed part whose value does not parse cannot be checked.
        (_body(_part(_B, "data", "{not json", "Content-Type: application/json")), _TYPE,
         "does not parse"),
        # Smuggled delimiter: a bare LF before --B, which a lenient parser takes as a part.
        (_crlf(f"--{_B}", 'Content-Disposition: form-data; name="title"', "",
               f"x\n--{_B}", 'Content-Disposition: form-data; name="password"', "", "y",
               f"--{_B}--"), _TYPE, "bare LF"),
        # Mixed CRLF and LF is never respelled.
        (_crlf(f"--{_B}", 'Content-Disposition: form-data; name="title"') + "\n\nx\r\n--B--",
         _TYPE, "bare LF"),
        # Ambiguous boundary: duplicate parameter, missing, or two Content-Type headers.
        (_body(_part(_B, "title", "x")), f"{_TYPE}; boundary=C", "boundary"),
        (_body(_part(_B, "title", "x")), f"{_TYPE}; Boundary={_B}", "boundary"),
        (_body(_part(_B, "title", "x")), "multipart/form-data", "boundary"),
        # Preamble and epilogue.
        ("preamble\r\n" + _body(_part(_B, "title", "x")), _TYPE, "start with"),
        (_body(_part(_B, "title", "x")) + "\r\nepilogue", _TYPE, "end with"),
        # RFC 5987 name* and duplicate part headers.
        (_crlf(f"--{_B}", "Content-Disposition: form-data; name*=UTF-8''password", "", "x",
               f"--{_B}--"), _TYPE, "name*"),
        (_body(_part(_B, "title", "x", 'Content-Disposition: form-data; name="password"')),
         _TYPE, "malformed"),
        # Nested multipart.
        (_body(_part(_B, "files", "--C--", "Content-Type: multipart/mixed; boundary=C")),
         _TYPE, "nested multipart"),
        # Review P1-1: RFC 2231 boundary* alone, beside boundary, or continued (boundary*0).
        (_body(_part(_B, "title", "x")), "multipart/form-data; boundary*=UTF-8''B",
         "boundary*"),
        (_body(_part(_B, "title", "x")), f"{_TYPE}; boundary*=UTF-8''C", "boundary*"),
        (_body(_part(_B, "title", "x")), f"{_TYPE}; boundary*0=C", "boundary*"),
        # Review P1-2: a transfer encoding hides the value (and a typed part's names).
        (_body(_part(_B, "data", _B64_CREDENTIAL, "Content-Type: application/json",
                     "Content-Transfer-Encoding: base64")), _TYPE, "Content-Transfer-Encoding"),
        (_body(_part(_B, "title", "x", "Content-Transfer-Encoding: quoted-printable")), _TYPE,
         "Content-Transfer-Encoding"),
        (_body(_part(_B, "title", "x", "Content-Transfer-Encoding: x-unknown")), _TYPE,
         "Content-Transfer-Encoding"),
        # Review P1-3: a duplicate key json.loads would discard, typed and untyped.
        (_body(_part(_B, "data", '{"profile":{"newPassword":"x"},"profile":{}}',
                     "Content-Type: application/json")), _TYPE, "credential"),
        (_body(_part(_B, "data", '{"a":[{"pin":"x"}],"a":0}')), _TYPE, "credential"),
        # ... and JSON nested past the decoder's depth, typed and untyped (fail closed).
        (_body(_part(_B, "data", _DEEP_JSON, "Content-Type: application/json")), _TYPE,
         "does not parse"),
        (_body(_part(_B, "data", _DEEP_JSON)), _TYPE, "does not parse"),
        # Round 2: the first refused depth (257 containers), typed and untyped.
        (_body(_part(_B, "data", _JSON_257, "Content-Type: application/json")), _TYPE,
         "does not parse"),
        (_body(_part(_B, "data", _JSON_257)), _TYPE, "does not parse"),
        # Round 2: a valid integer past int_max_str_digits beside a credential field.
        (_body(_part(_B, "data", _HUGE_INT_JSON)), _TYPE, "credential"),
        (_body(_part(_B, "data", _HUGE_INT_JSON, "Content-Type: application/json")), _TYPE,
         "credential"),
        # Review P1-4: legal XML names the old regex missed, and malformed or DTD XML.
        (_body(_part(_B, "data", '<ñpassword>x</ñpassword>', "Content-Type: text/xml")),
         _TYPE, "credential"),
        (_body(_part(_B, "data", '<a ñpin="x"/>', "Content-Type: application/xml")),
         _TYPE, "credential"),
        (_body(_part(_B, "data", '<a:p xmlns:a="u"><a:otp>x</a:otp></a:p>',
                     "Content-Type: application/soap+xml")), _TYPE, "credential"),
        (_body(_part(_B, "data", "<a><b></a>", "Content-Type: text/xml")), _TYPE,
         "does not parse"),
        (_body(_part(_B, "data", '<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>',
                     "Content-Type: text/xml")), _TYPE, "DOCTYPE"),
        # Time-delay payload in a part value, LF shape and CRLF shape.
        (R19_BODY.replace("harmless", "1 OR sleep(5)"), R19_TYPE, "time-delay"),
        (_body(_part(_B, "title", "x';WAITFOR DELAY '0:0:5'--")), _TYPE, "time-delay"),
    ],
)
def test_multipart_security_twins_stay_denied_with_value_free_hints(body, content_type, hint):
    run = Run(policy(allow=ALLOW))
    resolved = _resolve(_call(body, content_type))
    decision = run.guard.check(SEND, resolved, worker_run_id=WORKER, call_id="c")
    assert denied(decision, WRITE_POLICY_BODY_DENIED), decision
    assert hint in decision.reason
    for secret in ("XSSR19BOUNDARY", "xssevenrf", "harmless", "password", "/api/inquiries"):
        assert secret not in decision.reason
    assert run.ledger.usage()["total"] == 0


def test_max_body_bytes_is_enforced_on_the_respelled_bytes():
    sent_bytes = len(R19_BODY.replace("\n", "\r\n").encode())
    raw = _call(R19_BODY, R19_TYPE)
    fits = policy(allow=ALLOW, max_body_bytes=sent_bytes)
    assert screen_write(fits, _resolve(raw, fits)) == 0
    # The model's LF body is under this limit; the CRLF bytes actually sent are not.
    wp = policy(allow=ALLOW, max_body_bytes=sent_bytes - 1)
    assert len(R19_BODY.encode()) <= sent_bytes - 1
    decision = screen_write(wp, _resolve(raw, wp))
    assert denied(decision, WRITE_POLICY_BODY_DENIED)
    assert "max_body_bytes" in decision.reason


@pytest.mark.parametrize(
    "body",
    [
        # A bare LF inside a value of a CRLF body is part of the value, as before.
        _body(_part(_B, "content", "line one\nline two")),
        # A JSON part with ordinary names, and an empty typed part.
        _body(_part(_B, "data", '{"title":"t","csrfToken":"c"}', "Content-Type: application/json"),
              _part(_B, "extra", "", "Content-Type: application/json")),
        # A file part with a non-text type and an untyped value that is not JSON.
        # Identity transfer encodings, benign duplicate keys and namespaced XML.
        _body(_part(_B, "title", "x", "Content-Transfer-Encoding: 8bit"),
              _part(_B, "content", "y", "Content-Transfer-Encoding: BINARY")),
        _body(_part(_B, "data", '{"title":"a","title":"b"}', "Content-Type: application/json")),
        # JSON exactly at the fixed depth bound still reads.
        _body(_part(_B, "data", "[" * 255 + '{"title":"t"}' + "]" * 255,
                    "Content-Type: application/json")),
        _body(_part(_B, "data", '<x:q xmlns:x="u" x:lang="ko"><title>t</title></x:q>',
                    "Content-Type: text/xml")),
        _body(_part(_B, "attachments", "GIF89a", "Content-Type: image/gif"),
              _part(_B, "title", "{curly title")),
    ],
)
def test_paired_multipart_allows_are_not_swallowed(body):
    run = Run(policy(allow=ALLOW))
    decision = run.guard.check(
        SEND, _resolve(_call(body, _TYPE)), worker_run_id=WORKER, call_id="c",
    )
    assert decision.allowed and decision.approval_ref == "WRITE-POLICY-0", decision.reason


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        ('{"profile":{"pin":"x"},"profile":{}}', "application/json"),  # duplicate key
        (_DEEP_JSON, "application/json"),  # past the decoder's depth
        ('<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>', "application/xml"),
        ("<ñpasscode>x</ñpasscode>", "text/xml"),
        ("<a><b></a>", "text/xml"),
    ],
)
def test_whole_json_and_xml_bodies_share_the_strict_readers(body, content_type):
    run = Run(policy(allow=ALLOW))
    decision = run.guard.check(SEND, _call(body, content_type), worker_run_id=WORKER,
                               call_id="c")
    assert denied(decision, WRITE_POLICY_BODY_DENIED), decision
    assert run.ledger.usage()["total"] == 0
