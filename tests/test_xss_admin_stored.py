"""Customer write → administrator read and interaction evidence, without network."""

from __future__ import annotations

import json
import struct
import zlib

import httpx
import pytest

from base_harness.config import Approval, CredentialReference, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.redaction import public_transaction
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.xss.admin_stored import (
    _multipart_text_probe, _probe_value, xss_admin_stored_probe_plan_tool,
    xss_browser_observe_admin_stored_tool,
    xss_verify_admin_stored_tool,
)
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest, BrowserObservationResult, _perform_admin_action,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.builtin.xss.png_attachment import (
    _PNG, _multipart_body, xss_send_png_attachment_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    ExplorationState, IntentTask, ObjectiveSpec, PlannerAction, PlannerDecision,
    ScopeSpec, ToolContext, Verdict, XssInputCandidate,
)
from base_harness.xss_workflow import xss_workflow_issue


CUSTOMER = "https://bank.example"
ADMIN = "https://bank.example:8443"
INQUIRY = "a1111111-1111-4111-8111-111111111111"
PROBE = "__admin_probe"
PAYLOAD = f'XSS-{PROBE}<span onclick="window.{PROBE}=1">확인</span>'
LIST = ADMIN + "/admin/inquiries"
DETAIL = ADMIN + "/admin/inquiries/" + INQUIRY
DISPLAY_LIST = ADMIN + "/console/inquiries"
DISPLAY_DETAIL = ADMIN + "/console/inquiries/" + INQUIRY
WRITE = CUSTOMER + "/api/support/inquiries"
HTTP_POLICY = PolicyConfig(allowed_hosts=("bank.example:443", "bank.example:8443"))
BROWSER_POLICY = PolicyConfig(
    allowed_hosts=("bank.example:8443",),
    allowed_url_paths=("/console/inquiries", "/admin/inquiries", "/admin/auth/me"),
    repeat_safe_get_targets=(DISPLAY_LIST, LIST),
)


def test_admin_tools_register_only_with_operator_browser_and_credential() -> None:
    store, auth = TransactionStore(), AuthContextStore()
    absent = {tool.name for tool in default_tools(store, ToolLimits(), auth_store=auth)}
    assert "xss_browser_observe_admin_stored" not in absent
    assert "xss_send_png_attachment" not in absent
    credentials = {"admin": CredentialReference(
        "admin", "user", "private", ADMIN,
    )}
    names = {tool.name for tool in default_tools(
        store, ToolLimits(), auth_store=auth,
        xss_login_credentials=credentials, xss_live_browser=True,
        xss_browser_policy=BROWSER_POLICY,
        xss_browser_observer=lambda request: _result("click_payload"),
        xss_admin_browser_observer=lambda request: _result("click_payload"),
        xss_admin_http_policy=HTTP_POLICY,
    )}
    assert {
        "xss_admin_stored_probe_plan", "xss_send_png_attachment",
        "xss_browser_observe_admin_stored", "xss_verify_admin_stored",
    } <= names


@pytest.mark.parametrize("action", ["click_payload", "ctrl_z", "attachment_preview"])
def test_action_probe_plan_has_one_benign_signal_and_no_network(action: str) -> None:
    planned = json.loads(xss_admin_stored_probe_plan_tool().handler(
        {"action": action}, ToolContext("run", "plan"),
    ).content)
    probe = planned["probe_id"]
    assert planned["action"] == action
    assert planned["value"].count("window." + probe + "=1") == 1
    assert "fetch(" not in planned["value"]
    assert "://" not in planned["value"]
    assert planned["field_hint"] == (
        "original_filename" if action == "attachment_preview" else "text_field"
    )


def test_fixed_png_sender_preserves_wire_bytes_and_consumes_exact_post_approval() -> None:
    assert _PNG[:8] == b"\x89PNG\r\n\x1a\n"
    chunks = []
    offset = 8
    while offset < len(_PNG):
        size = struct.unpack(">I", _PNG[offset:offset + 4])[0]
        kind = _PNG[offset + 4:offset + 8]
        data = _PNG[offset + 8:offset + 8 + size]
        crc = struct.unpack(">I", _PNG[offset + 8 + size:offset + 12 + size])[0]
        assert crc == zlib.crc32(kind + data) & 0xFFFFFFFF
        chunks.append((kind, data))
        offset += 12 + size
    assert [kind for kind, _ in chunks] == [b"IHDR", b"IDAT", b"IEND"]
    assert zlib.decompress(chunks[1][1]) == b"\x00" * 5
    probe = "__xss_probe_123456789abc"
    captured: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(201, json={"id": INQUIRY})

    store, auth = TransactionStore(), AuthContextStore()
    auth.register("customer", origin=CUSTOMER, headers={
        "Authorization": "Bearer private-customer-token",
    })
    sender = xss_send_png_attachment_tool(
        store, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond),
    )
    args = {
        "url": WRITE, "method": "POST", "auth_context_id": "customer",
        "file_field": "file", "probe_id": probe,
        "form_fields": {"title": "harmless upload", "content": "scanner check"},
    }
    guard = DefaultPolicyGuard(HTTP_POLICY)
    assert not guard.check(sender, args).allowed
    guard.grant_approval(Approval("png-once", sender.name, "POST", WRITE, max_calls=1))
    assert guard.check(sender, args).allowed
    assert not guard.check(sender, args).allowed
    output = sender.handler(args, ToolContext("run", "upload", approval_ref="png-once"))
    assert not output.is_error, output.content
    assert len(captured) == 1
    assert captured[0].method == "POST"
    assert captured[0].content.count(_PNG) == 1
    assert _probe_value(probe, "attachment_preview").encode() in captured[0].content
    record = store.get("run", "upload")
    assert record["request"]["body"]["text_lossy"] is True
    assert store.raw_request_body("run", "upload") == captured[0].content
    assert "private-customer-token" not in output.content
    public = public_transaction(record, "run")
    assert public["request"]["auth_context_id"] == "[masked]"
    assert _probe_value(probe, "attachment_preview") in public["request"]["body"]["text"]
    assert public["request"]["body"]["text_lossy"] is True
    assert "private-customer-token" not in json.dumps(public)


def test_png_sender_rejects_arbitrary_filename_payload_and_secret_form_fields() -> None:
    store, auth = TransactionStore(), AuthContextStore()
    auth.register("customer", origin=CUSTOMER, headers={})
    sender = xss_send_png_attachment_tool(
        store, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(lambda request: httpx.Response(201)),
    )
    args = {
        "url": WRITE, "method": "POST", "auth_context_id": "customer",
        "file_field": "file", "probe_id": "__xss_probe_123456789abc",
        "form_fields": {"password": "secret"},
    }
    output = sender.handler(args, ToolContext("run", "upload", approval_ref="approved"))
    assert output.is_error
    assert not store.ids("run")


def _record(
    call_id: str, method: str, url: str, request_body: str,
    response_body: str, second: int, auth_id: str,
) -> dict:
    return {
        "run_id": "run", "transaction_id": call_id,
        "request": {
            "method": method, "url": url,
            "auth_context_id": auth_id,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "body": {"state": "captured", "text": request_body, "truncated": False},
        },
        "response": {
            "status": 201 if method == "POST" else 200,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "body": {"state": "captured", "text": response_body, "truncated": False},
        },
        "execution": {
            "sent_at": f"2026-12-03T10:00:{second:02d}+00:00",
            "error": None, "timeout": False,
        },
    }


def _text_multipart_body(
    boundary: str, fields: list[tuple[str, str]],
) -> bytes:
    return (
        "".join(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"'
            f'\r\n\r\n{value}\r\n'
            for name, value in fields
        ) + f"--{boundary}--\r\n"
    ).encode("utf-8")


def _setup(*, detail: bool = False, payload: str = PAYLOAD, multipart: bool = False):
    auth = AuthContextStore()
    auth.register("customer", origin=CUSTOMER, headers={"Authorization": "Bearer customer-secret"})
    cookies = httpx.Cookies()
    cookies.extract_cookies(httpx.Response(
        200, request=httpx.Request("POST", ADMIN + "/admin/auth/login"),
        headers=[("Set-Cookie", "ADMIN=admin-secret; Path=/; Secure; HttpOnly; SameSite=Lax")],
    ))
    auth.begin_xss_cookie_login("run", ADMIN, "admin")
    auth.register_xss_cookie_session(
        "admin", run_id="run", origin=ADMIN, credential_id="admin",
        verification_url=ADMIN + "/admin/auth/me", cookies=cookies,
    )
    auth.finish_xss_cookie_login("run", ADMIN, "admin")
    store, observations = TransactionStore(), XssObservationStore()
    before = _record("baseline", "GET", LIST, "", '{"items":[]}', 0, "admin")
    write = _record(
        "write", "POST", WRITE, json.dumps({"title": payload}),
        json.dumps({"id": INQUIRY}), 1, "customer",
    )
    read = _record(
        "read", "GET", DETAIL if detail else LIST, "",
        json.dumps({"items": [{"id": INQUIRY, "title": payload}]}),
        2, "admin",
    )
    raw_body = None
    if multipart:
        boundary = "xss" + "1" * 24
        raw_body = _multipart_body(boundary, "file", payload, {"title": "harmless"})
        write["request"]["headers"][0]["value"] = (
            "multipart/form-data; boundary=" + boundary
        )
        write["request"]["body"]["text"] = raw_body.decode("utf-8", errors="replace")
        write["request"]["body"]["text_lossy"] = True
    for record in (before, write, read):
        store.add("run", record, raw_request_body=raw_body if record is write else None)
    return auth, store, observations


def _text_multipart_write(
    raw: bytes, *, boundary: str = "----WebKitFormBoundaryXSS1234567890",
    truncated: bool = False,
) -> tuple[TransactionStore, dict]:
    write = _record(
        "write", "POST", WRITE, raw.decode("utf-8", errors="replace"),
        json.dumps({"id": INQUIRY}), 1, "customer",
    )
    write["request"]["headers"][0]["value"] = (
        "multipart/form-data; boundary=" + boundary
    )
    write["request"]["body"]["truncated"] = truncated
    store = TransactionStore()
    store.add("run", write, raw_request_body=raw)
    return store, write


def test_admin_chain_accepts_one_text_multipart_title_probe() -> None:
    payload = _probe_value(PROBE, "click_payload")
    assert payload is not None
    auth, store, observations = _setup(payload=payload)
    write = store.get("run", "write")
    assert write is not None
    boundary = "----WebKitFormBoundaryXSS1234567890"
    raw = _text_multipart_body(boundary, [
        ("category", "GENERAL"), ("title", payload), ("content", "harmless"),
    ])
    # Rebuild the fixture so the private wire bytes and captured text agree.
    before = store.get("run", "baseline")
    read = store.get("run", "read")
    assert before is not None and read is not None
    write["request"]["headers"][0]["value"] = (
        "multipart/form-data; boundary=" + boundary
    )
    write["request"]["body"]["text"] = raw.decode("utf-8")
    linked = TransactionStore()
    for record in (before, write, read):
        linked.add("run", record, raw_request_body=raw if record is write else None)
    seen: list[BrowserObservationRequest] = []
    browser = xss_browser_observe_admin_stored_tool(
        linked, observations, auth, HTTP_POLICY, BROWSER_POLICY,
        lambda request: seen.append(request) or _result("click_payload"),
    )
    output = browser.handler({
        "baseline_call_id": "baseline", "write_call_id": "write",
        "read_call_id": "read", "probe_id": PROBE,
        "display_url": DISPLAY_LIST, "auth_context_id": "admin",
        "action": "click_payload",
    }, ToolContext("run", "browser", frozenset({"baseline", "write", "read"})))
    assert not output.is_error, output.content
    assert len(seen) == 1
    assert seen[0].observed_value == payload
    assert observations.get("run", "browser") is not None
    verifier = xss_verify_admin_stored_tool(linked, observations, auth, HTTP_POLICY)
    finding = verifier.handler({
        "baseline_call_id": "baseline", "write_call_id": "write",
        "read_call_id": "read", "probe_id": PROBE,
        "observation_call_id": "browser",
    }, ToolContext(
        "run", "verify", frozenset({"baseline", "write", "read", "browser"}),
        scan_check="stored_xss", scan_target=DISPLAY_LIST,
    ))
    assert finding.findings[0].verdict is Verdict.FAIL


@pytest.mark.parametrize("mutate", [
    "duplicate_field", "two_probe_fields", "file_part", "bad_terminal",
    "wrong_boundary", "truncated", "mismatched_capture", "invalid_utf8",
    "duplicate_content_type", "lossy_capture",
])
def test_text_multipart_probe_rejects_ambiguous_or_incomplete_wire(
    mutate: str,
) -> None:
    boundary = "----WebKitFormBoundaryXSS1234567890"
    fields = [("category", "GENERAL"), ("title", PAYLOAD), ("content", "harmless")]
    if mutate == "duplicate_field":
        fields.append(("title", "other"))
    elif mutate == "two_probe_fields":
        fields[-1] = ("content", PAYLOAD)
    raw = _text_multipart_body(boundary, fields)
    if mutate == "file_part":
        raw = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="attachments"; '
            'filename="secret.txt"\r\nContent-Type: text/plain\r\n\r\n'
            f'{PAYLOAD}\r\n--{boundary}--\r\n'
        ).encode("utf-8")
    elif mutate == "bad_terminal":
        raw = raw[:-4]
    elif mutate == "invalid_utf8":
        raw = raw.replace(b"harmless", b"\xff")
    store, write = _text_multipart_write(
        raw, boundary="different" if mutate == "wrong_boundary" else boundary,
        truncated=mutate == "truncated",
    )
    if mutate == "mismatched_capture":
        write["request"]["body"]["text"] = "not the captured wire"
    elif mutate == "duplicate_content_type":
        write["request"]["headers"].append({
            "name": "Content-Type", "value": "application/json",
        })
    elif mutate == "lossy_capture":
        write["request"]["body"]["text_lossy"] = True
    assert _multipart_text_probe(store, write, PROBE) == []


def _result(action: str, *, before: bool = False, executed: bool = True):
    return BrowserObservationResult(
        observation_complete=True,
        render_mode="html" if executed else "text",
        literal_value_visible=not executed,
        dom_element_created=executed,
        probe_executed=executed,
        reproduced_after_reload=True,
        probe_before_render=None,
        probe_after_render=1 if executed else None,
        probe_after_reload=1 if executed else None,
        requests_seen=3,
        observation_window_ms=1500,
        admin_action=action,
        admin_action_completed=True,
        admin_probe_before_action=before,
    )


@pytest.mark.parametrize(
    ("action", "selector", "detail"),
    [
        ("click_payload", "", False),
        ("ctrl_z", "[data-preview]", True),
        ("attachment_preview", "button[aria-label='이미지 미리보기']", True),
    ],
)
def test_cross_origin_chain_links_browser_action_without_exposing_sessions(
    action: str, selector: str, detail: bool,
) -> None:
    payload = _probe_value(PROBE, action)
    assert payload is not None
    auth, store, observations = _setup(
        detail=detail, payload=payload, multipart=action == "attachment_preview",
    )
    seen: list[BrowserObservationRequest] = []

    def observe(request):
        seen.append(request)
        return _result(action)

    browser = xss_browser_observe_admin_stored_tool(
        store, observations, auth, HTTP_POLICY, BROWSER_POLICY, observe,
    )
    args = {
        "baseline_call_id": "baseline", "write_call_id": "write",
        "read_call_id": "read", "probe_id": PROBE,
        "display_url": DISPLAY_DETAIL if detail else DISPLAY_LIST,
        "auth_context_id": "admin", "action": action,
    }
    if selector:
        args["action_selector"] = selector
    result = browser.handler(
        args, ToolContext("run", "browser", frozenset({"baseline", "write", "read"})),
    )
    assert not result.is_error, result.content
    assert len(seen) == 1
    assert seen[0].observed_value == payload
    assert seen[0].auth_cookies[0]["httpOnly"] is True
    assert seen[0].policy.allowed_hosts == ("bank.example:8443",)
    assert "admin-secret" not in result.content
    verify = xss_verify_admin_stored_tool(store, observations, auth, HTTP_POLICY)
    finding_result = verify.handler(
        {
            "baseline_call_id": "baseline", "write_call_id": "write",
            "read_call_id": "read", "probe_id": PROBE,
            "observation_call_id": "browser",
        },
        ToolContext(
            "run", "verify", frozenset({"baseline", "write", "read", "browser"}),
            scan_check="stored_xss", scan_target=args["display_url"],
        ),
    )
    assert finding_result.findings[0].verdict is Verdict.FAIL
    assert [ref.call_id for ref in finding_result.findings[0].evidence] == [
        "baseline", "write", "read", "browser",
    ]
    assert "admin-secret" not in finding_result.content


def test_admin_chain_rejects_unlinked_id_preexisting_probe_and_bearer_admin() -> None:
    payload = _probe_value(PROBE, "ctrl_z")
    assert payload is not None
    auth, store, observations = _setup(detail=True, payload=payload)
    browser = xss_browser_observe_admin_stored_tool(
        store, observations, auth, HTTP_POLICY, BROWSER_POLICY,
        lambda request: _result("ctrl_z"),
    )
    args = {
        "baseline_call_id": "baseline", "write_call_id": "write",
        "read_call_id": "read", "probe_id": PROBE, "display_url": DISPLAY_DETAIL,
        "auth_context_id": "admin", "action": "ctrl_z", "action_selector": "[data-preview]",
    }
    read = store.get("run", "read")
    read["request"]["url"] = ADMIN + "/admin/inquiries/other-id"
    assert browser.handler(args, ToolContext("run", "browser", frozenset({
        "baseline", "write", "read",
    }))).is_error
    read["request"]["url"] = DETAIL
    baseline = store.get("run", "baseline")
    baseline["response"]["body"]["text"] = json.dumps({"title": payload})
    assert browser.handler(args, ToolContext("run", "browser2", frozenset({
        "baseline", "write", "read",
    }))).is_error
    baseline["response"]["body"]["text"] = '{"items":[]}'
    read["request"]["auth_context_id"] = "customer"
    assert browser.handler(args, ToolContext("run", "browser3", frozenset({
        "baseline", "write", "read",
    }))).is_error


def test_admin_list_must_show_created_id_and_probe_in_one_item() -> None:
    auth, store, observations = _setup()
    read = store.get("run", "read")
    read["response"]["body"]["text"] = json.dumps({"items": [
        {"id": INQUIRY, "title": "safe"},
        {"id": "b2222222-2222-4222-8222-222222222222", "title": PAYLOAD},
    ]})
    browser = xss_browser_observe_admin_stored_tool(
        store, observations, auth, HTTP_POLICY, BROWSER_POLICY,
        lambda request: _result("click_payload"),
    )
    output = browser.handler({
        "baseline_call_id": "baseline", "write_call_id": "write",
        "read_call_id": "read", "probe_id": PROBE,
        "display_url": DISPLAY_LIST, "auth_context_id": "admin",
        "action": "click_payload",
    }, ToolContext("run", "browser", frozenset({"baseline", "write", "read"})))
    assert output.is_error
    assert observations.get("run", "browser") is None


def test_admin_action_must_not_have_fired_before_interaction() -> None:
    auth, store, observations = _setup()
    browser = xss_browser_observe_admin_stored_tool(
        store, observations, auth, HTTP_POLICY, BROWSER_POLICY,
        lambda request: _result("click_payload", before=True),
    )
    output = browser.handler({
        "baseline_call_id": "baseline", "write_call_id": "write",
        "read_call_id": "read", "probe_id": PROBE,
        "display_url": DISPLAY_LIST, "auth_context_id": "admin",
        "action": "click_payload",
    }, ToolContext("run", "browser", frozenset({"baseline", "write", "read"})))
    assert output.is_error
    assert observations.get("run", "browser") is None


def test_attachment_action_requires_real_fixed_png_multipart_write() -> None:
    filename = _probe_value(PROBE, "attachment_preview")
    assert filename is not None
    auth, store, observations = _setup(detail=True, payload=filename)
    observer_called = []
    browser = xss_browser_observe_admin_stored_tool(
        store, observations, auth, HTTP_POLICY, BROWSER_POLICY,
        lambda request: observer_called.append(request) or _result("attachment_preview"),
    )
    output = browser.handler({
        "baseline_call_id": "baseline", "write_call_id": "write",
        "read_call_id": "read", "probe_id": PROBE,
        "display_url": DISPLAY_DETAIL, "auth_context_id": "admin",
        "action": "attachment_preview", "action_selector": "[data-preview]",
    }, ToolContext("run", "browser", frozenset({"baseline", "write", "read"})))
    assert output.is_error
    assert not observer_called


@pytest.mark.parametrize("action", ["click_payload", "ctrl_z", "attachment_preview"])
def test_program_owned_admin_actions_require_one_visible_target(action: str) -> None:
    class Locator:
        def count(self):
            return 1

        def is_visible(self):
            return True

        def is_enabled(self):
            return True

        def evaluate(self, script, *args):
            return True

        def click(self, **kwargs):
            page.clicked = True

    class Page:
        def __init__(self):
            self.clicked = False
            self.selectors = []
            self.keyboard = self

        def locator(self, selector):
            self.selectors.append(selector)
            return Locator()

        def evaluate(self, script, *args):
            return False

        def press(self, key):
            assert key == "Control+z"
            self.key_pressed = True

    page = Page()
    request = BrowserObservationRequest(
        display_url=DISPLAY_DETAIL, probe_id=PROBE, observed_value=PAYLOAD,
        policy=BROWSER_POLICY, admin_action=action,
        admin_action_selector="[data-preview]" if action != "click_payload" else "",
    )
    assert _perform_admin_action(page, request, 1000) == (True, False)
    assert page.clicked
    assert page.selectors == (
        [f'[onclick*="{PROBE}"]'] if action == "click_payload" else ["[data-preview]"]
    )
    assert getattr(page, "key_pressed", False) is (action == "ctrl_z")


def test_ctrl_z_does_not_require_probe_visible_before_undo() -> None:
    class Locator:
        def count(self): return 1
        def is_visible(self): return True
        def is_enabled(self): return True
        def evaluate(self, script, *args):
            assert "document.body.innerText" not in script
            assert "답변 안내" in script and "preview" in script
            return True
        def click(self, **kwargs): pass

    class Page:
        keyboard = None

        def __init__(self): self.keyboard = self
        def locator(self, selector): return Locator()
        def evaluate(self, script, *args): return False
        def press(self, key): pass

    request = BrowserObservationRequest(
        display_url=DISPLAY_DETAIL, probe_id=PROBE, observed_value=PAYLOAD,
        policy=BROWSER_POLICY, admin_action="ctrl_z",
        admin_action_selector="[data-preview]",
    )
    assert _perform_admin_action(Page(), request, 1000) == (True, False)


def test_admin_planner_requires_individually_mapped_customer_post_and_admin_reads() -> None:
    from dataclasses import replace

    candidate = XssInputCandidate(
        candidate_id="customer-title", method="POST", url=WRITE,
        location="json_body", parameter="title", requires_approval=True,
        observed_in=("captured_request",), evidence_call_ids=("source",),
    )
    intent = IntentTask(
        id="admin-stored", intent="Check admin display", task="Check title click",
        instructions="Use observed routes", target=DISPLAY_LIST,
        candidate_id=candidate.candidate_id, profile_id="xss_proof",
        tools=(
            "http_request", "http_send", "auth_context_handoff",
            "xss_cookie_session_handoff",
            "xss_admin_stored_probe_plan", "xss_browser_observe_admin_stored",
            "xss_verify_admin_stored",
        ), max_steps=9, max_tool_calls=8,
    )
    requests = (
        {"tool": "http_request", "method": "GET", "url": LIST, "max_calls": 2},
        {"tool": "http_send", "method": "POST", "url": WRITE, "max_calls": 1},
    )
    decision = PlannerDecision(
        round_index=1, action=PlannerAction.CONTINUE,
        summary="Check", intents=(intent,), permission_requests=requests,
        permission_intents={0: (intent.id,), 1: (intent.id,)},
    )
    spec = ObjectiveSpec(
        "Confirm stored XSS", scope=ScopeSpec(target_urls=(DISPLAY_LIST, WRITE)),
        metadata={"goal_kind": "xss_execution"},
    )
    state = ExplorationState(run_id="run", input_candidates=(candidate,))
    assert xss_workflow_issue(spec, decision, state=state) is None
    wrong_post = replace(decision, permission_requests=(
        requests[0], {**requests[1], "url": ADMIN + "/api/support/inquiries"},
    ))
    assert xss_workflow_issue(spec, wrong_post, state=state)[1] == "xss_post_approval_missing"
    missing_browser = replace(decision, intents=(replace(
        intent, tools=tuple(tool for tool in intent.tools
                            if tool != "xss_browser_observe_admin_stored"),
    ),))
    assert xss_workflow_issue(spec, missing_browser, state=state)[1] == "xss_workflow_plan"
    missing_customer_handoff = replace(decision, intents=(replace(
        intent, tools=tuple("browser_login" if tool == "auth_context_handoff" else tool
                           for tool in intent.tools),
    ),))
    assert xss_workflow_issue(spec, missing_customer_handoff, state=state)[1] == (
        "xss_workflow_plan"
    )
    upload_candidate = replace(candidate, location="multipart_filename", parameter="file")
    upload_intent = replace(
        intent, candidate_id=upload_candidate.candidate_id,
        tools=tuple("xss_send_png_attachment" if tool == "http_send" else tool
                    for tool in intent.tools),
    )
    upload_decision = replace(
        decision, intents=(upload_intent,), permission_requests=(
            requests[0], {**requests[1], "tool": "xss_send_png_attachment"},
        ),
    )
    upload_state = replace(state, input_candidates=(upload_candidate,))
    assert xss_workflow_issue(spec, upload_decision, state=upload_state) is None
    assert xss_workflow_issue(spec, decision, state=upload_state)[1] == (
        "xss_post_surface_unsupported"
    )
