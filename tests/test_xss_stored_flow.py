"""The one-call stored XSS host verifier (xss_verify_stored_flow), phase 1.

What is real: the tool, `resolve_baseline`, `send_recorded`, the TransactionStore, the
AuthContextStore, the Policy Guard with its approval ledger, the executor, the agent loop and
engine finalization. What is scripted: the target (an `httpx.MockTransport` application
that keeps every request it received) and the browser observer (it reports what a browser
would see of that application's stored value). No network, no Playwright.

Expected values come from the fixture inputs written here (recorded bodies, the canary
literal, the approval record), not from the code under test.
"""

from __future__ import annotations

import hashlib
import html
import json
from dataclasses import replace
from email import policy as email_policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import httpx
import pytest

from base_harness.config import Approval, LoopLimits, PolicyConfig, ToolLimits
from base_harness.engine.run_state import _RunAccumulator
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.settlement import SettlementStore, verified_xss_rows
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.common.http import send_recorded
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
)
from base_harness.tools.builtin.xss.payload_portfolio import stored_img_onerror_canary
from base_harness.tools.builtin.xss.stored_flow import (
    MANIFEST_SCHEMA,
    xss_verify_stored_flow_tool,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PolicyDecision,
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
    ToolStatus,
    Verdict,
    WorkerExecutionArtifact,
)
from base_harness.verdict_tiers import (
    VERIFIER_ATTESTED,
    VERIFIER_OUTCOME_UNATTESTED,
    policy_from_requirements,
)
from base_harness.worker_profiles import (
    HOST_VERIFIER_TOOLS,
    XSS_STORED_FLOW_TOOL,
    VerifierRequirements,
    load_profiles,
)

TOOL = "xss_verify_stored_flow"
WORKER = "worker-1"
RUN = "run-1"
BASE = "w1"  # call ID of the recorded normal write
CALL = "f1"  # call ID of the flow call
ORIGIN = "https://shop.example"
WRITE = ORIGIN + "/api/profile"
DISPLAY = ORIGIN + "/profile"
ADMIN_DISPLAY = ORIGIN + "/admin/users"
SHELL = ORIGIN + "/app"
API_READ = ORIGIN + "/api/me"
OTHER_ORIGIN_DISPLAY = "https://admin.shop.example/users"
REF = "FLOW-1"
PROBE = "__xss_probe_0123456789ab"
# The canary as xss_probe_plan (mode stored) writes it for that probe ID.
CANARY = '<img src="data:image/png;base64,AA" onerror="window.__xss_probe_0123456789ab=1">'
JSON_BODY = '{"nickname": "alice", "score": 1.50, "bio": "hi \\u00e9"}'
JSON_TYPE = "application/json"
FORM_BODY = "nickname=alice&bio=a+b%26c&age=30"
FORM_TYPE = "application/x-www-form-urlencoded"
RECORDED_TOKEN = "recorded-token-zzzz9999"
CUSTOMER_TOKEN = "customer-token-aaaa1111"
ADMIN_TOKEN = "admin-token-bbbb2222"
EVIDENCE = [f"{CALL}.http.0001", f"{CALL}.http.0002", f"{CALL}.http.0003"]
MP_BOUNDARY = "----WebKitFormBoundaryQ7xRzL1dA9"
MP_TYPE = f"multipart/form-data; boundary={MP_BOUNDARY}"
MP_ATTACHMENT = "plain attachment\r\n-- second line --\r\n"


def _mp(*parts: tuple[str, str, str], boundary: str = MP_BOUNDARY) -> str:
    """A browser-shaped multipart body from (part headers after the name, name, value)."""
    return "".join(
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"{extra}\r\n\r\n'
        f"{value}\r\n"
        for extra, name, value in parts
    ) + f"--{boundary}--\r\n"


MP_FILE = '; filename="note.txt"\r\nContent-Type: text/plain'
MP_BODY = _mp(
    ("", "nickname", "alice"), ("", "bio", "line one\r\nline two"),
    ("\r\nContent-Type: text/plain; charset=utf-8", "topic", "general"),
)
# The same write with a file sibling: never resent, whichever part is the target.
MP_BODY_WITH_FILE = _mp(
    ("", "nickname", "alice"), ("", "bio", "line one\r\nline two"),
    (MP_FILE, "attachment", MP_ATTACHMENT),
)


def _mime_fields(content_type: str, raw: bytes) -> list[tuple[str, str | None, bytes]]:
    """The form as a server's MIME parser reads it (the standard library's, not ours)."""
    message = BytesParser(policy=email_policy.HTTP).parsebytes(
        f"Content-Type: {content_type}\r\n\r\n".encode() + raw)
    return [
        (part.get_param("name", header="content-disposition"), part.get_filename(),
         part.get_payload(decode=True))
        for part in message.iter_parts()
    ]


class App:
    """A profile application: one stored nickname, shown on several pages."""

    def __init__(self, *, render: str = "html") -> None:
        self.render = render  # "html": written into the page as is; "text": escaped
        self.value = "alice"
        self.requests: list[httpx.Request] = []
        self.write_status = 200
        self.read_status = 200
        self.read_error = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if request.method == "POST" and path == "/api/profile":
            if self.write_status != 200:
                return httpx.Response(self.write_status, json={"error": "refused"})
            content_type = request.headers.get("content-type", "")
            if content_type.startswith("multipart/form-data"):
                parts = _mime_fields(content_type, request.content)
                self.value = next(
                    (value.decode("utf-8", "replace") for name, filename, value in parts
                     if name == "nickname" and filename is None), self.value)
                return httpx.Response(200, json={"ok": True})
            raw = request.content.decode("utf-8")
            if "json" in content_type:
                fields = json.loads(raw)
            else:
                fields = dict(parse_qsl(raw, keep_blank_values=True))
            self.value = fields["nickname"]
            return httpx.Response(200, json={"ok": True})
        if request.method == "GET" and path in {"/profile", "/admin/users", "/users"}:
            if self.read_error:
                raise httpx.ConnectError("unreachable", request=request)
            shown = self.value if self.render == "html" else html.escape(self.value)
            return httpx.Response(
                self.read_status, html=f"<html><body><p id=n>{shown}</p></body></html>")
        if request.method == "GET" and path == "/app":
            return httpx.Response(200, html="<html><body><div id=app></div></body></html>")
        if request.method == "GET" and path == "/api/me":
            return httpx.Response(200, json={"nickname": self.value})
        return httpx.Response(404, text="not found")

    def seen(self) -> list[tuple[str, str]]:
        return [(request.method, request.url.path) for request in self.requests]

    def posts(self) -> list[httpx.Request]:
        return [request for request in self.requests if request.method == "POST"]


class Observer:
    """Reports what a browser would see of the application's stored value."""

    def __init__(self, app: App) -> None:
        self.app = app
        self.requests: list[BrowserObservationRequest] = []
        self.fail_on = ""  # "baseline" or "probe": the observer raises
        self.blocked_on = ""
        self.dirty_baseline = False
        self.reload_reproduces = True

    def __call__(self, request: BrowserObservationRequest) -> BrowserObservationResult:
        self.requests.append(request)
        role = "baseline" if request.baseline_control else "probe"
        if self.fail_on == role:
            raise RuntimeError("browser navigation incomplete or outside read-only scope")
        common: dict[str, Any] = {
            "observation_complete": True, "requests_seen": 3, "observation_window_ms": 1500,
            "blocked_requests": 2 if self.blocked_on == role else 0,
        }
        stored = request.observed_value in self.app.value
        if role == "baseline" and self.dirty_baseline:
            return BrowserObservationResult(
                render_mode="html", literal_value_visible=False, dom_element_created=True,
                probe_executed=True, reproduced_after_reload=True, probe_before_render=None,
                probe_after_render=1, probe_after_reload=1, **common)
        if not stored:
            return BrowserObservationResult(
                render_mode="undetermined", literal_value_visible=False,
                dom_element_created=False, probe_executed=False, reproduced_after_reload=True,
                probe_before_render=None, probe_after_render=None, probe_after_reload=None,
                **common)
        if self.app.render == "html":
            return BrowserObservationResult(
                render_mode="html", literal_value_visible=False, dom_element_created=True,
                probe_executed=True, reproduced_after_reload=self.reload_reproduces,
                probe_before_render=None, probe_after_render=1,
                probe_after_reload=1 if self.reload_reproduces else None, **common)
        return BrowserObservationResult(
            render_mode="text", literal_value_visible=True, dom_element_created=False,
            probe_executed=False, reproduced_after_reload=True, probe_before_render=None,
            probe_after_render=None, probe_after_reload=None, **common)


class Kit:
    """One worker with a recorded write and the flow tool over a real Policy Guard."""

    def __init__(
        self, tmp_path: Path, *, app: App | None = None, body: str = JSON_BODY,
        content_type: str = JSON_TYPE, approvals: tuple[Approval, ...] | None = None,
        secrets: tuple[str, ...] = (), with_auth: bool = False,
        recorded_auth: bool | None = None,
        repeat_safe: tuple[str, ...] = (DISPLAY, ADMIN_DISPLAY, SHELL, API_READ),
    ) -> None:
        self.app = app or App()
        self.transport = httpx.MockTransport(self.app)
        self.store = TransactionStore()
        self.observations = XssObservationStore()
        self.observer = Observer(self.app)
        self.limits = ToolLimits()
        self.artifact_root = tmp_path / "xss_flow"
        self.auth = AuthContextStore() if with_auth else None
        if self.auth is not None:
            self.auth.register(
                "customer", origin=ORIGIN, headers={"Authorization": f"Bearer {CUSTOMER_TOKEN}"})
            self.auth.register(
                "admin", origin=ORIGIN, headers={"Authorization": f"Bearer {ADMIN_TOKEN}"})
            self.auth.register(
                "remote_admin", origin="https://admin.shop.example",
                headers={"Authorization": "Bearer remote-admin-token-cccc"})
        self.policy = PolicyConfig(
            allowed_hosts=("shop.example:443", "admin.shop.example:443"),
            repeat_safe_get_targets=repeat_safe,
            approvals=(Approval(REF, TOOL, "POST", WRITE, max_calls=1),)
            if approvals is None else approvals,
        )
        self.guard = DefaultPolicyGuard(self.policy)
        self.authorized: list[tuple[str, str, str, PolicyDecision]] = []
        internal = ToolSpec(
            name=TOOL, description="", parameters={"type": "object"},
            handler=lambda arguments, context: "", mutating=True, url_params=("url",),
        )

        def authorize(method: str, url: str, worker_run_id: str) -> PolicyDecision:
            decision = self.guard.check(
                internal, {"method": method, "url": url}, worker_run_id=worker_run_id)
            self.authorized.append((method, url, worker_run_id, decision))
            return decision

        self.tool = xss_verify_stored_flow_tool(
            self.store, self.observations, self.observer,
            policy=self.policy, limits=self.limits, artifact_root=self.artifact_root,
            authorize=authorize, available=self.available_for, auth_store=self.auth,
            transport=self.transport, extra_secrets=lambda: secrets,
            probe_id_factory=lambda: PROBE,
        )
        self.registry = ToolRegistry()
        self.registry.register(self.tool)
        self.executor = DefaultToolExecutor(self.registry, self.guard, ToolLimits())
        # The normal write carries a credential header when the run has auth contexts.
        self.recorded_auth = with_auth if recorded_auth is None else recorded_auth
        self.record(body, content_type)

    def available_for(self, method: str, url: str, worker_run_id: str) -> bool:
        return self.guard.has_available_approval(
            TOOL, method, url, worker_run_id=worker_run_id)

    def available(self) -> bool:
        """Whether the write approval is still unspent (reads only)."""
        return self.available_for("POST", WRITE, WORKER)

    def record(
        self, body: str | bytes, content_type: str, call_id: str = BASE,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """The worker's normal write, recorded through the HTTP tools' sending path."""
        headers = {
            "Content-Type": content_type, "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest", "User-Agent": "recorder",
        }
        if self.recorded_auth:
            headers["Authorization"] = f"Bearer {RECORDED_TOKEN}"
        headers.update(extra_headers or {})
        record = send_recorded(
            {"method": "POST", "url": WRITE, "headers": headers},
            body, ToolContext(WORKER, call_id, timeout_s=5.0),
            store=self.store, limits=self.limits, transport=self.transport, proxy=None,
            auth_store=None,
        )
        assert record["response"]["status"] == 200
        self.app.requests.clear()
        self.app.value = "alice"
        return record

    def arguments(self, **changes: Any) -> dict[str, Any]:
        arguments = {"write_baseline_call_id": BASE, "location": "json_body",
                     "target_field": "nickname", "display_url": DISPLAY, **changes}
        return {name: value for name, value in arguments.items() if value is not None}

    def call(self, call_id: str = CALL, **changes: Any) -> ToolOutput:
        output = self.tool.handler(
            self.arguments(**changes), ToolContext(WORKER, call_id, timeout_s=90.0))
        assert isinstance(output, ToolOutput)
        return output

    def execute(self, call_id: str = CALL, **changes: Any):
        """The same call through the real executor (resolve_arguments, guard, handler)."""
        return self.executor.execute(
            ToolCall(call_id, TOOL, self.arguments(**changes)), ToolContext(WORKER, call_id))

    def directory(self, call_id: str = CALL) -> Path:
        return self.artifact_root / WORKER / call_id

    def manifest(self, call_id: str = CALL) -> dict[str, Any]:
        return json.loads((self.directory(call_id) / "manifest.json").read_text("utf-8"))

    def artifact_text(self, call_id: str = CALL) -> str:
        return "".join(
            path.read_text("utf-8") for path in sorted(self.directory(call_id).iterdir()))


def _finding(output: ToolOutput):
    (finding,) = output.findings
    return finding


def _summary(output: ToolOutput) -> dict[str, Any]:
    return json.loads(output.content)


# --------------------------------------------------------------------------- FAIL and PASS


def test_canary_is_the_stored_probe_plan_literal() -> None:
    assert stored_img_onerror_canary(PROBE) == CANARY
    with pytest.raises(ValueError):
        stored_img_onerror_canary("window.alert")


def test_json_body_stored_execution_is_fail_with_one_single_field_write(tmp_path: Path) -> None:
    kit = Kit(tmp_path)
    output = kit.call()

    finding = _finding(output)
    assert (finding.check, finding.verdict, finding.reason_code) == (
        "xss", Verdict.FAIL, "XSS_BROWSER_EXECUTION")
    assert finding.target == DISPLAY and finding.missing_evidence == ()
    assert finding.remediation and finding.confirmed_impact
    # Exactly: read before, one write, read after. Never a second write.
    assert kit.app.seen() == [("GET", "/profile"), ("POST", "/api/profile"), ("GET", "/profile")]
    (post,) = kit.app.posts()
    # The recorded body with only the target field replaced: member order, the number as it
    # was written (1.50) and the sibling string are the recorded ones.
    assert post.content.decode("utf-8") == (
        '{"nickname":' + json.dumps(CANARY) + ',"score":1.50,"bio":"hi \\u00e9"}')
    assert json.loads(post.content) == {"nickname": CANARY, "score": 1.5, "bio": "hi é"}
    assert post.headers["content-type"] == JSON_TYPE
    assert post.headers["accept"] == "application/json"
    assert post.headers["x-requested-with"] == "XMLHttpRequest"
    # The recorded credential is never copied; this call named no auth context.
    assert all("authorization" not in request.headers for request in kit.app.requests)
    # Evidence: the three transactions this call produced, each recorded as its product.
    assert [ref.call_id for ref in finding.evidence] == EVIDENCE
    assert [ref.note for ref in finding.evidence] == ["변경 전 조회", "프로브 쓰기", "쓰기 후 조회"]
    for call_id in EVIDENCE:
        record = kit.store.get(WORKER, call_id)
        assert record is not None and record["producer_call_id"] == CALL
    # Baseline observation first, then the post-write one, on the display path.
    assert [(r.baseline_control, r.display_url, r.probe_id, r.observed_value)
            for r in kit.observer.requests] == [
        (True, DISPLAY, PROBE, CANARY), (False, DISPLAY, PROBE, CANARY)]
    assert all(r.require_queryless_subrequests and r.auth_headers == {}
               for r in kit.observer.requests)
    probe = kit.observations.get(WORKER, f"{CALL}.browser.probe")
    control = kit.observations.get(WORKER, f"{CALL}.browser.baseline")
    assert probe is not None and control is not None
    assert (probe["observation_kind"], probe["write_transaction_id"],
            probe["source_transaction_id"], probe["baseline_transaction_id"]) == (
        "stored_flow", EVIDENCE[1], EVIDENCE[2], EVIDENCE[0])
    # One approval unit, spent by this call and reported on the output.
    assert (output.approval_ref, output.approval_remaining) == (REF, 0)
    assert [(m, u, w, d.allowed) for m, u, w, d in kit.authorized] == [
        ("POST", WRITE, WORKER, True)]
    assert not kit.available()
    summary = _summary(output)
    assert (summary["verdict"], summary["reason_code"], summary["write_sent"],
            summary["approval_spent"], summary["evidence_call_ids"]) == (
        "FAIL", "XSS_BROWSER_EXECUTION", True, True, EVIDENCE)
    assert summary["cleanup"] == {"status": "NOT_REQUESTED"}
    # The manifest whose digest the loop attests.
    manifest = kit.manifest()
    assert output.verifier_artifact_sha256 == hashlib.sha256(
        (kit.directory() / "manifest.json").read_bytes()).hexdigest()
    assert (manifest["schema_version"], manifest["verdict"], manifest["reason_code"],
            manifest["write_sent"], manifest["probe_id"]) == (
        MANIFEST_SCHEMA, "FAIL", "XSS_BROWSER_EXECUTION", True, PROBE)
    assert [(t["transaction_id"], t["role"], t["status"]) for t in manifest["transactions"]] == [
        (EVIDENCE[0], "baseline_read", 200), (EVIDENCE[1], "probe_write", 200),
        (EVIDENCE[2], "post_write_read", 200)]
    assert manifest["transactions"][1]["request_body_sha256"] == hashlib.sha256(
        post.content).hexdigest()
    assert manifest["approvals"] == [{"role": "write", "approval_ref": REF}]
    assert RECORDED_TOKEN not in kit.artifact_text() + output.content + repr(finding)


def test_form_body_stored_execution_is_fail(tmp_path: Path) -> None:
    kit = Kit(tmp_path, body=FORM_BODY, content_type=FORM_TYPE)
    output = kit.call(location="form_body")

    finding = _finding(output)
    assert (finding.verdict, finding.reason_code) == (Verdict.FAIL, "XSS_BROWSER_EXECUTION")
    assert kit.app.seen() == [("GET", "/profile"), ("POST", "/api/profile"), ("GET", "/profile")]
    (post,) = kit.app.posts()
    raw = post.content.decode("utf-8")
    # As the application reads it: the canary in the target field, siblings and order as
    # recorded ("a+b%26c" is the value "a b&c").
    assert parse_qsl(raw, keep_blank_values=True, strict_parsing=True) == [
        ("nickname", CANARY), ("bio", "a b&c"), ("age", "30")]
    # The canary is percent-encoded: no markup character is sent raw in a form body.
    assert not set('<>" ') & set(raw)
    assert post.headers["content-type"] == FORM_TYPE
    assert [ref.call_id for ref in finding.evidence] == EVIDENCE
    assert (output.approval_ref, output.approval_remaining) == (REF, 0)


def test_multipart_body_stored_execution_is_fail_and_resends_every_other_part(
    tmp_path: Path,
) -> None:
    """BUG-18: a recorded text-only multipart write is replayed with its exact Content-Type
    (boundary included) and only the target text part changed."""
    kit = Kit(tmp_path, body=MP_BODY, content_type=MP_TYPE)
    output = kit.call(location="multipart_body")

    finding = _finding(output)
    assert (finding.verdict, finding.reason_code) == (Verdict.FAIL, "XSS_BROWSER_EXECUTION")
    assert kit.app.seen() == [("GET", "/profile"), ("POST", "/api/profile"), ("GET", "/profile")]
    (post,) = kit.app.posts()
    # Byte for byte: the recorded body with only the nickname value replaced.
    assert MP_BODY.count("\r\n\r\nalice\r\n") == 1
    assert post.content.decode("utf-8") == MP_BODY.replace(
        "\r\n\r\nalice\r\n", "\r\n\r\n" + CANARY + "\r\n")
    assert post.headers["content-type"] == MP_TYPE
    assert _mime_fields(MP_TYPE, post.content) == [
        ("nickname", None, CANARY.encode()),
        ("bio", None, b"line one\r\nline two"),
        ("topic", None, b"general"),
    ]
    assert [ref.call_id for ref in finding.evidence] == EVIDENCE
    assert (output.approval_ref, output.approval_remaining) == (REF, 0)
    assert [(m, u, d.allowed) for m, u, _, d in kit.authorized] == [("POST", WRITE, True)]
    manifest = kit.manifest()
    assert manifest["template_id"] == "stored_post_multipart_body_img_onerror_variable_v1"
    assert manifest["transactions"][1]["request_body_sha256"] == hashlib.sha256(
        post.content).hexdigest()


_PNG_BYTES = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe"


def _binary_attachment() -> bytes:
    head, _, tail = MP_BODY_WITH_FILE.encode().partition(MP_ATTACHMENT.encode())
    return head + _PNG_BYTES + tail


@pytest.mark.parametrize(("body", "content_type", "changes"), [
    # The target is a file part, not a text field.
    (MP_BODY_WITH_FILE, MP_TYPE, {"target_field": "attachment"}),
    # Review BLOCK 1: the target is a text field but a sibling is a (text) file part.
    (MP_BODY_WITH_FILE, MP_TYPE, {}),
    # Review BLOCK 2: an unquoted boundary with a tspecial (a server may end it at ":").
    (_mp(("", "nickname", "alice"), boundary="a:b"), "multipart/form-data; boundary=a:b", {}),
    # Review BLOCK 4: a sibling part's Content-Type is malformed.
    (MP_BODY.replace("text/plain; charset=utf-8", "text/plain;"), MP_TYPE, {}),
    # The recorded Content-Type has no boundary.
    (MP_BODY, "multipart/form-data", {}),
    # The recorded body was cut before its closing delimiter.
    (MP_BODY[: MP_BODY.rindex(f"--{MP_BOUNDARY}--")], MP_TYPE, {}),
    # A binary file part: its text record is lossy and could not be resent unchanged.
    (_binary_attachment(), MP_TYPE, {}),
    # The location does not match the recorded body.
    (MP_BODY, MP_TYPE, {"location": "form_body"}),
])
def test_unreadable_multipart_write_is_refused_before_anything_is_sent(
    tmp_path: Path, body: str | bytes, content_type: str, changes: dict[str, Any],
) -> None:
    kit = Kit(tmp_path, body=body, content_type=content_type)
    output = kit.call(**{"location": "multipart_body", **changes})

    assert output.is_error and "BASELINE_BODY_UNSUPPORTED" in output.content
    assert output.findings == ()
    assert kit.app.requests == [] and kit.authorized == []
    assert kit.available() and not kit.directory().exists()


def test_multipart_write_recorded_with_competing_content_types_is_refused_before_sending(
    tmp_path: Path,
) -> None:
    """Review BLOCK 3: a recorded request with a second Content-Type line has no single
    reading, so it is not a baseline; the paired single-line record is the FAIL case above."""
    kit = Kit(tmp_path, body=MP_BODY, content_type=MP_TYPE)
    kit.store.get(WORKER, BASE)["request"]["headers"].append(
        {"name": "content-type", "value": "text/plain"})
    output = kit.call(location="multipart_body")

    assert output.is_error and "BASELINE_BODY_UNSUPPORTED" in output.content
    assert "Content-Type" in output.content and output.findings == ()
    assert kit.app.requests == [] and kit.authorized == []
    assert kit.available() and not kit.directory().exists()


def test_multipart_write_with_a_credential_part_is_unreplayable_and_spends_nothing(
    tmp_path: Path,
) -> None:
    body = _mp(("", "nickname", "alice"), ("", "password", "hunter2-not-a-secret"))
    kit = Kit(tmp_path, body=body, content_type=MP_TYPE)
    output = kit.call(location="multipart_body")

    finding = _finding(output)
    assert (finding.verdict, finding.reason_code) == (
        Verdict.REVIEW, "XSS_FLOW_BASELINE_UNREPLAYABLE")
    summary = _summary(output)
    assert (summary["write_sent"], summary["approval_spent"]) == (False, False)
    assert kit.app.posts() == [] and kit.authorized == [] and kit.available()


def test_literal_display_without_execution_is_a_scoped_pass(tmp_path: Path) -> None:
    """Paired with the FAIL case above: the same flow against an application that escapes."""
    kit = Kit(tmp_path, app=App(render="text"))
    output = kit.call()

    finding = _finding(output)
    assert (finding.check, finding.verdict, finding.reason_code) == (
        "xss", Verdict.PASS, "XSS_BROWSER_SAFE_RENDER")
    assert finding.missing_evidence == () and finding.remediation == ""
    assert finding.confirmed_impact == ""
    # Scoped: one syntax, one field, one display path, one observation time; and the value
    # the host wrote is still there (phase 1 does not restore).
    assert any("한 구문" in line and "한 표시 경로" in line for line in finding.limitations)
    assert any("NOT_REQUESTED" in line and "/profile" in line for line in finding.limitations)
    assert kit.app.seen() == [("GET", "/profile"), ("POST", "/api/profile"), ("GET", "/profile")]
    assert kit.app.value == CANARY
    assert [ref.call_id for ref in finding.evidence] == EVIDENCE
    assert kit.manifest()["verdict"] == "PASS"
    assert (output.approval_ref, output.approval_remaining) == (REF, 0)


def test_value_shown_through_a_json_api_uses_read_url(tmp_path: Path) -> None:
    kit = Kit(tmp_path)
    output = kit.call(display_url=SHELL, read_url=API_READ)

    assert _finding(output).verdict is Verdict.FAIL
    assert _finding(output).target == SHELL
    # The HTTP reads go to the API; the browser opens the page.
    assert kit.app.seen() == [("GET", "/api/me"), ("POST", "/api/profile"), ("GET", "/api/me")]
    assert {r.display_url for r in kit.observer.requests} == {SHELL}


# --------------------------------------------------------------------------- REVIEW after the write


def test_reload_that_does_not_reproduce_is_review(tmp_path: Path) -> None:
    kit = Kit(tmp_path)
    kit.observer.reload_reproduces = False
    output = kit.call()

    finding = _finding(output)
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "XSS_BROWSER_CONFLICT")
    assert finding.missing_evidence and finding.remediation == ""
    assert len(kit.app.posts()) == 1 and _summary(output)["write_sent"] is True
    assert (output.approval_ref, output.approval_remaining) == (REF, 0)


@pytest.mark.parametrize("status", [401, 403, 500])
def test_rejected_write_is_review_spends_the_unit_and_is_never_resent(
    tmp_path: Path, status: int
) -> None:
    kit = Kit(tmp_path)
    kit.app.write_status = status
    output = kit.call()

    finding = _finding(output)
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "XSS_FLOW_WRITE_REJECTED")
    assert finding.missing_evidence
    # One write, no read or observation after it.
    assert kit.app.seen() == [("GET", "/profile"), ("POST", "/api/profile")]
    assert len(kit.observer.requests) == 1
    assert [ref.call_id for ref in finding.evidence] == EVIDENCE[:2]
    summary = _summary(output)
    assert (summary["write_sent"], summary["approval_spent"]) == (True, True)
    # The unit is spent whatever the target answered, and reported for APPROVAL_USED.
    assert (output.approval_ref, output.approval_remaining) == (REF, 0)
    assert not kit.available()
    # A second call finds no approval: blocked, and the target sees no further request.
    again = kit.execute("f2")
    assert again.status is ToolStatus.BLOCKED and "XSS_FLOW_WRITE_NOT_APPROVED" in again.content
    assert len(kit.app.posts()) == 1 and len(kit.app.requests) == 2


def test_stored_value_absent_from_the_display_path_is_review_with_handoff(
    tmp_path: Path,
) -> None:
    kit = Kit(tmp_path)
    output = kit.call(display_url=SHELL)  # the shell page never contains the value

    finding = _finding(output)
    assert (finding.verdict, finding.reason_code) == (
        Verdict.REVIEW, "XSS_FLOW_DISPLAY_NOT_LINKED")
    assert len(kit.app.posts()) == 1 and len(kit.observer.requests) == 1
    assert _summary(output)["handoff"] == {
        "chain": "delayed_fire", "location": "json_body", "parameter": "nickname",
        "source_call_id": BASE}


def test_blocked_browser_requests_after_the_write_are_review(tmp_path: Path) -> None:
    kit = Kit(tmp_path)
    kit.observer.blocked_on = "probe"
    finding = _finding(kit.call())
    assert (finding.verdict, finding.reason_code) == (
        Verdict.REVIEW, "XSS_BROWSER_BLOCKED_REQUESTS")
    assert kit.observations.get(WORKER, f"{CALL}.browser.probe") is None


# --------------------------------------------------------------------------- nothing spent


def _truncated(kit: Kit) -> None:
    kit.store.get(WORKER, BASE)["request"]["body"]["truncated"] = True


def _baseline_browser_error(kit: Kit) -> None:
    kit.observer.fail_on = "baseline"


def _baseline_browser_blocked(kit: Kit) -> None:
    kit.observer.blocked_on = "baseline"


def _baseline_signal(kit: Kit) -> None:
    kit.observer.dirty_baseline = True


def _old_probe_on_page(kit: Kit) -> None:
    kit.app.value = '<img src=x onerror="window.__xss_probe_ffffffffffff=1">'


def _display_error(kit: Kit) -> None:
    kit.app.read_status = 500


def _display_unreachable(kit: Kit) -> None:
    kit.app.read_error = True


def _undo(kit: Kit) -> None:
    kit.store.get(WORKER, BASE)["request"]["body"]["truncated"] = False
    kit.observer.fail_on = kit.observer.blocked_on = ""
    kit.observer.dirty_baseline = False
    kit.app.value = "alice"
    kit.app.read_status, kit.app.read_error = 200, False


# (case, kit options, arrangement, call changes, expected status, expected code, GETs sent,
#  browser observations made)
PREFLIGHT = [
    ("unknown baseline", {}, None, {"write_baseline_call_id": "nope"},
     ToolStatus.INVALID_ARGS, "BASELINE_NOT_FOUND", 0, 0),
    ("field not in the body", {}, None, {"target_field": "missing"},
     ToolStatus.INVALID_ARGS, "TARGET_PARAM_NOT_FOUND", 0, 0),
    ("non-string target", {}, None, {"target_field": "score"},
     ToolStatus.INVALID_ARGS, "BASELINE_BODY_UNSUPPORTED", 0, 0),
    ("location does not fit the body", {}, None, {"location": "form_body"},
     ToolStatus.INVALID_ARGS, "BASELINE_BODY_UNSUPPORTED", 0, 0),
    ("truncated baseline body", {}, _truncated, {},
     ToolStatus.INVALID_ARGS, "BASELINE_BODY_UNSUPPORTED", 0, 0),
    ("nested JSON", {"body": '{"nickname": "alice", "meta": {"a": 1}}'}, None, {},
     ToolStatus.INVALID_ARGS, "BASELINE_BODY_UNSUPPORTED", 0, 0),
    ("display URL with a query", {}, None, {"display_url": DISPLAY + "?tab=1"},
     ToolStatus.INVALID_ARGS, "XSS_FLOW_DISPLAY_URL_INVALID", 0, 0),
    ("display URL with a fragment", {}, None, {"display_url": DISPLAY + "#top"},
     ToolStatus.INVALID_ARGS, "XSS_FLOW_DISPLAY_URL_INVALID", 0, 0),
    ("read URL on another origin", {}, None, {"read_url": "https://admin.shop.example/users"},
     ToolStatus.INVALID_ARGS, "XSS_FLOW_DISPLAY_URL_INVALID", 0, 0),
    ("unknown auth context", {}, None, {"write_auth_context_id": "ghost"},
     ToolStatus.INVALID_ARGS, "XSS_FLOW_AUTH_CONTEXT_UNKNOWN", 0, 0),
    ("display URL outside the run scope", {}, None,
     {"display_url": "https://elsewhere.example/profile"},
     ToolStatus.BLOCKED, "url_scope", 0, 0),
    ("display URL not declared repeat-safe", {}, None, {"display_url": ORIGIN + "/orders"},
     ToolStatus.BLOCKED, "XSS_FLOW_DISPLAY_NOT_REPEAT_SAFE", 0, 0),
    ("masked baseline value", {"body": '{"nickname": "alice", "note": "[masked]"}'}, None, {},
     ToolStatus.OK, "XSS_FLOW_BASELINE_UNREPLAYABLE", 0, 0),
    ("credential-named sibling", {"body": '{"nickname": "alice", "password": "hunter22"}'},
     None, {}, ToolStatus.OK, "XSS_FLOW_BASELINE_UNREPLAYABLE", 0, 0),
    ("known secret in a sibling",
     {"body": '{"nickname": "alice", "note": "ref s3cr3t-run-value"}',
      "secrets": ("s3cr3t-run-value",)},
     None, {}, ToolStatus.OK, "XSS_FLOW_BASELINE_UNREPLAYABLE", 0, 0),
    ("display path answers 500", {}, _display_error, {},
     ToolStatus.OK, "XSS_FLOW_BASELINE_READ_FAILED", 1, 0),
    ("display path unreachable", {}, _display_unreachable, {},
     ToolStatus.OK, "XSS_FLOW_BASELINE_READ_FAILED", 1, 0),
    ("old probe already on the page", {}, _old_probe_on_page, {},
     ToolStatus.OK, "XSS_FLOW_BASELINE_SIGNAL_PRESENT", 1, 0),
    ("baseline browser already shows a signal", {}, _baseline_signal, {},
     ToolStatus.OK, "XSS_FLOW_BASELINE_SIGNAL_PRESENT", 1, 1),
    ("baseline browser error", {}, _baseline_browser_error, {},
     ToolStatus.OK, "XSS_FLOW_BASELINE_BROWSER_INCOMPLETE", 1, 1),
    ("baseline browser blocked requests", {}, _baseline_browser_blocked, {},
     ToolStatus.OK, "XSS_FLOW_BASELINE_BROWSER_INCOMPLETE", 1, 1),
]


@pytest.mark.parametrize(
    ("options", "arrange", "changes", "status", "code", "gets", "observed"),
    [case[1:] for case in PREFLIGHT], ids=[case[0] for case in PREFLIGHT],
)
def test_call_that_ends_before_the_write_sends_no_write_and_spends_nothing(
    tmp_path: Path, options, arrange, changes, status, code, gets, observed
) -> None:
    """Through the real executor and guard. The max_calls=1 approval is intact afterwards:
    proven by the ledger and by a second call that then succeeds on the same record."""
    kit = Kit(tmp_path, **options)
    if arrange is not None:
        arrange(kit)
    result = kit.execute(**changes)

    assert result.status is status and code in result.content
    assert result.approval_ref == "" and result.approval_remaining is None
    assert kit.authorized == []  # the spend was never asked for
    assert kit.app.posts() == []
    assert kit.app.seen() == [("GET", "/profile")] * gets
    assert len(kit.observer.requests) == observed
    if status is ToolStatus.OK:
        (finding,) = result.findings
        assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, code)
        assert finding.missing_evidence and finding.remediation == ""
        assert json.loads(result.content)["write_sent"] is False
        assert json.loads(result.content)["approval_spent"] is False
        assert kit.manifest()["write_sent"] is False and kit.manifest()["approvals"] == []
    else:
        assert result.findings == ()
    assert kit.available()

    # The same approval record still pays for one valid call.
    _undo(kit)
    kit.record(JSON_BODY, JSON_TYPE, call_id="w2")
    valid = kit.execute("f2", write_baseline_call_id="w2")
    assert valid.status is ToolStatus.OK
    assert [f.verdict for f in valid.findings] == [Verdict.FAIL]
    assert (valid.approval_ref, valid.approval_remaining) == (REF, 0)
    assert len(kit.app.posts()) == 1 and not kit.available()


# --------------------------------------------------------------------------- approval


def _approval(tool: str = TOOL, url: str = WRITE, **changes: Any) -> Approval:
    return Approval(REF, tool, "POST", url, **{"max_calls": 1, **changes})


@pytest.mark.parametrize("approvals", [
    (),
    (_approval(tool="http_send"),),  # another tool's approval of the same URL
    (_approval(url=ORIGIN + "/api/*"),),  # a wildcard is not an exact write approval
    (_approval(url=ORIGIN + "/api/other"),),
    (_approval(expires_at="2000-01-01T00:00:00+00:00"),),
    (Approval(REF, TOOL, "PUT", WRITE),),
    (Approval(REF, TOOL, "GET", WRITE),),
], ids=["none", "http_send", "wildcard", "other_url", "expired", "other_method", "get"])
def test_missing_own_name_post_approval_blocks_before_anything_is_sent(
    tmp_path: Path, approvals
) -> None:
    kit = Kit(tmp_path, approvals=approvals)
    result = kit.execute()

    assert result.status is ToolStatus.BLOCKED
    assert "XSS_FLOW_WRITE_NOT_APPROVED" in result.content
    assert result.findings == () and result.approval_ref == ""
    assert kit.app.requests == [] and kit.observer.requests == [] and kit.authorized == []
    # The handler reports it as a policy refusal (the loop writes POLICY_BLOCK).
    direct = kit.call("f2")
    assert direct.policy_blocked and direct.is_error and direct.findings == ()

    # Allow twin: the exact own-name approval lets the same call through.
    allowed = Kit(tmp_path / "allowed")
    twin = allowed.execute()
    assert twin.status is ToolStatus.OK and twin.approval_ref == REF
    assert len(allowed.app.posts()) == 1


def test_approval_lost_between_the_precheck_and_the_write_is_blocked_unsent(
    tmp_path: Path,
) -> None:
    """The pre-check only reads. If the unit is gone when the handler asks to spend it, the
    write is not sent."""
    kit = Kit(tmp_path)
    spend = kit.observer.__call__

    def observe_and_lose_the_unit(request: BrowserObservationRequest):
        result = spend(request)
        kit.guard.check(
            ToolSpec(name=TOOL, description="", parameters={}, handler=lambda a, c: "",
                     mutating=True, url_params=("url",)),
            {"method": "POST", "url": WRITE}, worker_run_id=WORKER)
        return result

    tool = xss_verify_stored_flow_tool(
        kit.store, kit.observations, observe_and_lose_the_unit, policy=kit.policy,
        limits=kit.limits, artifact_root=kit.artifact_root,
        authorize=lambda m, u, w: kit.guard.check(
            ToolSpec(name=TOOL, description="", parameters={}, handler=lambda a, c: "",
                     mutating=True, url_params=("url",)),
            {"method": m, "url": u}, worker_run_id=w),
        available=kit.available_for, transport=kit.transport, probe_id_factory=lambda: PROBE,
    )
    output = tool.handler(kit.arguments(), ToolContext(WORKER, CALL, timeout_s=90.0))
    assert output.policy_blocked and "XSS_FLOW_WRITE_NOT_APPROVED" in output.content
    assert output.approval_ref == "" and kit.app.posts() == []


def test_call_with_too_little_time_left_for_the_write_does_not_send_it(tmp_path: Path) -> None:
    kit = Kit(tmp_path)
    output = kit.tool.handler(kit.arguments(), ToolContext(WORKER, CALL, timeout_s=20.0))
    assert _finding(output).reason_code == "XSS_FLOW_DEADLINE_BEFORE_WRITE"
    assert kit.app.posts() == [] and kit.available() and output.approval_ref == ""


def test_duplicate_call_id_is_refused_before_anything_is_sent(tmp_path: Path) -> None:
    kit = Kit(tmp_path, approvals=(Approval(REF, TOOL, "POST", WRITE, max_calls=2),))
    assert _finding(kit.call()).verdict is Verdict.FAIL
    sent = len(kit.app.requests)
    again = kit.call()
    assert again.is_error and "XSS_FLOW_ARTIFACT_CONFLICT" in again.content
    assert len(kit.app.requests) == sent and again.approval_ref == ""


# --------------------------------------------------------------------------- auth separation


def test_customer_write_and_admin_display_use_separate_contexts(tmp_path: Path) -> None:
    kit = Kit(tmp_path, with_auth=True)
    output = kit.call(
        display_url=ADMIN_DISPLAY, write_auth_context_id="customer",
        display_auth_context_id="admin",
    )

    finding = _finding(output)
    assert (finding.verdict, finding.target) == (Verdict.FAIL, ADMIN_DISPLAY)
    assert kit.app.seen() == [
        ("GET", "/admin/users"), ("POST", "/api/profile"), ("GET", "/admin/users")]
    before, post, after = kit.app.requests
    # The write carries the customer context and nothing else; the reads the admin context.
    assert post.headers["authorization"] == f"Bearer {CUSTOMER_TOKEN}"
    assert before.headers["authorization"] == after.headers["authorization"] == (
        f"Bearer {ADMIN_TOKEN}")
    # The browser gets the display context only: the write context never reaches it.
    assert [r.auth_headers for r in kit.observer.requests] == [
        {"Authorization": f"Bearer {ADMIN_TOKEN}"}] * 2
    assert CUSTOMER_TOKEN not in repr([
        (r.auth_headers, r.auth_cookies) for r in kit.observer.requests])
    # No credential value in what the model, the report or the artifacts receive.
    published = output.content + repr(finding) + kit.artifact_text()
    for secret in (CUSTOMER_TOKEN, ADMIN_TOKEN, RECORDED_TOKEN):
        assert secret not in published
    assert (output.approval_ref, output.approval_remaining) == (REF, 0)


def test_authenticated_recorded_write_without_a_write_context_is_review_unsent(
    tmp_path: Path,
) -> None:
    """A write recorded with a credential is never replayed anonymously: the anonymous
    replay would be refused (401/403) after the max_calls=1 approval was spent."""
    kit = Kit(tmp_path, with_auth=True)
    output = kit.call()

    finding = _finding(output)
    assert (finding.verdict, finding.reason_code) == (
        Verdict.REVIEW, "XSS_FLOW_WRITE_AUTH_REQUIRED")
    assert kit.app.requests == [] and kit.observer.requests == [] and kit.authorized == []
    assert kit.available() and output.approval_ref == ""
    assert _summary(output)["write_sent"] is False
    assert kit.manifest()["approvals"] == [] and kit.manifest()["write_sent"] is False
    # Allow twin: the same call naming the write context sends the write with it.
    allowed = Kit(tmp_path / "allowed", with_auth=True)
    twin = allowed.call(write_auth_context_id="customer")
    assert _finding(twin).verdict is Verdict.FAIL and twin.approval_ref == REF
    (post,) = allowed.app.posts()
    assert post.headers["authorization"] == f"Bearer {CUSTOMER_TOKEN}"


def test_recorded_write_with_a_cookie_is_review_without_a_write_context(
    tmp_path: Path,
) -> None:
    kit = Kit(tmp_path, recorded_auth=False)
    kit.record(JSON_BODY, JSON_TYPE, call_id="w2", extra_headers={"Cookie": "sid=s3cr3t-v"})
    output = kit.call(write_baseline_call_id="w2")
    assert _finding(output).reason_code == "XSS_FLOW_WRITE_AUTH_REQUIRED"
    assert kit.app.requests == [] and kit.available() and output.approval_ref == ""
    assert "s3cr3t-v" not in output.content + kit.artifact_text()


def test_recorded_write_with_a_csrf_header_is_unreplayable_and_spends_nothing(
    tmp_path: Path,
) -> None:
    """The host never copies an anti-CSRF header, so the replay would be refused after the
    spend; the call stops before anything is sent."""
    kit = Kit(tmp_path, with_auth=True)
    kit.record(JSON_BODY, JSON_TYPE, call_id="w2", extra_headers={"X-CSRF-Token": "c1"})
    output = kit.call(write_baseline_call_id="w2", write_auth_context_id="customer")
    assert _finding(output).reason_code == "XSS_FLOW_BASELINE_UNREPLAYABLE"
    assert kit.app.requests == [] and kit.observer.requests == []
    assert kit.available() and output.approval_ref == ""


def test_recorded_credentials_are_read_from_header_names_of_a_masked_copy() -> None:
    from base_harness.tools.builtin.xss.stored_flow import _recorded_credentials

    def record(**request: Any) -> dict[str, Any]:
        return {"request": request}

    masked = [{"name": "Authorization", "value": "[MASKED]"}]
    assert _recorded_credentials(record(headers=masked)) == (True, False)
    assert _recorded_credentials(record(headers=[], auth_context_id="c")) == (True, False)
    assert _recorded_credentials(record(headers=[], session_id="s")) == (True, False)
    assert _recorded_credentials(
        record(headers=[{"name": "X-XSRF-TOKEN", "value": "x"}])) == (False, True)
    assert _recorded_credentials(
        record(headers=[{"name": "Accept", "value": "*/*"}])) == (False, False)
    assert _recorded_credentials(None) == (False, False)


@pytest.mark.parametrize("approval", [
    Approval(REF, TOOL, "GET", WRITE),
    Approval(REF, TOOL, "POST", ORIGIN + "/api/other"),
    Approval(REF, "http_send", "POST", WRITE),
], ids=["get_method", "other_url", "other_tool"])
def test_spend_matches_tool_method_and_url_even_if_the_precheck_lies(
    tmp_path: Path, approval: Approval,
) -> None:
    """The spend is the guard's own decision for the resolved POST URL: an approval of
    another method, URL or tool never authorizes the write."""
    kit = Kit(tmp_path, approvals=(approval,))
    tool = xss_verify_stored_flow_tool(
        kit.store, kit.observations, kit.observer, policy=kit.policy, limits=kit.limits,
        artifact_root=kit.artifact_root,
        authorize=lambda m, u, w: kit.guard.check(
            ToolSpec(name=TOOL, description="", parameters={}, handler=lambda a, c: "",
                     mutating=True, url_params=("url",)),
            {"method": m, "url": u}, worker_run_id=w),
        available=lambda method, url, worker: True, transport=kit.transport,
        probe_id_factory=lambda: PROBE,
    )
    output = tool.handler(kit.arguments(), ToolContext(WORKER, CALL, timeout_s=90.0))
    assert output.policy_blocked and "XSS_FLOW_WRITE_NOT_APPROVED" in output.content
    assert kit.app.posts() == [] and output.approval_ref == ""


def test_omitted_display_context_is_an_anonymous_browser(tmp_path: Path) -> None:
    """Nothing is inherited from the write context."""
    kit = Kit(tmp_path, with_auth=True)
    output = kit.call(write_auth_context_id="customer")

    assert _finding(output).verdict is Verdict.FAIL
    before, post, after = kit.app.requests
    assert post.headers["authorization"] == f"Bearer {CUSTOMER_TOKEN}"
    assert "authorization" not in before.headers and "authorization" not in after.headers
    assert [r.auth_headers for r in kit.observer.requests] == [{}, {}]


@pytest.mark.parametrize("display_context", [None, "remote_admin"],
                         ids=["no_admin_context", "unverified_admin_context"])
def test_display_on_another_origin_without_a_verified_admin_session_is_review(
    tmp_path: Path, display_context: str | None
) -> None:
    kit = Kit(tmp_path, with_auth=True,
              repeat_safe=(DISPLAY, OTHER_ORIGIN_DISPLAY))
    output = kit.call(
        display_url=OTHER_ORIGIN_DISPLAY, write_auth_context_id="customer",
        display_auth_context_id=display_context,
    )

    finding = _finding(output)
    assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, "XSS_FLOW_AUTH_SEPARATION")
    assert finding.evidence == () and finding.missing_evidence
    # Nothing sent, nothing observed, nothing spent; the worker is pointed at the fire chain.
    assert kit.app.requests == [] and kit.observer.requests == [] and kit.authorized == []
    assert kit.available() and output.approval_ref == ""
    assert _summary(output)["handoff"]["chain"] == "delayed_fire"
    assert any("xss_fire_issue" in line for line in finding.next_checks)


# --------------------------------------------------------------------------- attestation


class _Sink:
    def __init__(self) -> None:
        self.events: list[tuple[Any, dict[str, Any]]] = []

    def emit(self, event: Any, **data: Any) -> None:
        self.events.append((event, data))

    def named(self, name: str) -> list[dict[str, Any]]:
        return [data for event, data in self.events if str(event) == name or event == name]


def _run_loop(kit: Kit, *, trusted: bool = True, **changes: Any):
    """One worker run that calls the tool once: real registry, executor and loop."""
    sink = _Sink()
    loop = AgentLoop(
        ScriptedClient([
            ModelResponse(
                Message("assistant", "", tool_calls=(
                    ToolCall(CALL, TOOL, kit.arguments(**changes)),)),
                FinishReason.TOOL_CALLS,
            ),
            ModelResponse(Message("assistant", "done"), FinishReason.STOP),
        ]),
        kit.registry, kit.executor, sink,
        LoopLimits(max_steps=6, max_tool_calls=40, repeat_call_limit=50),
        assurance_policy=policy_from_requirements(VerifierRequirements()),
        evidence_lookup=lambda call_id: kit.store.record(WORKER, call_id),
        trusted_host_verifiers={TOOL: kit.tool} if trusted else None,
        host_run_id=RUN,
    )
    return loop.run("task", run_id=WORKER), sink


def _artifact(kit: Kit, result) -> WorkerExecutionArtifact:
    """The worker artifact the engine receives for the one flow call."""
    return WorkerExecutionArtifact(
        intent_id="i1", worker_run_id=WORKER, result=result, log_path="",
        transactions_path="",
        summary=IntentExecutionSummary(
            intent_id="i1", worker_run_id=WORKER, round_index=1, intent="proof", target="",
            stop_reason=StopReason.COMPLETED, final_text="", steps=1, tool_calls=1,
            tool_activities=(
                ToolActivitySummary(call_id=CALL, tool_name=TOOL, status=ToolStatus.OK),),
            findings=result.findings,
        ),
        masked_transactions=kit.store.records(WORKER),
    )


def _finalized(kit: Kit, result, accumulator: _RunAccumulator | None = None):
    """Engine finalization of the worker's findings (the published verdict tier)."""
    accumulator = accumulator or _RunAccumulator(
        RUN, ObjectiveSpec("objective"), policy_from_requirements(VerifierRequirements()))
    intent = IntentTask("i1", "proof", "task", "", (), 3, 3, profile_id="xss_proof")
    return accumulator.record_findings_and_snapshots(
        intent, _artifact(kit, result), revalidator=None)


def _settled(tmp_path: Path, kit: Kit, result) -> tuple[list, str]:
    """Finalize, then settle an XSS execution goal in a real SQLite settlement store: the
    verifier rows and the objective outcome."""
    accumulator = _RunAccumulator(
        RUN, ObjectiveSpec("objective"), policy_from_requirements(VerifierRequirements()))
    _finalized(kit, result, accumulator)
    workers = {"i1": _artifact(kit, result)}
    spec = ObjectiveSpec("Confirm stored XSS", metadata={"goal_kind": "xss_execution"})
    store = SettlementStore(tmp_path / "settlement.sqlite3")
    store.start(RUN, spec.criteria)
    store.collect_outputs(RUN, spec.criteria, workers, accumulator.snapshots)
    decision = store.settle(RUN, "completed", "planner_completed")
    return verified_xss_rows(RUN, workers, accumulator.snapshots), decision["objective_outcome"]


@pytest.mark.parametrize(("render", "verdict"), [("html", Verdict.FAIL), ("text", Verdict.PASS)])
def test_loop_attests_and_the_engine_publishes_the_specialist_verifier_tier(
    tmp_path: Path, render: str, verdict: Verdict
) -> None:
    kit = Kit(tmp_path, app=App(render=render))
    result, sink = _run_loop(kit)

    (finding,) = result.findings
    assert finding.verdict is verdict
    (proof,) = result.host_attestations
    assert (proof.producer_tool, proof.run_id, proof.worker_run_id, proof.verifier_call_id) == (
        TOOL, RUN, WORKER, CALL)
    assert (proof.check, proof.verdict, proof.evidence_call_ids) == (
        "xss", verdict, tuple(EVIDENCE))
    assert proof.artifact_sha256 == hashlib.sha256(
        (kit.directory() / "manifest.json").read_bytes()).hexdigest()
    # The spend is audited as for an executor-checked call.
    (used,) = sink.named("approval_used")
    assert (used["call_id"], used["name"], used["approval_ref"]) == (CALL, TOOL, REF)
    # The audited arguments are the model's own, not the host's resolved copy.
    assert "read_url" not in used["arguments"]
    # Engine finalization accepts the attestation: specialist_verifier.
    (row,) = _finalized(kit, result)
    assert (row.finding.verdict, row.assessment.assurance_tier, row.assessment.reason_code,
            row.assessment.producer_kind) == (
        verdict, "specialist_verifier", VERIFIER_ATTESTED, "verifier")

    # Paired: the same tool not handed to the loop as trusted earns nothing.
    untrusted = Kit(tmp_path / "untrusted", app=App(render=render))
    plain, _ = _run_loop(untrusted, trusted=False)
    assert [f.verdict for f in plain.findings] == [verdict]
    assert plain.host_attestations == ()
    (unattested,) = _finalized(untrusted, plain)
    assert (unattested.finding.verdict, unattested.assessment.reason_code) == (
        Verdict.REVIEW, VERIFIER_OUTCOME_UNATTESTED)


@pytest.mark.parametrize(("body", "content_type", "location"), [
    (MP_BODY, MP_TYPE, "multipart_body"),  # BUG-18
    (JSON_BODY, JSON_TYPE, "json_body"),
], ids=["multipart", "json"])
def test_attested_stored_flow_fail_is_finalized_and_settled(
    tmp_path: Path, body: str, content_type: str, location: str,
) -> None:
    """BUG-24b: the host-attested FAIL is also the settlement's XSS execution proof."""
    kit = Kit(tmp_path, body=body, content_type=content_type)
    result, _ = _run_loop(kit, location=location)
    (finding,) = result.findings
    assert (finding.verdict, finding.reason_code) == (Verdict.FAIL, "XSS_BROWSER_EXECUTION")
    (proof,) = result.host_attestations
    assert (proof.producer_tool, proof.verifier_call_id, proof.evidence_call_ids) == (
        TOOL, CALL, tuple(EVIDENCE))
    (row,) = _finalized(kit, result)
    assert (row.finding.verdict, row.assessment.assurance_tier, row.assessment.reason_code) == (
        Verdict.FAIL, "specialist_verifier", VERIFIER_ATTESTED)
    assert _settled(tmp_path, kit, result) == ([(WORKER, CALL)], "achieved")


def test_stored_flow_fail_without_attestation_is_never_settled(tmp_path: Path) -> None:
    # Paired: the same multipart flow, the tool not handed to the loop as trusted.
    kit = Kit(tmp_path, body=MP_BODY, content_type=MP_TYPE)
    result, _ = _run_loop(kit, trusted=False, location="multipart_body")
    assert [f.verdict for f in result.findings] == [Verdict.FAIL]
    assert result.host_attestations == ()
    assert _settled(tmp_path, kit, result) == ([], "incomplete")


def test_stored_flow_proof_moved_to_another_claim_is_never_settled(tmp_path: Path) -> None:
    # The attestation binds the claim it saw: a finding changed after the call (here, its
    # target) has no proof, in finalization and in settlement alike.
    kit = Kit(tmp_path, body=MP_BODY, content_type=MP_TYPE)
    result, _ = _run_loop(kit, location="multipart_body")
    (finding,) = result.findings
    moved = replace(result, findings=(replace(finding, target=ORIGIN + "/elsewhere"),))
    (row,) = _finalized(kit, moved)
    assert row.finding.verdict is Verdict.REVIEW
    assert _settled(tmp_path, kit, moved) == ([], "incomplete")


def test_stored_flow_pass_is_finalized_but_is_no_execution_proof(tmp_path: Path) -> None:
    kit = Kit(tmp_path, app=App(render="text"))
    result, _ = _run_loop(kit)
    (row,) = _finalized(kit, result)
    assert (row.finding.verdict, row.assessment.assurance_tier) == (
        Verdict.PASS, "specialist_verifier")
    assert _settled(tmp_path, kit, result) == ([], "incomplete")


def test_loop_attests_no_review_and_audits_a_block(tmp_path: Path) -> None:
    kit = Kit(tmp_path)
    kit.observer.reload_reproduces = False
    result, _ = _run_loop(kit)
    assert [f.verdict for f in result.findings] == [Verdict.REVIEW]
    assert result.host_attestations == ()

    blocked = Kit(tmp_path / "blocked", approvals=())
    result, sink = _run_loop(blocked)
    assert result.findings == () and result.host_attestations == ()
    (block,) = sink.named("policy_block")
    assert block["name"] == TOOL and "XSS_FLOW_WRITE_NOT_APPROVED" in block["reason"]
    assert sink.named("approval_used") == [] and blocked.app.requests == []


# --------------------------------------------------------------------------- wiring


def test_tool_is_bound_to_xss_proof_and_declared_as_designed() -> None:
    kit_spec = xss_verify_stored_flow_tool(
        TransactionStore(), XssObservationStore(), None, policy=PolicyConfig(),
        limits=ToolLimits(), artifact_root=Path("unused"),
        authorize=lambda m, u, w: PolicyDecision.deny("approval", "none"),
        available=lambda m, u, w: False,
    )
    assert kit_spec.name == XSS_STORED_FLOW_TOOL == TOOL
    binding = HOST_VERIFIER_TOOLS[TOOL]
    assert (binding.profile_id, binding.checks) == ("xss_proof", frozenset({"xss", "stored_xss"}))
    # The executor spends nothing for it: the handler asks the guard itself, after a
    # pure-read resolution of the recorded request.
    assert (kit_spec.mutating, kit_spec.self_authorizing) == (False, True)
    assert kit_spec.resolve_arguments is not None
    assert kit_spec.url_params == ("display_url", "read_url")
    properties = kit_spec.parameters["properties"]
    # The model supplies no URL of the write, method, body, payload, probe ID or verdict.
    assert set(properties) == {
        "write_baseline_call_id", "source_worker_run_id", "location", "target_field",
        "display_url", "read_url", "write_auth_context_id", "display_auth_context_id",
        "cleanup_mode"}
    assert properties["location"]["enum"] == ["json_body", "form_body", "multipart_body"]
    assert properties["cleanup_mode"]["enum"] == ["none"]  # restore is phase 3
    assert kit_spec.parameters["additionalProperties"] is False
    # Only xss_proof lists it, next to every tool it listed before.
    listing = {
        profile_id for profile_id, profile in load_profiles().items()
        if profile.allowed_tools is not None and TOOL in profile.allowed_tools
    }
    assert listing == {"xss_proof"}


def test_default_tools_register_the_flow_only_with_its_approval_wiring(tmp_path: Path) -> None:
    store = TransactionStore()
    policy = PolicyConfig(allowed_hosts=("shop.example:443",))
    observer = Observer(App())
    browser = {
        "xss_live_browser": True, "xss_browser_policy": policy,
        "xss_browser_observer": observer,
    }
    without = {tool.name for tool in default_tools(store, ToolLimits(), **browser)}
    assert TOOL not in without and "xss_verify_stored_generic" in without
    with_flow = {tool.name for tool in default_tools(
        store, ToolLimits(), **browser,
        xss_stored_flow_authorize=lambda m, u, w: PolicyDecision.deny("approval", "none"),
        xss_stored_flow_available=lambda m, u, w: False,
        xss_stored_flow_artifact_root=tmp_path / "xss_flow",
    )}
    # Added to the existing tools; none is removed.
    assert with_flow == without | {TOOL}
    # Never without a live browser.
    assert TOOL not in {tool.name for tool in default_tools(
        store, ToolLimits(),
        xss_stored_flow_authorize=lambda m, u, w: PolicyDecision.deny("approval", "none"),
        xss_stored_flow_available=lambda m, u, w: False,
        xss_stored_flow_artifact_root=tmp_path / "xss_flow",
    )}


class _SendsSecondContentType(httpx.BaseTransport):
    """An intermediary that sends one more Content-Type line after the caller's own; the
    application behind it answers the write with 200."""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        request.headers = httpx.Headers(
            [*request.headers.multi_items(), ("Content-Type", "text/plain")])
        return httpx.Response(200, json={"ok": True})


@pytest.mark.parametrize(("location", "body", "content_type"), [
    # A parameter on the first line: the old comma-joined record read as JSON or a form.
    ("json_body", JSON_BODY, JSON_TYPE + "; v=1"),
    ("form_body", FORM_BODY, FORM_TYPE + "; v=1"),
    ("multipart_body", MP_BODY, MP_TYPE),
])
def test_write_sent_with_two_content_type_lines_is_refused_from_capture_to_replay(
    tmp_path: Path, location: str, body: str, content_type: str,
) -> None:
    """Astra re-review BLOCK: the second line is captured as its own record entry, so the
    flow refuses the baseline before it authorizes, sends or spends anything."""
    kit = Kit(tmp_path, body=body, content_type=content_type)
    send_recorded(
        {"method": "POST", "url": WRITE, "headers": {"Content-Type": content_type}},
        body, ToolContext(WORKER, "w2", timeout_s=5.0), store=kit.store, limits=kit.limits,
        transport=_SendsSecondContentType(), proxy=None, auth_store=None,
    )
    recorded = [
        item["value"] for item in kit.store.get(WORKER, "w2")["request"]["headers"]
        if item["name"].lower() == "content-type"
    ]
    assert recorded == [content_type, "text/plain"]

    output = kit.call(write_baseline_call_id="w2", location=location)

    assert output.is_error and "BASELINE_BODY_UNSUPPORTED" in output.content
    assert "Content-Type" in output.content and output.findings == ()
    assert kit.app.requests == [] and kit.authorized == []
    assert kit.available() and not kit.directory().exists()


@pytest.mark.parametrize(("location", "body", "content_type"), [
    ("json_body", JSON_BODY, JSON_TYPE + "; v=1"),
    ("form_body", FORM_BODY, FORM_TYPE + "; v=1"),
    # Astra re-review BLOCK: a ";" inside a quoted parameter value is not a delimiter, so
    # "charset=example" there is no charset and the one valid line is still a baseline.
    ("json_body", JSON_BODY, JSON_TYPE + '; profile="a,b;charset=example"'),
    ("form_body", FORM_BODY, FORM_TYPE + '; profile="a,b;charset=example"'),
])
def test_write_with_one_parameterised_content_type_line_is_still_replayed(
    tmp_path: Path, location: str, body: str, content_type: str,
) -> None:
    """The accepting pair of the test above: one line with the same parameter is a baseline
    and the write is sent with exactly that Content-Type."""
    kit = Kit(tmp_path, body=body, content_type=content_type)
    output = kit.call(location=location)

    assert not output.is_error, output.content
    (post,) = kit.app.posts()
    assert post.headers.get_list("content-type") == [content_type]
    assert not kit.available()


@pytest.mark.parametrize("location", ["json_body", "form_body"])
@pytest.mark.parametrize("parameters", [
    'profile="a,b;charset=example',  # an open quoted-string
    'profile="a,b;charset=example"; charset=latin1',  # a real non-UTF-8 charset
    'profile=a"b;charset=latin1"',  # a quote inside a token
])
def test_write_with_a_malformed_or_non_utf8_quoted_parameter_is_refused_before_sending(
    tmp_path: Path, location: str, parameters: str,
) -> None:
    """The refusing pair of the quoted-semicolon cases above: nothing is authorized or sent."""
    body, media = {"json_body": (JSON_BODY, JSON_TYPE), "form_body": (FORM_BODY, FORM_TYPE)}[
        location]
    kit = Kit(tmp_path, body=body, content_type=f"{media}; {parameters}")
    output = kit.call(location=location)

    assert output.is_error and "BASELINE_BODY_UNSUPPORTED" in output.content
    assert output.findings == ()
    assert kit.app.requests == [] and kit.authorized == []
    assert kit.available() and not kit.directory().exists()
