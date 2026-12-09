"""Session-mode tool contracts through the real executor and guard (design v5 §2, §3.6, §5).

Expected values come from the design's fixed strings and from the parent commit's bytes
(91c5f50, exported with git archive) for the legacy-parity cases.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tarfile
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from test_browser_session import ORIGIN, RUN, TOKEN, WORKER, published_context

from base_harness.config import Approval, CredentialReference, PolicyConfig, ToolLimits
from base_harness.lineage_capabilities import SESSION_TOOL_NAMES
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.browser_session import (
    PROFILE_UNAVAILABLE,
    SESSION_UNAVAILABLE,
    BrowserSessions,
)
from base_harness.tools.builtin import default_tools
from base_harness.types import ToolCall, ToolContext, ToolOutput, ToolStatus

ROOT = Path(__file__).resolve().parents[1]
PARENT_COMMIT = "91c5f50"
MARK = "SUPERSECRET123"
POLICY = PolicyConfig(allowed_hosts=("127.0.0.1:8765",))
CREDENTIALS = {"account": CredentialReference("account", "alice", "pw-secret-value-1", ORIGIN)}
ELIGIBLE = {name: frozenset({"general", "bola_idor"}) for name in SESSION_TOOL_NAMES}


def _harness(*, require_http_permissions: bool = True, policy: PolicyConfig = POLICY,
             published: bool = True) -> dict[str, Any]:
    auth, traffic = published_context() if published else published_context(publish=False)
    guard = DefaultPolicyGuard(policy, require_http_permissions=require_http_permissions)
    sessions = BrowserSessions(auth, traffic, policy, eligible_profiles=ELIGIBLE)
    specs = default_tools(
        traffic, ToolLimits(), auth_store=auth, login_credentials=CREDENTIALS,
        browser_login_policy=policy, browser_e2e_guard=guard, browser_e2e_sessions=sessions,
    )
    calls: list[tuple[str, dict[str, Any]]] = []

    def recorder(name: str):
        def handler(args: dict[str, Any], _context: ToolContext) -> ToolOutput:
            calls.append((name, args))
            return ToolOutput("{}")
        return handler

    by_name = {spec.name: spec for spec in specs}
    registry = ToolRegistry()
    registry.register_all([
        replace(spec, handler=recorder(spec.name)) if spec.name in SESSION_TOOL_NAMES
        or spec.name.startswith("browser_e2e") else spec
        for spec in specs
    ])
    executor = DefaultToolExecutor(registry, guard, ToolLimits(),
                                   quiet_schema_tools=SESSION_TOOL_NAMES)
    return {"auth": auth, "traffic": traffic, "guard": guard, "sessions": sessions,
            "specs": by_name, "executor": executor, "calls": calls}


def _call(h: dict[str, Any], name: str, args: dict[str, Any], *, worker: str = WORKER):
    return h["executor"].execute(ToolCall("c", name, args), ToolContext(worker, "c"))


def _flow_args(**extra: Any) -> dict[str, Any]:
    return {"method": "POST", "url": ORIGIN + "/api/transfer",
            "action_page_url": ORIGIN + "/transfer", "auth_context_id": "ctx-1",
            "action_submit_selector": "#send", **extra}


# ------------------------------------------------------------------------- registration


def test_registration_flag_off_is_todays_tool_set_and_flow_spec():
    auth, traffic = published_context()
    guard = DefaultPolicyGuard(POLICY)
    off = {s.name: s for s in default_tools(
        traffic, ToolLimits(), auth_store=auth, login_credentials=CREDENTIALS,
        browser_login_policy=POLICY, browser_e2e_guard=guard)}
    assert not SESSION_TOOL_NAMES.difference({"browser_e2e_flow"}).intersection(off)
    flow = off["browser_e2e_flow"]
    assert flow.resolve_arguments is None and "auth_context_id" not in flow.parameters["properties"]
    on = _harness()["specs"]
    assert {"browser_e2e_session_discover", "browser_e2e_session_probe"} <= set(on)
    assert on["browser_e2e_session_discover"].mutating is False
    assert on["browser_e2e_session_probe"].url_params == ("url", "companion_status_url")
    assert on["browser_e2e_flow"].parameters["required"] == ["method", "url", "action_page_url"]
    assert on["browser_e2e_flow"].resolve_arguments is not None


# ------------------------------------------------------------------------- T-T1, T-T2


def test_t1_siblings_pass_the_guard_without_a_post_approval_and_stay_scoped():
    h = _harness()
    guard, specs = h["guard"], h["specs"]
    args = {"auth_context_id": "ctx-1", "url": ORIGIN + "/app"}
    decision = guard.check(specs["browser_e2e_session_discover"], args, worker_run_id=WORKER)
    assert decision.allowed and decision.approval_ref == ""
    legacy = guard.check(specs["browser_e2e_discover"], {
        "method": "POST", "url": ORIGIN + "/api/login", "login_url": ORIGIN + "/api/login",
        "login_page_url": ORIGIN + "/login", "seed_urls": [ORIGIN + "/app"],
        "credential_id": "account", "user_selector": "#u", "password_selector": "#p",
        "login_submit_selector": "#s"}, worker_run_id=WORKER)
    assert not legacy.allowed and legacy.code == "PERMISSION_NOT_GRANTED"
    outside = guard.check(specs["browser_e2e_session_probe"],
                          {"auth_context_id": "ctx-1", "url": "http://evil.test/app"},
                          worker_run_id=WORKER)
    assert not outside.allowed and outside.code == "SCOPE_URL_DENIED"
    paths = DefaultPolicyGuard(replace(POLICY, allowed_url_paths=("/app",)),
                               require_http_permissions=True)
    assert paths.check(specs["browser_e2e_session_discover"], args,
                       worker_run_id=WORKER).allowed
    denied = paths.check(specs["browser_e2e_session_discover"],
                         {**args, "url": ORIGIN + "/admin"}, worker_run_id=WORKER)
    assert denied.code == "SCOPE_URL_DENIED"


def test_t2_session_flow_needs_only_the_target_approval():
    h = _harness()
    with h["sessions"].bind_worker(WORKER, "general"):
        denied = _call(h, "browser_e2e_flow", _flow_args())
        assert denied.status is ToolStatus.BLOCKED and h["calls"] == []
        h["guard"].grant_approval(Approval("t", "browser_e2e_flow", "POST",
                                           ORIGIN + "/api/transfer", max_calls=1))
        ok = _call(h, "browser_e2e_flow", _flow_args())
        assert ok.status is ToolStatus.OK and ok.approval_remaining == 0
        assert [name for name, _ in h["calls"]] == ["browser_e2e_flow"]
        out_of_scope = _call(h, "browser_e2e_flow",
                             _flow_args(action_page_url="http://evil.test/transfer"))
        assert out_of_scope.status is ToolStatus.BLOCKED


# ------------------------------------------------------------------------- T-T3 before spend


@pytest.mark.parametrize("state", ["invalidated", "expired", "relogin", "other_origin", "unknown"])
def test_t3_a_dead_context_spends_nothing(state: str):
    import time

    h = _harness()
    auth = h["auth"]
    handle = "ctx-1"
    if state == "invalidated":
        auth.invalidate("ctx-1")
    elif state == "expired":
        auth._contexts["ctx-1"].verified_until = time.monotonic() - 1
    elif state == "relogin":
        auth._account_contexts[(RUN, ORIGIN, "customer")] = "ctx-new"
    elif state == "other_origin":
        published_context("http://127.0.0.1:9999", auth=auth, traffic=h["traffic"],
                          context_id="ctx-far", account="far")
        handle = "ctx-far"
    else:
        handle = "ctx-404"
    h["guard"].grant_approval(Approval("t", "browser_e2e_flow", "POST",
                                       ORIGIN + "/api/transfer", max_calls=1))
    with h["sessions"].bind_worker(WORKER, "general"):
        dead = _call(h, "browser_e2e_flow", _flow_args(auth_context_id=handle))
        assert dead.status is ToolStatus.INVALID_ARGS
        assert dead.content.endswith(SESSION_UNAVAILABLE) and h["calls"] == []
        assert dead.approval_ref == ""
        # The same approval is still unused: a live context on the same fixture spends it.
        if state != "unknown":
            return
        live = _call(h, "browser_e2e_flow", _flow_args())
        assert live.status is ToolStatus.OK and live.approval_remaining == 0


# ------------------------------------------------------------------------- T-T4, T-T9, T-P1


@pytest.mark.parametrize("field", [
    "login_url", "login_page_url", "credential_id", "user_selector", "password_selector",
    "login_submit_selector", "login_activations", "login_success_selector",
])
def test_t4_t9_session_mode_rejects_every_login_field_by_name(field: str):
    h = _harness()
    value: Any = [MARK] if field == "login_activations" else (
        "account" if field == "credential_id" else ORIGIN + "/" + MARK)
    with h["sessions"].bind_worker(WORKER, "general"):
        result = _call(h, "browser_e2e_flow", _flow_args(**{field: value}))
    assert result.status is ToolStatus.INVALID_ARGS
    assert result.content == f"invalid arguments: ValueError: session mode does not accept {field}"
    assert MARK not in result.content and h["calls"] == []


def test_t4_login_mode_without_a_required_login_field_is_rejected_with_a_fixed_message():
    h = _harness()
    args = {"method": "POST", "url": ORIGIN + "/api/transfer",
            "action_page_url": ORIGIN + "/transfer", "login_url": ORIGIN + "/api/login",
            "login_page_url": ORIGIN + "/login", "credential_id": "account",
            "user_selector": "#u", "password_selector": "#p"}
    result = _call(h, "browser_e2e_flow", args)
    assert result.content == (
        "invalid arguments: ValueError: login mode requires login_submit_selector")
    h["guard"].grant_approval(Approval("t", "browser_e2e_flow", "POST",
                                       ORIGIN + "/api/transfer", max_calls=1))
    complete = _call(h, "browser_e2e_flow", {**args, "login_submit_selector": "#s"})
    assert complete.status is ToolStatus.OK  # login mode is untouched for any profile


def test_p1_session_mode_is_bound_to_the_workers_profile():
    h = _harness()
    h["guard"].grant_approval(Approval("t", "browser_e2e_flow", "POST",
                                       ORIGIN + "/api/transfer", max_calls=1))
    before = repr(h["auth"]._contexts["ctx-1"])
    for profile in ("custom_flow", "sqli_proof", None):
        if profile is None:
            result = _call(h, "browser_e2e_flow", _flow_args(), worker="unbound-later")
        else:
            with h["sessions"].bind_worker("custom-worker", profile):
                result = _call(h, "browser_e2e_flow", _flow_args(), worker="custom-worker")
        assert result.status is ToolStatus.INVALID_ARGS
        assert result.content.endswith(PROFILE_UNAVAILABLE) and h["calls"] == []
    assert repr(h["auth"]._contexts["ctx-1"]) == before
    with h["sessions"].bind_worker(WORKER, "general"):
        allowed = _call(h, "browser_e2e_flow", _flow_args())
    assert allowed.status is ToolStatus.OK and allowed.approval_remaining == 0
    # The binding ends with the worker.
    assert h["sessions"].bound_profile(WORKER) is None
    # A sibling called directly on its handler by a non-eligible worker is rejected at open.
    real = default_tools(
        h["traffic"], ToolLimits(), auth_store=h["auth"], login_credentials=CREDENTIALS,
        browser_login_policy=POLICY, browser_e2e_guard=h["guard"],
        browser_e2e_sessions=h["sessions"])
    sibling = next(s for s in real if s.name == "browser_e2e_session_discover")
    with h["sessions"].bind_worker("custom-worker", "sqli_proof"):
        direct = sibling.handler({"auth_context_id": "ctx-1", "url": ORIGIN + "/app"},
                                 ToolContext("custom-worker", "d"))
    assert direct == ToolOutput(PROFILE_UNAVAILABLE, is_error=True)


# ------------------------------------------------------------------------- T-T8 (guardrail 4)


_PART = re.compile(r"(?:\$|[A-Za-z_][A-Za-z0-9_]*|\d+|\?)(?:\.(?:[A-Za-z_][A-Za-z0-9_]*|\d+|\?))*"
                   r": (?:[A-Za-z]+(?: property)?)(?: [a-z_,]+)?")


def _declared(spec: Any) -> set[str]:
    names: set[str] = set()
    stack = [spec.parameters]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            names.update(node.get("properties", {}) if isinstance(node.get("properties"),
                                                                  dict) else {})
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return names


def _corpus(name: str) -> list[dict[str, Any]]:
    base: dict[str, Any] = {"auth_context_id": "ctx-1", "url": ORIGIN + "/app"}
    if name == "browser_e2e_session_probe":
        base.update(candidate_id="c1", fields=[])
    if name == "browser_e2e_flow":
        base = _flow_args()
    bad_field = [{"selector": "#a", "value": ["SUPERSECRET123"]}]
    return [
        {**base, "auth_context_id": 12345},
        {**base, "auth_context_id": [MARK]},
        {**base, "auth_context_id": {MARK: MARK}},
        {**base, "auth_context_id": MARK * 400},  # 5600 chars: preflight, not schema
        {**base, "auth_context_id": "Bearer " + TOKEN},
        {**base, "secret_key": MARK},
        {**base, MARK: "x"},
        {k: v for k, v in base.items() if k != "url"},
        {**base, "fields": bad_field},
        {**base, "fields": [{"selector": "#a", "value_env": "NOT_" + MARK}]},
        {**base, "fields": [{"selector": MARK, "value": "x", MARK: 1}]},
        {**base, "fields": [{"selector": "#a", "value": "v"}] * 21},
        {**base, "url": {"nested": MARK}},
        {**base, "seed_urls": [MARK] * 12},
        {**base, "max_pages": 10**6 + 123},
    ]


@pytest.mark.parametrize("name", sorted(SESSION_TOOL_NAMES))
def test_t8_schema_errors_never_echo_instances_or_unexpected_keys(name: str):
    h = _harness()
    spec = h["specs"][name]
    declared = _declared(spec)
    with h["sessions"].bind_worker(WORKER, "general"):
        for args in _corpus(name):
            result = _call(h, name, args)
            assert result.status is ToolStatus.INVALID_ARGS, (args, result.content)
            assert MARK not in result.content and TOKEN not in result.content, result.content
            assert "secret_key" not in result.content and "1000123" not in result.content
            if not result.content.startswith("invalid arguments: ") or ": " not in result.content:
                raise AssertionError(result.content)
            detail = result.content.removeprefix("invalid arguments: ")
            if detail.startswith(("SessionUnavailable: ", "ValueError: ")):
                assert detail.split(": ", 1)[1] in {SESSION_UNAVAILABLE} or detail.startswith(
                    "ValueError: session mode does not accept")
                continue
            for part in detail.split("; "):
                assert _PART.fullmatch(part), part
                path = part.split(": ", 1)[0]
                assert all(c in declared or c.isdigit() or c in {"?", "$"}
                           for c in path.split(".")), part
    assert h["calls"] == []
    # Allow pair on the same fixture.
    with h["sessions"].bind_worker(WORKER, "general"):
        if name == "browser_e2e_flow":
            h["guard"].grant_approval(Approval("t", name, "POST", ORIGIN + "/api/transfer"))
        good = _call(h, name, _corpus(name)[0] | {"auth_context_id": "ctx-1"})
    assert good.status is ToolStatus.OK and h["calls"][-1][0] == name


# ------------------------------------------------------------------------- parity with 91c5f50

PROBE = r'''
import base_harness, hashlib, json, sys
from base_harness.config import CredentialReference, PolicyConfig, ToolLimits
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.common.browser_e2e_discover import BrowserE2ECatalog
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext

ORIGIN = "http://127.0.0.1:8765"
MARK = "SUPERSECRET123"
policy = PolicyConfig(allowed_hosts=("127.0.0.1:8765",))
guard = DefaultPolicyGuard(policy)
store = TransactionStore()
specs = default_tools(
    store, ToolLimits(), auth_store=AuthContextStore(),
    login_credentials={"account": CredentialReference("account", "alice", "pw-1", ORIGIN)},
    browser_login_policy=policy, browser_e2e_guard=guard,
)


def canon(spec):
    return hashlib.sha256(json.dumps([
        spec.name, spec.description, spec.parameters, spec.mutating, list(spec.url_params),
        list(spec.path_params), spec.timeout_s, spec.self_authorizing,
        spec.resolve_arguments is None,
    ], sort_keys=True, default=str).encode()).hexdigest()


registry = ToolRegistry()
registry.register_all(specs)
kwargs = {}
if sys.argv[1:] == ["quiet-other"]:
    kwargs["quiet_schema_tools"] = frozenset({"browser_e2e_session_discover"})
executor = DefaultToolExecutor(registry, guard, ToolLimits(), **kwargs)
flow = {"method": "POST", "url": ORIGIN + "/api/t", "login_url": ORIGIN + "/api/login",
        "login_page_url": ORIGIN + "/login", "action_page_url": ORIGIN + "/t",
        "credential_id": "account", "user_selector": "#u", "password_selector": "#p",
        "login_submit_selector": "#s"}
corpus = [
    ("browser_e2e_flow", {**flow, "url": 12345}),
    ("browser_e2e_flow", {**flow, MARK: 1}),
    ("browser_e2e_flow", {**flow, "fields": [{"selector": "#a", "value": [MARK]}]}),
    ("browser_e2e_flow", {**flow, "fields": [{"selector": "#a", "value_env": MARK}]}),
    ("browser_e2e_flow", {k: v for k, v in flow.items() if k != "credential_id"}),
    ("http_request", {"url": [MARK], MARK: 1}),
    ("http_request", {"url": ORIGIN, "method": MARK}),
]
errors = [executor.execute(ToolCall(f"c{i}", n, a), ToolContext("w", f"c{i}")).content
          for i, (n, a) in enumerate(corpus)]
catalog = BrowserE2ECatalog()
page = {"page_url": ORIGIN + "/app", "forms": [{
    "form_selector": "#f", "method": "POST", "declared_action_url": ORIGIN + "/api/send",
    "fields": [{"selector": "#a", "type": "text", "name": "a"}],
    "submit_selectors": ["#s1", "#s2"], "transport_verified": False}],
    "unbound_fields": [], "unbound_submit_selectors": ["#u1"], "tab_surfaces": [{
        "activation_selectors": ["#tab"], "forms": [], "unbound_fields": [],
        "unbound_submit_selectors": ["#t1"]}]}
catalog.add_page("run", "account", page)
catalog.add_page("run", "account2", dict(page, page_url=ORIGIN + "/other"))
first = catalog.list("run", pending_only=False, offset=0, limit=20)
cid = first["candidates"][0]["candidate_id"]
catalog.record_probe("run", cid, ORIGIN + "/api/send?x=1")
catalog.mark_executed("run", cid, ORIGIN + "/api/send?x=1")
second = catalog.list("run", pending_only=True, offset=1, limit=3)
print(json.dumps({"module": base_harness.__file__, "specs": {s.name: canon(s) for s in specs},
                  "names": [s.name for s in specs], "errors": errors,
                  "catalog": [json.dumps(first), json.dumps(second),
                              json.dumps(catalog.get("run", cid), sort_keys=True)]}))
'''


def _git(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, check=False)


@pytest.fixture(scope="module")
def parent_tree(tmp_path_factory) -> Path:
    if _git("cat-file", "-e", PARENT_COMMIT).returncode != 0:
        pytest.skip("parent commit not available in this checkout")
    tar = _git("archive", "--format=tar", PARENT_COMMIT, "src", "prompts", "profiles",
               "skills", "resources", "schemas", "text_tools").stdout
    root = tmp_path_factory.mktemp("parent91c5f50")
    with tarfile.open(fileobj=BytesIO(tar)) as archive:
        archive.extractall(root, filter="data")
    return root


def _probe(tree: Path, *args: str) -> dict[str, Any]:
    path = tree.parent / f"probe-{tree.name}.py"
    path.write_text(PROBE)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYTHONPATH"] = str(tree / "src")
    done = subprocess.run([sys.executable, str(path), *args], cwd=tree, env=env,
                          capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-4000:]
    value = json.loads(done.stdout.strip().splitlines()[-1])
    assert Path(value.pop("module")).resolve().is_relative_to(tree.resolve())
    return value


def test_l1_e2_l3_flag_off_specs_error_bytes_and_catalog_bytes_equal_the_parent(parent_tree):
    old = _probe(parent_tree)
    new = _probe(ROOT)
    # The flag-off default catalog is byte-stable against the parent, except for the
    # two intentional additive E2E crypto tools; anything else is unexpected drift.
    added = {"e2e_crypto_field_probe", "e2e_encrypt_field_adapter"}
    assert set(new["names"]) - set(old["names"]) == added
    assert set(old["names"]) - set(new["names"]) == set()
    assert [n for n in new["names"] if n not in added] == [
        n for n in old["names"]
    ]
    assert {k: v for k, v in new["specs"].items() if k not in added} == old["specs"]  # T-L1
    assert set(new["specs"]) - set(old["specs"]) == added
    assert new["errors"] == old["errors"]        # T-E2: quiet format off by default
    assert new["catalog"] == old["catalog"]      # T-L3
    assert any(MARK in text for text in old["errors"])  # the legacy echo the opt-in removes
    other = _probe(ROOT, "quiet-other")
    assert other["errors"] == old["errors"]      # a tool outside the set keeps its bytes


# ------------------------------------------------------------------ companion_status_url


@pytest.mark.parametrize("name", sorted(SESSION_TOOL_NAMES))
def test_companion_status_url_is_accepted_and_guard_scoped_in_session_mode(name: str):
    companion = "http://127.0.0.1:18443/status"
    policy = PolicyConfig(allowed_hosts=("127.0.0.1:8765", "127.0.0.1:18443"))
    h = _harness(policy=policy)
    spec = h["specs"][name]
    assert "companion_status_url" in spec.url_params
    prop = spec.parameters["properties"]["companion_status_url"]
    assert prop["type"] == "string" and "never sends the session" in prop["description"]
    args = _corpus(name)[0] | {"auth_context_id": "ctx-1", "companion_status_url": companion}
    if name == "browser_e2e_flow":
        h["guard"].grant_approval(Approval("t", name, "POST", ORIGIN + "/api/transfer"))
    with h["sessions"].bind_worker(WORKER, "general"):
        ok = _call(h, name, args)
        assert ok.status is ToolStatus.OK, ok.content
        assert h["calls"][-1] == (name, args)
        outside = _call(h, name, args | {"companion_status_url": "http://evil.test/status"})
    assert outside.status is ToolStatus.BLOCKED and len(h["calls"]) == 1
