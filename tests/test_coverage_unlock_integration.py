"""Coverage Unlock Close: integration wiring across ENH-08, ENH-09 and ENH-10.

Contracts protected here (docs/engineering/coverage-unlock-rfc.md Rev 2):

- W7 account mapping: the engine run's `WritePolicyLedger` maps each declared credential id
  to the login `user_id` the auth-context store records (`HarnessConfig.login_credentials`),
  so a policy write is allowed when `credential_id != user_id` and refused (no opinion, the
  approval flow decides) for an unmapped account or an operator-static context.
- Supersession: `passive_http_verify` and `auth_token_tamper_verify` are registered stamping
  verifiers, so their host-private `verifier_subject` decides which earlier REVIEW a later
  result settles. Each case is paired with the same rows from an unregistered tool.
- Profiles and skills: `auth_tamper` loads with its skill; `general` lists the passive
  verifier but keeps its default prompt (no skill on `skill_paths`); each coverage verifier is
  listed only by its bound profile.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from base_harness.app import Harness, _profile_instructions, write_policy_account_ids
from base_harness.config import (
    CredentialReference,
    HarnessConfig,
    LoopLimits,
    PolicyConfig,
    ToolLimits,
)
from base_harness.model import ScriptedClient
from base_harness.planner.iterative import (
    build_decision_messages,
    configured_tamper_accounts,
    configured_write_policy,
)
from base_harness.scan_selection import scoped_snapshot
from base_harness.supersession import (
    REJECTED_SUBJECT,
    SupersessionLink,
    links_for_records,
    reproducible_from_public_rows,
    verifier_subject,
)
from base_harness.tools import ToolRegistry
from base_harness.tools.adapters.skill import SkillDefinition
from base_harness.tools.builtin.auth.token_tamper import (
    AuthTokenTamperSettings,
    auth_token_tamper_verify_tool,
)
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    ExplorationState,
    Finding,
    FindingAssessment,
    ObjectiveSpec,
    ToolSpec,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
    to_jsonable,
)
from base_harness.worker_profiles import (
    AUTH_TAMPER_PROFILE_ID,
    AUTH_TOKEN_TAMPER_TOOL,
    HOST_VERIFIER_TOOLS,
    PASSIVE_HTTP_VERIFY_TOOL,
    ROOT,
    load_snapshot,
)
from tests.test_write_policy import (
    CTX_OPERATOR,
    INQUIRY,
    ORIGIN,
    SEND,
    WORKER,
    allowed_by_policy,
    login,
    policy,
)

# ------------------------------------------------------------------ W7 account mapping (app.py)


def _credentials(**user_ids: str) -> dict[str, CredentialReference]:
    return {
        cid: CredentialReference(cid, user_id, f"pw-{cid}-0123456789", ORIGIN)
        for cid, user_id in user_ids.items()
    }


def _engine_guard(tmp_path, credentials: dict[str, CredentialReference]):
    """The worker guard of one real engine run built by `Harness._build_engine`."""
    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",), write_policy=policy()),
            login_credentials=credentials,
        ),
        model=ScriptedClient([]),
    )
    run_dir = tmp_path / "run-wiring"
    run_dir.mkdir()
    engine = harness._build_engine(
        ObjectiveSpec("Check writes"), run_dir, planner_model=None,
        revalidator=None, exporter=None,
    )
    guard = engine._worker._executor.guard
    assert guard.write_ledger is not None and guard.auth_store is not None
    return guard, run_dir.name


def _send(guard, context: str, call_id: str):
    arguments: dict[str, Any] = {
        "method": "POST", "url": INQUIRY, "body": '{"title":"t"}',
        "headers": {"Content-Type": "application/json"}, "auth_context_id": context,
    }
    return guard.check(SEND, arguments, worker_run_id=WORKER, call_id=call_id)


def test_account_ids_map_credential_ids_to_their_configured_login_user_ids():
    credentials = _credentials(test1="user_test1", test2="user_test2")
    credentials["blank"] = CredentialReference("blank", "  ", "pw-blank-0123456789", ORIGIN)
    # A credential without a configured user id is left out (the ledger refuses it).
    assert write_policy_account_ids(credentials) == {
        "test1": "user_test1", "test2": "user_test2",
    }
    assert write_policy_account_ids({}) == {}


def test_engine_run_ledger_allows_a_mapped_login_user_id(tmp_path):
    guard, run = _engine_guard(tmp_path, _credentials(test1="user_test1"))
    store = guard.auth_store
    login(store, "ctx-user-test1", "user_test1", run=run)  # credential test1's login
    decision = _send(guard, "ctx-user-test1", "call-1")
    assert allowed_by_policy(decision)
    assert guard.write_ledger.usage()["total"] == 1


def test_engine_run_ledger_refuses_unmapped_and_operator_static_contexts(tmp_path):
    guard, run = _engine_guard(tmp_path, _credentials(test1="user_test1"))
    store = guard.auth_store
    # The credential id itself is not the login user id: the mapping, not the label, counts.
    login(store, "ctx-label", "test1", run=run)
    # A declared policy account (test2) with no configured login credential maps to nothing.
    login(store, "ctx-user-test2", "user_test2", run=run)
    store.register(
        CTX_OPERATOR, origin=ORIGIN, headers={"Authorization": "Bearer OPERATOR"},
        operator_static=True,
    )
    for index, context in enumerate(("ctx-label", "ctx-user-test2", CTX_OPERATOR)):
        decision = _send(guard, context, f"refused-{index}")
        # No opinion from the policy: the approval rule decides, and there is no approval.
        assert not decision.allowed and decision.rule == "approval", context
    assert guard.write_ledger.usage()["total"] == 0
    # Paired allow on the same guard and ledger.
    login(store, "ctx-user-test1", "user_test1", run=run)
    assert allowed_by_policy(_send(guard, "ctx-user-test1", "allowed"))


def test_engine_run_without_login_credentials_maps_no_account(tmp_path):
    guard, run = _engine_guard(tmp_path, {})
    login(guard.auth_store, "ctx-user-test1", "user_test1", run=run)
    decision = _send(guard, "ctx-user-test1", "call-1")
    assert not decision.allowed and decision.rule == "approval"
    assert guard.write_ledger.usage()["total"] == 0


# ------------------------------------------------------------------------------ supersession

UNREGISTERED = "unregistered_verifier"


def _row(vid: str, target: str, check: str, verdict: Verdict, tool: str) -> VulnerabilityRecord:
    review = verdict is Verdict.REVIEW
    assessment = FindingAssessment(
        "unassessed" if review else "specialist_verifier", "R", "verifier", tool,
        "call-" + vid, "worker", 0, "",
    )
    return VulnerabilityRecord(
        vid, "run", "intent-" + vid, "worker", Finding(check, verdict, "", target, ""),
        VulnerabilityStatus.REVIEW if review else VulnerabilityStatus.OPEN,
        assessment=assessment,
    )


SETTLED = (SupersessionLink("v1", "v2", "settled", "host_subject"),)


@pytest.mark.parametrize(("tool", "linked"), [
    (PASSIVE_HTTP_VERIFY_TOOL, True), (UNREGISTERED, False),
])
def test_passive_header_stamp_settles_an_earlier_review_on_the_same_origin(tool, linked):
    # Header checks are origin-level (RFC 4.3): the tool stamps the origin, whole route.
    stamp = verifier_subject(ORIGIN + "/", (), authenticated=False)
    rows = [
        _row("v1", ORIGIN + "/login", "missing_hsts", Verdict.REVIEW, tool),
        _row("v2", ORIGIN + "/account", "missing_hsts", Verdict.FAIL, tool),
    ]
    links = links_for_records(rows, {}, {"v1": stamp, "v2": stamp})
    assert links == (SETTLED if linked else ())
    assert reproducible_from_public_rows(rows) is not linked


@pytest.mark.parametrize(("tool", "linked"), [
    (AUTH_TOKEN_TAMPER_TOOL, True), (UNREGISTERED, False),
])
def test_tamper_stamp_settles_an_earlier_review_on_the_same_route(tool, linked):
    earlier, later = ORIGIN + "/api/users/me?tab=1", ORIGIN + "/api/users/me"
    rows = [
        _row("v1", earlier, "jwt_signature_validation", Verdict.REVIEW, tool),
        _row("v2", later, "jwt_signature_validation", Verdict.FAIL, tool),
    ]
    subjects = {
        "v1": verifier_subject(earlier, (), authenticated=True),
        "v2": verifier_subject(later, (), authenticated=True),
    }
    # Unregistered, the targets stand in: {tab} vs {} never match, so nothing is settled.
    assert links_for_records(rows, {}, subjects) == (SETTLED if linked else ())


def test_a_rejected_tamper_stamp_never_falls_back_to_the_target():
    # token_tamper.py stamps REJECTED_SUBJECT when it cannot prove the subject secret-free.
    target = ORIGIN + "/api/users/me"
    rows = [
        _row("v1", target, "jwt_signature_validation", Verdict.REVIEW, AUTH_TOKEN_TAMPER_TOOL),
        _row("v2", target, "jwt_signature_validation", Verdict.FAIL, AUTH_TOKEN_TAMPER_TOOL),
    ]
    stamp = verifier_subject(target, (), authenticated=True)
    assert links_for_records(rows, {}, {"v1": stamp, "v2": stamp}) == SETTLED
    assert links_for_records(rows, {}, {"v1": stamp, "v2": REJECTED_SUBJECT}) == ()


def test_a_tamper_pass_without_auth_never_settles_an_authenticated_review():
    target = ORIGIN + "/api/users/me"
    rows = [
        _row("v1", target, "jwt_signature_validation", Verdict.REVIEW, AUTH_TOKEN_TAMPER_TOOL),
        _row("v2", target, "jwt_signature_validation", Verdict.PASS, AUTH_TOKEN_TAMPER_TOOL),
    ]
    authed = verifier_subject(target, (), authenticated=True)
    anon = verifier_subject(target, (), authenticated=False)
    assert links_for_records(rows, {}, {"v1": authed, "v2": authed}) == SETTLED
    assert links_for_records(rows, {}, {"v1": authed, "v2": anon}) == ()


# ------------------------------------------------------------------------- profiles and skills


def test_auth_tamper_profile_and_skill_load_with_the_bound_verifier():
    snapshot = load_snapshot()
    profile = snapshot.profiles[AUTH_TAMPER_PROFILE_ID]
    assert profile.group == "authz_logic"
    assert profile.allowed_tools == (
        "http_request", "auth_context_handoff", AUTH_TOKEN_TAMPER_TOOL,
    )  # RFC 3.1: no write tool and no report_finding (the verifier records the verdict)
    assert HOST_VERIFIER_TOOLS[AUTH_TOKEN_TAMPER_TOOL].profile_id == profile.id
    assert profile.skill_paths == ("auth-tamper/SKILL.md",)
    assert "skills/auth-tamper/SKILL.md" in snapshot.prompt_assets
    (skill,) = _profile_instructions(profile, snapshot)
    assert "`auth_token_tamper_verify`" in skill and "`baseline_call_id`" in skill


def test_general_profile_lists_the_passive_verifier_and_keeps_its_default_prompt():
    snapshot = load_snapshot()
    general = snapshot.profiles["general"]
    assert PASSIVE_HTTP_VERIFY_TOOL in general.allowed_tools
    # Iter52 Track B: general also lists the tamper verifier, which its binding shares with it.
    assert AUTH_TOKEN_TAMPER_TOOL in general.allowed_tools
    assert HOST_VERIFIER_TOOLS[PASSIVE_HTTP_VERIFY_TOOL].profile_id == "general"
    assert HOST_VERIFIER_TOOLS[AUTH_TOKEN_TAMPER_TOOL].serves("general")
    # general keeps DEFAULT_SYSTEM_PROMPT byte-identical in every run (TA-6), so the passive
    # skill is not on its skill_paths: the tool description carries the usage instead.
    assert general.skill_paths == ()


def test_passive_verify_skill_parses_and_names_only_tools_general_holds():
    root = (ROOT / "skills").resolve()
    skill = SkillDefinition.from_file(root / "passive-verify" / "SKILL.md", skill_root=root)
    assert skill.name == "passive-verify"
    general = load_snapshot().profiles["general"]
    named = set(re.findall(r"`([a-z][a-z0-9_]*)`", skill.instructions))
    # Of the host verifiers it names only its own (open_redirect's oracle is not named).
    assert named & set(HOST_VERIFIER_TOOLS) == {PASSIVE_HTTP_VERIFY_TOOL}
    assert PASSIVE_HTTP_VERIFY_TOOL in general.allowed_tools


def test_only_the_served_profiles_list_a_coverage_verifier():
    holders = {
        tool: sorted(pid for pid, p in load_snapshot().profiles.items()
                     if tool in (p.allowed_tools or ()))
        for tool in (PASSIVE_HTTP_VERIFY_TOOL, AUTH_TOKEN_TAMPER_TOOL)
    }
    assert holders == {
        PASSIVE_HTTP_VERIFY_TOOL: ["general"],
        AUTH_TOKEN_TAMPER_TOOL: [AUTH_TAMPER_PROFILE_ID, "general"],
    }



def test_passive_manifest_preserves_default_bytes_and_reports_schema_order():
    registry = ToolRegistry()

    def payload():
        return build_decision_messages(
            ObjectiveSpec("check"), ExplorationState("run"), registry, LoopLimits(),
            1, (1, 2, 3, 4),
        )[1].content

    # Captured from the same inputs on c6bc5fd, before the manifest was added.
    assert hashlib.sha256(payload().encode()).hexdigest() == (
        "fbf7b6b36f2f181adcecf76ee4fad7c02a71a76d0354a37b46444f50b277e62a"
    )
    assert "enabled_passive_checks" not in json.loads(payload())
    checks = ["missing_hsts", "missing_csp"]
    registry.register_all([ToolSpec(
        PASSIVE_HTTP_VERIFY_TOOL, "Passive verifier",
        {"type": "object", "properties": {"check": {"type": "string", "enum": checks}}},
        lambda args, ctx: "ok",
    )])
    assert json.loads(payload())["enabled_passive_checks"] == checks


class _VariantStore:
    """The only AuthContextStore call the tamper tool builder makes."""

    def allow_credential_variants(self, accounts) -> None:
        self.accounts = tuple(accounts)


def _tamper_tool(accounts: tuple[str, ...]) -> ToolSpec:
    return auth_token_tamper_verify_tool(
        None, _VariantStore(), None,  # type: ignore[arg-type]
        settings=AuthTokenTamperSettings(accounts), artifact_root=Path("unused"),
    )


def _decide_payload(registry: ToolRegistry, snapshot=None) -> str:
    return build_decision_messages(
        ObjectiveSpec("check"), ExplorationState("run"), registry, LoopLimits(),
        1, (1, 2, 3, 4), snapshot=snapshot,
    )[1].content


def test_tamper_accounts_are_absent_and_bytes_unchanged_without_a_reachable_verifier():
    empty = ToolRegistry()
    # Same digest the passive-manifest test pins: the default payload is untouched.
    assert hashlib.sha256(_decide_payload(empty).encode()).hexdigest() == (
        "fbf7b6b36f2f181adcecf76ee4fad7c02a71a76d0354a37b46444f50b277e62a"
    )
    assert configured_tamper_accounts(empty, load_snapshot()) == ()
    assert "configured_tamper_accounts" not in json.loads(_decide_payload(empty))
    # Registered, but no run profile holds the verifier: nothing is advertised either.
    registry = ToolRegistry()
    registry.register_all([_tamper_tool(("user_a", "user_b"))])
    scoped = scoped_snapshot(load_snapshot(), ("file_download_proof",))
    assert configured_tamper_accounts(registry, scoped) == ()
    assert "configured_tamper_accounts" not in json.loads(_decide_payload(registry, scoped))


def test_tamper_accounts_carry_exactly_the_declared_ids_and_stay_off_the_wire():
    registry = ToolRegistry()
    tool = _tamper_tool(("user_b", "user_a"))
    registry.register_all([tool])
    assert configured_tamper_accounts(registry, load_snapshot()) == ("user_b", "user_a")
    payload = json.loads(_decide_payload(registry))
    assert payload["configured_tamper_accounts"] == ["user_b", "user_a"]
    # Run-invariant prefix: before the append-only history and the per-round fields.
    keys = list(payload)
    assert keys.index("configured_tamper_accounts") < keys.index("prior_summaries")
    # The worker-facing schema and the serialized spec never carry the declared accounts.
    wire = json.dumps(tool.function_schema()) + json.dumps(to_jsonable(tool))
    assert "user_a" not in wire and "declared_accounts" not in wire


# ------------------------------------- RFC 2.4 / Opus audit H-3: planner write-policy manifest

# Same digest the passive and tamper manifest tests pin for the default payload.
DEFAULT_PAYLOAD_SHA256 = "fbf7b6b36f2f181adcecf76ee4fad7c02a71a76d0354a37b46444f50b277e62a"
# A declared policy with a per-entry budget, so `max_calls` is exercised both ways.
WRITE_RAW_ALLOW = [
    {"path": "/api/inquiries/**", "methods": ["POST", "PUT"], "max_calls": 5},
    {"path": "/api/users/me/profile", "methods": ["PATCH"]},
]
# The manifest the planner must see, written from the declaration above (not from the code).
EXPECTED_WRITE_MANIFEST = {
    "mode": "test_account",
    "accounts": ["test1", "test2"],
    "allow": [
        {"path": "/api/inquiries/**", "methods": ["POST", "PUT"], "max_calls": 5},
        {"path": "/api/users/me/profile", "methods": ["PATCH"], "max_calls": None},
    ],
    "deny": ["/api/admin/**"],
    "max_writes_total": 40,
    "max_writes_per_path": 7,
}


def _write_policy():
    return policy(allow=WRITE_RAW_ALLOW, max_writes_total=40, max_writes_per_path=7)


def _send_spec(write_policy=None) -> ToolSpec:
    specs = {spec.name: spec for spec in http_tools(
        TransactionStore(), ToolLimits(), write_policy=write_policy,
    )}
    return specs["http_send"]


def test_write_policy_manifest_is_absent_and_bytes_unchanged_without_a_policy():
    empty = ToolRegistry()
    assert hashlib.sha256(_decide_payload(empty).encode()).hexdigest() == DEFAULT_PAYLOAD_SHA256
    assert configured_write_policy(empty, load_snapshot()) is None
    # http_send reachable but no `$.write_policy`: no key, and the same bytes as a registry
    # whose http_send never had the field at all.
    plain = ToolRegistry()
    plain.register_all([_send_spec()])
    assert plain.get("http_send").declared_write_policy is None
    assert configured_write_policy(plain, load_snapshot()) is None
    assert "configured_write_policy" not in json.loads(_decide_payload(plain))
    # Configured, but no run profile holds http_send: nothing is advertised either.
    configured = ToolRegistry()
    configured.register_all([_send_spec(_write_policy())])
    scoped = scoped_snapshot(load_snapshot(), ("file_download_proof",))
    assert configured_write_policy(configured, scoped) is None
    assert "configured_write_policy" not in json.loads(_decide_payload(configured, scoped))
    assert _decide_payload(configured, scoped) == _decide_payload(plain, scoped)


def test_write_policy_manifest_carries_exactly_the_declared_fields_and_stays_off_the_wire():
    registry = ToolRegistry()
    tool = _send_spec(_write_policy())
    registry.register_all([tool])
    assert configured_write_policy(registry, load_snapshot()) == EXPECTED_WRITE_MANIFEST
    payload = json.loads(_decide_payload(registry))
    assert payload["configured_write_policy"] == EXPECTED_WRITE_MANIFEST
    # Run-invariant prefix, right after the other configured manifests.
    keys = list(payload)
    assert keys.index("configured_write_policy") < keys.index("prior_summaries")
    # Only declared fields: nothing the ledger derives or the effective-config record adds.
    for absent in ("lab_confirmed", "allow_value_transfer", "max_body_bytes", "ruleset",
                   "target_origin", ORIGIN):
        assert absent not in json.dumps(payload["configured_write_policy"])
    # The worker-facing schema and the serialized spec are byte-identical with or without it
    # (the serialized spec is compared on the same handler, whose repr carries an address).
    assert json.dumps(tool.function_schema()) == json.dumps(_send_spec().function_schema())
    stripped = replace(tool, declared_write_policy=None)
    assert json.dumps(to_jsonable(tool)) == json.dumps(to_jsonable(stripped))
    wire = json.dumps(tool.function_schema()) + json.dumps(to_jsonable(tool))
    assert "declared_write_policy" not in wire and "/api/admin/**" not in wire


def test_engine_run_planner_sees_the_scoped_write_policy_without_credentials(tmp_path):
    credentials = _credentials(test1="user_test1", test2="user_test2")
    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",), write_policy=_write_policy()),
            login_credentials=credentials,
        ),
        model=ScriptedClient([]),
    )
    run_dir = tmp_path / "run-manifest"
    run_dir.mkdir()
    engine = harness._build_engine(
        ObjectiveSpec("Check writes"), run_dir, planner_model=None,
        revalidator=None, exporter=None,
    )
    planner = engine._planner
    manifest = configured_write_policy(planner._catalog, planner.snapshot)
    assert manifest == EXPECTED_WRITE_MANIFEST
    # Credential reference IDs only: never the login user IDs or passwords behind them.
    text = json.dumps(manifest)
    for secret in ("user_test1", "user_test2", "pw-test1", "pw-test2"):
        assert secret not in text
    # The same harness without `$.write_policy` advertises none.
    bare = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",)),
            login_credentials=credentials,
        ),
        model=ScriptedClient([]),
    )
    bare_dir = tmp_path / "run-bare"
    bare_dir.mkdir()
    bare_planner = bare._build_engine(
        ObjectiveSpec("Check writes"), bare_dir, planner_model=None,
        revalidator=None, exporter=None,
    )._planner
    assert configured_write_policy(bare_planner._catalog, bare_planner.snapshot) is None


# Synthetic sensitive values an operator typed into declared write-policy paths.
LEAK_USER_ID = "leakuser7731"  # credential test1's login user ID
LEAK_CREDENTIAL = "SynthCredValue9931"  # a configured run credential value
LEAK_ALLOW = [
    {"path": f"/api/inquiries/{LEAK_USER_ID}/**", "methods": ["POST"]},
    {"path": f"/api/vault/{LEAK_CREDENTIAL}/**", "methods": ["POST"]},
]
LEAK_DENY = [
    f"/api/inquiries/{LEAK_USER_ID}/locked/**",
    f"/api/vault/{LEAK_CREDENTIAL}/admin/**",
]


def test_engine_run_planner_masks_login_user_ids_and_credentials_in_write_policy_paths(tmp_path):
    declared = policy(allow=LEAK_ALLOW, deny=LEAK_DENY)
    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",), write_policy=declared),
            login_credentials=_credentials(test1=LEAK_USER_ID),
            credentials={"vault_key": LEAK_CREDENTIAL},
        ),
        model=ScriptedClient([]),
    )
    run_dir = tmp_path / "run-leak"
    run_dir.mkdir()
    engine = harness._build_engine(
        ObjectiveSpec("Check writes"), run_dir, planner_model=None,
        revalidator=None, exporter=None,
    )
    planner = engine._planner
    messages = build_decision_messages(
        ObjectiveSpec("check"), ExplorationState("run"), planner._catalog, LoopLimits(),
        1, (1, 2, 3, 4), snapshot=planner.snapshot,
    )
    text = "\n".join(message.content for message in messages)
    # Neither value reaches the planner, through an allow path or a deny path.
    for secret in (LEAK_USER_ID, LEAK_CREDENTIAL):
        assert secret not in text
    manifest = json.loads(messages[1].content)["configured_write_policy"]
    assert manifest["allow"] == [
        {"path": "/api/inquiries/[masked]/**", "methods": ["POST"], "max_calls": None},
        {"path": "/api/vault/[masked]/**", "methods": ["POST"], "max_calls": None},
    ]
    assert manifest["deny"] == ["/api/inquiries/[masked]/locked/**", "/api/vault/[masked]/admin/**"]
    # Unrelated declared fields are untouched by the masking.
    assert manifest["accounts"] == ["test1", "test2"] and manifest["mode"] == "test_account"

    # Enforcement keeps the declared, unmasked paths: the policy the ledger holds and the one
    # http_send carries are the declared object itself.
    guard = engine._worker._executor.guard
    enforced = guard.write_ledger._policy
    assert enforced == declared
    assert [rule.path for rule in enforced.allow] == [rule["path"] for rule in LEAK_ALLOW]
    assert list(enforced.deny) == LEAK_DENY
    assert planner._catalog.get("http_send").declared_write_policy == declared
    # ...and it still decides on them: the allow path matches, the deny path refuses.
    login(guard.auth_store, "ctx-leak", LEAK_USER_ID, run=run_dir.name)

    def send(path: str, call_id: str):
        arguments: dict[str, Any] = {
            "method": "POST", "url": ORIGIN + path, "body": '{"title":"t"}',
            "headers": {"Content-Type": "application/json"}, "auth_context_id": "ctx-leak",
        }
        return guard.check(SEND, arguments, worker_run_id=WORKER, call_id=call_id)

    assert allowed_by_policy(send(f"/api/inquiries/{LEAK_USER_ID}/1", "allow-1"))
    assert not send(f"/api/inquiries/{LEAK_USER_ID}/locked/1", "deny-1").allowed
    assert guard.write_ledger.usage()["total"] == 1


# Encoded spellings of run secrets in declared paths (P1 review on f918813): a short login
# user ID percent-encoded in either hex case, and longer values written with mixed-case hex
# escapes or percent-encoded unreserved letters (`%61` is `a`), none of which the literal
# variant list spells out.
SHORT_USER_ID = "qa+4"  # credential test2's login user ID: below the 8-char literal floor
LONG_USER_ID = "qa+leak:user77"  # credential test1's login user ID
ENC_CREDENTIAL = "SynthCredValue9931"  # a configured run credential value
ENC_ALLOW = [
    {"path": "/api/inquiries/qa%2B4/**", "methods": ["POST"]},
    {"path": "/api/inquiries/qa%2b4/notes", "methods": ["POST"]},
    {"path": "/api/users/qa%2bleak%3Auser77/**", "methods": ["POST"]},
    {"path": "/api/vault/SynthCredV%61lue9931/**", "methods": ["POST"]},
    # Encoded but not secret: left exactly as declared.
    {"path": "/%61pi/caf%C3%A9/**", "methods": ["POST"]},
]
ENC_DENY = [
    "/api/inquiries/qa%2b4/locked/**",
    "/api/admin/qa%2B4",
    "/api/users/qa%2Bleak%3auser77/x",
    "/api/vault/Synth%43redV%61lue9931/admin/**",
    "/api/vault/%53ynthCredValue%39931/raw",  # encoded `S` and `9`
]


def test_engine_run_planner_masks_percent_encoded_secrets_in_write_policy_paths(tmp_path):
    declared = policy(allow=ENC_ALLOW, deny=ENC_DENY)
    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",), write_policy=declared),
            login_credentials=_credentials(test1=LONG_USER_ID, test2=SHORT_USER_ID),
            credentials={"vault_key": ENC_CREDENTIAL},
        ),
        model=ScriptedClient([]),
    )
    run_dir = tmp_path / "run-encoded"
    run_dir.mkdir()
    engine = harness._build_engine(
        ObjectiveSpec("Check writes"), run_dir, planner_model=None,
        revalidator=None, exporter=None,
    )
    planner = engine._planner
    messages = build_decision_messages(
        ObjectiveSpec("check"), ExplorationState("run"), planner._catalog, LoopLimits(),
        1, (1, 2, 3, 4), snapshot=planner.snapshot,
    )
    manifest = json.loads(messages[1].content)["configured_write_policy"]
    assert [rule["path"] for rule in manifest["allow"]] == [
        "/api/inquiries/[masked]/**",
        "/api/inquiries/[masked]/notes",
        "/api/users/[masked]/**",
        "/api/vault/[masked]/**",
        "/%61pi/caf%C3%A9/**",
    ]
    assert manifest["deny"] == [
        "/api/inquiries/[masked]/locked/**",
        "/api/admin/[masked]",
        "/api/users/[masked]/x",
        "/api/vault/[masked]/admin/**",
        "/api/vault/[masked]/raw",
    ]
    # No raw or encoded spelling of any value reaches the planner.
    text = "\n".join(message.content for message in messages)
    for leaked in ("qa%2B4", "qa%2b4", "qa+4", "qa%2bleak", "user77", "lue9931", "SynthCred"):
        assert leaked not in text

    # Display copy only: enforcement keeps the declared, encoded paths.
    enforced = engine._worker._executor.guard.write_ledger._policy
    assert enforced == declared
    assert [rule.path for rule in enforced.allow] == [rule["path"] for rule in ENC_ALLOW]
    assert list(enforced.deny) == ENC_DENY
    assert planner._catalog.get("http_send").declared_write_policy == declared
