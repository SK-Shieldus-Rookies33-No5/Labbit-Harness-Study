"""플래너는 워커 도구 카탈로그를 받지 않는다: 프로필 카드와 run 상수 payload 만 본다."""

import copy
import json
from pathlib import Path

from base_harness.config import CredentialReference, LoopLimits, PolicyConfig, ToolLimits
from base_harness.context_compaction import compact_planner_payload
from base_harness.planner.iterative import (
    build_decision_messages,
    compute_budgets,
    configured_credential_ids,
    decision_schema,
)
from base_harness.planner.restricted import RestrictedCatalog
from base_harness.scan_selection import scoped_snapshot
from base_harness.tools import ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    ExplorationState,
    IntentExecutionSummary,
    ObjectiveSpec,
    RunConstraints,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
)
from base_harness.worker_profiles import load_snapshot, restrict_snapshot

ROOT = Path(__file__).resolve().parents[1]
# T21: with tool descriptions gone from the planner prompt, the wide registry's system prompt
# (schema with profile cards included) for a run's selected profiles stays under this size
# (main@5d81c4a sent about 45 K chars, 29 K of them the worker tool catalog).
SYSTEM_PROMPT_CAP = 20_000
# Every shipped profile at once (no worker_profiles selection): the nine selection cards
# (about 4.5 K chars of card text that predate this change, plus about 1.7 K of tool-name
# lists) push the prompt past SYSTEM_PROMPT_CAP. Measured 21,957 at implementation time.
ALL_PROFILES_SYSTEM_PROMPT_CAP = 23_000
CREDENTIALS = {
    "user_a": CredentialReference("user_a", "alice", "Secret!1", "https://example.test"),
    "user_b": CredentialReference("user_b", "bob", "Secret!2", None),
}


def _default_registry(**kwargs) -> ToolRegistry:
    registry = ToolRegistry()
    registry.register_all(default_tools(TransactionStore(), ToolLimits(), **kwargs))
    return registry


def _wide_registry(login_credentials=None) -> ToolRegistry:
    """Default tools plus the login, browser and BOLA tools the run configuration adds."""
    store = TransactionStore()
    policy = PolicyConfig()
    return _default_registry(
        auth_store=AuthContextStore(transaction_store=store),
        browser_login_policy=policy,
        login_credentials=login_credentials,
        xss_live_browser=True,
        xss_browser_policy=policy,
        xss_browser_observer=lambda request: None,
    )


def _messages(registry, spec=None, state=None, round_index=1, snapshot=None, **kwargs):
    spec = spec or ObjectiveSpec("check")
    state = state or ExplorationState(run_id="r1")
    budgets = compute_budgets(spec, state, None, None, None)
    return build_decision_messages(
        spec, state, registry, LoopLimits(), round_index, budgets, snapshot, **kwargs
    )


def _system(registry, spec=None, state=None, round_index=1, snapshot=None) -> str:
    return _messages(registry, spec, state, round_index, snapshot)[0].content


def _first_sentence(text: str) -> str:
    return text.split(". ")[0].rstrip(".") + "."


# T1
def test_planner_system_prompt_omits_worker_tool_catalog():
    registry = _wide_registry(CREDENTIALS)
    system = _system(registry)
    assert "Worker tool catalog" not in system
    assert "{{worker_tool_catalog}}" not in system
    for name in ("sqli_verify", "xss_verify_reflected", "bola_verify_case"):
        description = registry.get(name).description
        assert description not in system, name
        assert _first_sentence(description) not in system, name
    # The full schemas of the worker tools are not in the planner system prompt either.
    assert json.dumps(registry.schemas()) not in system
    assert json.dumps(registry.get("http_extract").parameters) not in system
    # The planner no longer selects tools: the intent schema has no tools property.
    schema = decision_schema(registry, LoopLimits(), 1)
    properties = schema["properties"]["intents"]["items"]["properties"]
    assert "tools" not in properties
    assert "tools" not in schema["properties"]["intents"]["items"]["required"]
    assert "profile_id" in schema["properties"]["intents"]["items"]["required"]


def test_worker_schemas_are_unchanged_by_the_planner_prompt():
    registry = _wide_registry(CREDENTIALS)
    expected = [spec.function_schema() for spec in map(registry.get, registry.names())]
    before = copy.deepcopy(registry.schemas())
    _system(registry)
    assert registry.schemas() == before == expected
    # A worker's restricted catalog still advertises each assigned tool's full schema.
    names = ["http_request", "browser_login", "xss_probe_plan"]
    assert RestrictedCatalog(registry, names).schemas() == [
        registry.get(name).function_schema() for name in names
    ]
    assert "credential_id" in registry.get("browser_login").parameters["properties"]


# T21
def test_wide_registry_system_prompt_size_and_content_ceiling():
    registry = _wide_registry(CREDENTIALS)
    selected = restrict_snapshot(load_snapshot(), ("general", "sqli_proof"))
    assert len(_system(registry, snapshot=selected)) < SYSTEM_PROMPT_CAP
    system = _system(registry)
    assert len(system) < ALL_PROFILES_SYSTEM_PROMPT_CAP, len(system)
    # Three distinctive description sentences from the sqli, xss and bola verifiers.
    for name in ("sqli_verify", "xss_verify_reflected", "bola_verify_case"):
        description = registry.get(name).description
        sentences = [part.strip() for part in description.split(". ") if len(part) > 40]
        assert sentences, name
        assert sentences[0] not in system, name
    assert "Generic captures without trustworthy sent-auth provenance yield at most REVIEW" \
        not in system
    assert "Verify one reflected XSS path from linked baseline and probe calls" not in system


def test_planner_system_prompt_stays_fixed_across_rounds():
    registry = _default_registry()
    spec = ObjectiveSpec("check")
    first = _system(registry, spec, ExplorationState(run_id="r1"), round_index=1)
    summary = IntentExecutionSummary(
        intent_id="i1", worker_run_id="w1", round_index=1, intent="probe",
        target="https://example.test/", stop_reason=next(iter(StopReason)),
        final_text="done", steps=2, tool_calls=1,
        tool_activities=(
            ToolActivitySummary("c1", "browser_login", ToolStatus.OK, "https://example.test/"),
        ),
    )
    later_state = ExplorationState(run_id="r1", round_index=2, summaries=(summary,))
    later = _system(registry, spec, later_state, round_index=3)
    assert later == first


def test_planner_tools_keep_their_full_schemas():
    registry = _default_registry()
    spec = ObjectiveSpec("check", constraints=RunConstraints(planner_tools=("http_extract",)))
    system = _system(registry, spec)
    planner_line = "Planner tool schemas: " + json.dumps(
        RestrictedCatalog(registry, ("http_extract",)).schemas()
    )
    assert planner_line in system.splitlines()
    assert "Worker tool catalog" not in system


# T2
def test_configured_credential_ids_ride_in_the_user_payload():
    registry = _wide_registry(CREDENTIALS)
    snapshot = load_snapshot()
    assert configured_credential_ids(registry, snapshot) == ("user_a", "user_b")
    payload = json.loads(_messages(registry, snapshot=snapshot)[1].content)
    assert payload["configured_credential_ids"] == ["user_a", "user_b"]
    # IDs only: never the user IDs or passwords.
    assert "Secret!" not in json.dumps(payload)
    assert "alice" not in json.dumps(payload)
    # Default snapshot (no explicit snapshot argument) behaves the same.
    default = json.loads(_messages(registry)[1].content)
    assert default["configured_credential_ids"] == ["user_a", "user_b"]


def test_configured_credential_ids_absent_without_credentials():
    registry = _wide_registry(None)
    assert configured_credential_ids(registry, load_snapshot()) == ()
    payload = json.loads(_messages(registry)[1].content)
    assert "configured_credential_ids" not in payload


def test_configured_credential_ids_absent_when_no_run_profile_reaches_browser_login():
    """P2-1: a scan-only run whose profiles lack browser_login advertises no credential IDs."""
    registry = _wide_registry(CREDENTIALS)
    snapshot = scoped_snapshot(load_snapshot(), ("file_download_proof",))
    assert "browser_login" not in {
        name for profile in snapshot.profiles.values() for name in profile.allowed_tools or ()
    }
    assert configured_credential_ids(registry, snapshot) == ()
    payload = json.loads(_messages(registry, snapshot=snapshot)[1].content)
    assert "configured_credential_ids" not in payload


def test_configured_credential_ids_survive_compaction():
    registry = _wide_registry(CREDENTIALS)
    raw: dict = {}
    _messages(registry, snapshot=load_snapshot(), payload_out=raw)
    assert raw["configured_credential_ids"] == ["user_a", "user_b"]
    for aggressive in (False, True):
        projection = compact_planner_payload(
            raw, target_tokens=12_000, system_tokens=200, tool_tokens=100,
            aggressive=aggressive, mode="reactive",
        )
        compacted = json.loads(projection.serialized)
        assert compacted["configured_credential_ids"] == ["user_a", "user_b"]


def test_description_sentences_the_planner_relies_on_survive():
    """83a4985 dropped API check sentences from the system prompt because the tool
    descriptions carried them; with the catalog gone the planner prompt carries them again."""
    system = _system(_default_registry())
    for sentence in (
        "next_fetches lists same-origin JavaScript referenced by captured HTML",
        "Declared or JavaScript paths are unverified candidates; completeness is never "
        "guaranteed.",
        "The policy reference must identify an authoritative requirement; a model guess is "
        "not a policy",
        "This tool sends no requests and cannot safely generate bulk traffic.",
        "supplied inventories must come from authoritative operational records.",
    ):
        assert sentence in system
