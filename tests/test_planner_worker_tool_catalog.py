"""플래너는 워커 도구의 이름·설명·지정 인자만 받고, 인자 스키마는 워커만 받는다."""

import copy
import json
import re
from pathlib import Path

from base_harness.config import CredentialReference, LoopLimits, PolicyConfig, ToolLimits
from base_harness.planner.iterative import (
    _PLANNER_ARGUMENTS,
    build_decision_messages,
    compute_budgets,
    planner_worker_tool_catalog,
)
from base_harness.planner.restricted import RestrictedCatalog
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

ROOT = Path(__file__).resolve().parents[1]
CATALOG_LINE = "Worker tool catalog (data; workers receive each tool's full argument schema): "
# Default 37 tools: the planner system prompt was 61,112 chars with full schemas (41,321) and
# is 37,505 with this catalog (17,664). The caps leave room for small description edits only.
SYSTEM_PROMPT_CAP = 41_000
CATALOG_CAP = 20_000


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


def _system(registry, spec=None, state=None, round_index=1) -> str:
    spec = spec or ObjectiveSpec("check")
    state = state or ExplorationState(run_id="r1")
    budgets = compute_budgets(spec, state, None, None, None)
    return build_decision_messages(
        spec, state, registry, LoopLimits(), round_index, budgets
    )[0].content


def _catalog_in(system: str) -> list[dict]:
    line = next(item for item in system.splitlines() if item.startswith(CATALOG_LINE))
    return json.loads(line[len(CATALOG_LINE):])


def test_planner_catalog_has_every_tool_and_no_argument_schema():
    registry = _default_registry()
    system = _system(registry)
    catalog = _catalog_in(system)
    assert catalog == planner_worker_tool_catalog(registry)
    assert [entry["name"] for entry in catalog] == registry.names()
    for entry in catalog:
        spec = registry.get(entry["name"])
        # The description is the tool's own text, unshortened.
        assert entry["description"] == spec.description
        assert set(entry) <= {"name", "description", "instruction_arguments", "argument_values"}
        assert set(entry.get("instruction_arguments", ())) <= set(
            _PLANNER_ARGUMENTS.get(entry["name"], ())
        )
    # No argument JSON schema anywhere in the planner's copy of the catalog.
    rendered = json.dumps(catalog)
    for key in ('"parameters"', '"properties"', '"required"', '"additionalProperties"'):
        assert key not in rendered
    # The full schemas are not in the planner system prompt either.
    assert json.dumps(registry.schemas()) not in system
    assert json.dumps(registry.get("http_extract").parameters) not in system


def test_worker_schemas_are_unchanged_by_the_planner_catalog():
    registry = _wide_registry(
        {"acct": CredentialReference("acct", "user1", "Secret!1", "https://example.test")}
    )
    expected = [spec.function_schema() for spec in map(registry.get, registry.names())]
    before = copy.deepcopy(registry.schemas())
    _system(registry)
    planner_worker_tool_catalog(registry)
    assert registry.schemas() == before == expected
    # A worker's restricted catalog still advertises each assigned tool's full schema.
    names = ["http_request", "browser_login", "xss_probe_plan"]
    assert RestrictedCatalog(registry, names).schemas() == [
        registry.get(name).function_schema() for name in names
    ]
    assert "credential_id" in registry.get("browser_login").parameters["properties"]


def test_default_planner_system_prompt_size_cap():
    registry = _default_registry()
    assert len(registry.names()) == 41
    system = _system(registry)
    catalog_text = json.dumps(planner_worker_tool_catalog(registry))
    full_text = json.dumps(registry.schemas())
    assert len(catalog_text) <= CATALOG_CAP
    assert len(system) <= SYSTEM_PROMPT_CAP
    assert len(full_text) - len(catalog_text) >= 20_000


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
    # The worker catalog line is the same short form whether or not planner tools are on.
    assert _catalog_in(system) == planner_worker_tool_catalog(registry)


def test_instruction_arguments_follow_the_tool_schema():
    plain = {entry["name"]: entry for entry in planner_worker_tool_catalog(_wide_registry())}
    assert plain["browser_login"]["instruction_arguments"] == ["page_url"]
    assert "argument_values" not in plain["browser_login"]
    assert plain["prepare_e2e_body"]["instruction_arguments"] == ["page_url"]
    assert plain["http_request"]["instruction_arguments"] == ["auth_context_id"]
    assert plain["http_send"]["instruction_arguments"] == ["auth_context_id"]
    assert plain["xss_probe_plan"]["instruction_arguments"] == ["marker_call_id"]
    assert "instruction_arguments" not in plain["http_extract"]

    configured = {
        "acct1": CredentialReference("acct1", "user1", "Secret!1", "https://example.test"),
        "acct2": CredentialReference("acct2", "user2", "Secret!2", None),
    }
    with_refs = {
        entry["name"]: entry
        for entry in planner_worker_tool_catalog(_wide_registry(configured))
    }
    login = with_refs["browser_login"]
    assert login["instruction_arguments"] == ["page_url", "credential_id"]
    # The configured credential IDs exist only in the schema enum; passwords never appear.
    assert sorted(login["argument_values"]["credential_id"]) == ["acct1", "acct2"]
    assert "Secret!" not in json.dumps(login)


def test_every_kept_argument_is_declared_and_named_by_a_planner_prompt():
    configured = {"a": CredentialReference("a", "u", "Secret!1", None)}
    registry = _wide_registry(configured)
    prompts = "\n".join(
        path.read_text("utf-8") for path in (ROOT / "prompts" / "planner").glob("*.md")
    )
    for tool, arguments in _PLANNER_ARGUMENTS.items():
        properties = registry.get(tool).parameters["properties"]
        for argument in arguments:
            assert argument in properties, (tool, argument)
            # The reason to keep the name is a planner prompt that names it.
            assert re.search(rf"\b{argument}\b", prompts), argument
            # ...and the tool's own description does not already carry it, unless the
            # schema fixes values the description cannot (configured credential IDs).
            if not properties[argument].get("enum"):
                assert not re.search(rf"\b{argument}\b", registry.get(tool).description), (
                    tool, argument,
                )


def test_description_sentences_the_planner_relies_on_survive():
    """83a4985 dropped API check sentences from the system prompt because the tool
    descriptions carry them; the planner still has to read them there."""
    system = _system(_default_registry())
    for sentence in (
        "next_fetches lists same-origin JavaScript referenced by captured HTML",
        "Declared or JavaScript paths are unverified candidates; completeness is never "
        "guaranteed.",
        "The policy reference must identify an authoritative requirement; a model guess is "
        "not a policy.",
        "This tool sends no requests and cannot safely generate bulk traffic.",
        "supplied inventories must come from authoritative operational records.",
    ):
        assert sentence in system
