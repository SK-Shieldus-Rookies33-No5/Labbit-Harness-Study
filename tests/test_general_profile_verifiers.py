"""Iter52 Track B: `general` serves the safe one-call host verifiers directly.

Contracts (owner: `profiles/workers/general.json`, `worker_profiles.HOST_VERIFIER_TOOLS`,
`app_worker._task_tooling`):

- `general` receives `passive_http_verify`, `file_download_verify_flow` and
  `auth_token_tamper_verify` when the run registers them, and the profile listing agrees with the
  host binding that decides who may be served each host verifier.
- The multi-step proof chains (sqlmap, blind SQLi, BOLA, XSS, the pentest oracle) stay on their
  specialist profiles: a `general` worker never sees them, even when a task lists them.
- A tool `general.json` lists but the run did not register is never sent to the worker model,
  and never turns a reporting gate on: report_finding defers file-download PASS/FAIL to a
  verifier only when the run registered one (and the engine freezes `file_download` into
  `reserved_families` only then).

If this breaks, a planner that routes a one-call verification to `general` gets a worker without
the verifier (back to `wrong_profile` retries), or a `general` worker gains a specialist chain.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from base_harness.app import Harness, _selection_tooling, _task_tooling
from base_harness.config import HarnessConfig, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import AuthTokenTamperSettings, default_tools
from base_harness.tools.executor import DefaultToolExecutor
from base_harness.tools.registry import ToolRegistry
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ObjectiveSpec, ToolContext, ToolOutput, ToolSpec
from base_harness.worker_profiles import (
    AUTH_TAMPER_PROFILE_ID,
    AUTH_TOKEN_TAMPER_TOOL,
    COVERAGE_VERIFIER_TOOLS,
    FILE_DOWNLOAD_FLOW_TOOL,
    HOST_VERIFIER_TOOLS,
    PASSIVE_HTTP_VERIFY_TOOL,
    PENTEST_ORACLE_TOOL,
    SQLMAP_SCAN_TOOL,
    VERIFIER_GATES,
    VerifierRequirements,
    load_snapshot,
    restrict_snapshot,
    verifier_requirements,
)

ONE_CALL_VERIFIERS = (PASSIVE_HTTP_VERIFY_TOOL, FILE_DOWNLOAD_FLOW_TOOL, AUTH_TOKEN_TAMPER_TOOL)
SPECIALIST_CHAIN_TOOLS = (
    SQLMAP_SCAN_TOOL,
    "blind_sqli_verify",
    "bola_verify_case",
    "xss_verify_reflected",
    "xss_verify_stored_generic",
    PENTEST_ORACLE_TOOL,
)
# The specialist profile that keeps each chain tool.
CHAIN_OWNERS = {
    SQLMAP_SCAN_TOOL: "sqli_proof",
    "blind_sqli_verify": "sqli_proof",
    "bola_verify_case": "bola_idor",
    "xss_verify_reflected": "xss_proof",
    "xss_verify_stored_generic": "xss_proof",
    PENTEST_ORACLE_TOOL: "pentest_oracle",
}


def _registry(tmp_path, *, verifiers: bool) -> ToolRegistry:
    """A run registry with (or without) the run-scoped one-call verifiers registered.

    The host GET binding (`param_discover_authorize_for`) registers file_download_verify_flow;
    the two artifact roots and the tamper settings register the Coverage Unlock verifiers.
    """
    registry = ToolRegistry()
    extra = dict(
        param_discover_authorize_for=lambda spec: (lambda method, url, worker: None),
        passive_http_verify_artifact_root=tmp_path / "passive",
        auth_token_tamper=AuthTokenTamperSettings(("test1",)),
        auth_token_tamper_artifact_root=tmp_path / "tamper",
    ) if verifiers else {}
    registry.register_all(default_tools(
        TransactionStore(), ToolLimits(), auth_store=AuthContextStore(), **extra,
    ))
    return registry


def _tooling(registry, profile, names=(), *, derive=True, budget=5, **private):
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("t.test",))), ToolLimits()
    )
    catalog, _ = _task_tooling(
        load_snapshot(), profile, names, budget, registry, executor,
        derive_from_profile=derive, **private,
    )
    return catalog


def _private_spec(name: str) -> ToolSpec:
    return ToolSpec(
        name=name, description="stand-in private host tool",
        parameters={"type": "object", "properties": {}, "additionalProperties": False},
        handler=lambda arguments, context: ToolOutput("unused"),
    )


def test_general_lists_the_one_call_verifiers_and_their_serving_bindings_agree():
    snapshot = load_snapshot()
    general = snapshot.profiles["general"]
    assert set(ONE_CALL_VERIFIERS) <= set(general.allowed_tools)
    # file_download_verify_flow's attestation requires a candidate finder run in the worker.
    assert "file_download_find_candidates" in general.allowed_tools
    # Public run-registry tools, not private text tools: no manifest, no private_tools entry.
    assert general.private_tools == ()
    assert not set(ONE_CALL_VERIFIERS) & set(snapshot.tools)
    # Every shipped profile lists a Coverage Unlock verifier exactly when its binding serves it,
    # so the listing and the host-side serving rule agree in both directions.
    for name in COVERAGE_VERIFIER_TOOLS:
        binding = HOST_VERIFIER_TOOLS[name]
        for profile in snapshot.profiles.values():
            listed = name in (profile.allowed_tools or ())
            assert listed == binding.serves(profile.id), (name, profile.id)
    tamper = HOST_VERIFIER_TOOLS[AUTH_TOKEN_TAMPER_TOOL]
    assert tamper.profile_id == AUTH_TAMPER_PROFILE_ID and tamper.serves("general")
    # The download facade is a VERIFIER_GATES tool of its family; its owning specialist keeps it.
    assert FILE_DOWNLOAD_FLOW_TOOL in VERIFIER_GATES["file_download"][1]
    assert FILE_DOWNLOAD_FLOW_TOOL in snapshot.profiles["file_download_proof"].allowed_tools


@pytest.mark.parametrize("derive", [True, False], ids=["derived", "task_listed"])
def test_general_worker_receives_the_one_call_verifiers_when_registered(tmp_path, derive):
    registry = _registry(tmp_path, verifiers=True)
    assert set(ONE_CALL_VERIFIERS) <= set(registry.names())
    general = load_snapshot().profiles["general"]
    catalog = _tooling(registry, general, () if derive else ONE_CALL_VERIFIERS, derive=derive)
    names = set(catalog.names())
    assert set(ONE_CALL_VERIFIERS) <= names
    schema_names = {schema["function"]["name"] for schema in catalog.schemas()}
    assert set(ONE_CALL_VERIFIERS) <= schema_names
    # A zero budget still gets nothing.
    assert _tooling(registry, general, budget=0).names() == []


def test_auth_tamper_keeps_its_verifier_and_unrelated_profiles_get_none(tmp_path):
    registry = _registry(tmp_path, verifiers=True)
    snapshot = load_snapshot()
    tamper = _tooling(registry, snapshot.profiles[AUTH_TAMPER_PROFILE_ID])
    assert AUTH_TOKEN_TAMPER_TOOL in tamper.names()
    assert PASSIVE_HTTP_VERIFY_TOOL not in tamper.names()
    # A specialist that listed the Coverage Unlock verifiers would still not be served them.
    bola = snapshot.profiles["bola_idor"]
    listing = replace(bola, allowed_tools=(*bola.allowed_tools, *COVERAGE_VERIFIER_TOOLS))
    assert not COVERAGE_VERIFIER_TOOLS & set(_tooling(registry, listing).names())


@pytest.mark.parametrize("derive", [True, False], ids=["derived", "task_listed"])
def test_general_still_rejects_the_specialist_proof_chains(tmp_path, derive):
    registry = _registry(tmp_path, verifiers=True)
    snapshot = load_snapshot()
    general = snapshot.profiles["general"]
    assert not set(SPECIALIST_CHAIN_TOOLS) & set(general.allowed_tools)
    public_chain = tuple(name for name in SPECIALIST_CHAIN_TOOLS if name in registry.names())
    assert {"bola_verify_case", "xss_verify_reflected", "xss_verify_stored_generic"} <= set(
        public_chain
    )
    private = {
        "private_sqlmap_tool": _private_spec(SQLMAP_SCAN_TOOL),
        "private_oracle_tool": _private_spec(PENTEST_ORACLE_TOOL),
    }
    catalog = _tooling(
        registry, general, () if derive else public_chain, derive=derive, **private
    )
    assert not set(SPECIALIST_CHAIN_TOOLS) & set(catalog.names())
    # The owning specialists keep them (paired allow case: not a reject-everything rule).
    for name, owner in CHAIN_OWNERS.items():
        if name in (SQLMAP_SCAN_TOOL, PENTEST_ORACLE_TOOL):
            owned = _tooling(registry, snapshot.profiles[owner], **private)
        elif name in registry.names():
            owned = _tooling(registry, snapshot.profiles[owner])
        else:
            continue
        assert name in owned.names(), (name, owner)


def test_unregistered_general_tools_are_not_exposed_to_the_worker(tmp_path):
    registry = _registry(tmp_path, verifiers=False)
    general = load_snapshot().profiles["general"]
    absent = [name for name in general.allowed_tools if name not in registry.names()]
    # The verifiers are off in this run, and so are other run-scoped tools general lists.
    assert set(ONE_CALL_VERIFIERS) <= set(absent)
    catalog = _tooling(registry, general)
    names = catalog.names()
    schema_names = [schema["function"]["name"] for schema in catalog.schemas()]
    assert not set(absent) & set(names)
    assert not set(absent) & set(schema_names)
    assert sorted(names) == sorted(schema_names)
    assert set(names) == {name for name in general.allowed_tools if name in registry.names()}


# --------------------------------------------------------------------------- reporting gate


def _download_fail() -> dict:
    return {
        "check": "file-download-path-traversal", "verdict": "FAIL", "title": "t",
        "target": "http://t.test/download", "rationale": "r",
        "evidence": [{"call_id": "http1", "note": "observed"}],
    }


GENERAL_GATE = VerifierRequirements(sqli=False, bola=False, xss=False, file_download=True)
NO_GATE = VerifierRequirements(sqli=False, bola=False, xss=False, file_download=False)


@pytest.mark.parametrize("registered", [True, False], ids=["registered", "unregistered"])
def test_file_download_gate_follows_the_registered_verifier(tmp_path, registered):
    """Twin: the same general-only selection, with and without file_download_verify_flow."""
    registry = _registry(tmp_path, verifiers=registered)
    assert (FILE_DOWNLOAD_FLOW_TOOL in registry.names()) is registered
    profiles = restrict_snapshot(load_snapshot(), ("general",)).profiles
    expected = GENERAL_GATE if registered else NO_GATE
    assert verifier_requirements(profiles, registry.names()) == expected
    # Without a registry every listed tool counts (the default engine registers the flow).
    assert verifier_requirements(profiles) == GENERAL_GATE

    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("t.test",))), ToolLimits()
    )
    catalog, _ = _selection_tooling(
        registry, executor, TransactionStore(), profiles, scope_to_profiles=True,
    )
    assert (FILE_DOWNLOAD_FLOW_TOOL in catalog.names()) is registered
    output = catalog.get("report_finding").handler(
        _download_fail(), ToolContext("run", "call", frozenset({"http1"}), timeout_s=1.5)
    )
    # Refused exactly when the worker can reach the verifier; otherwise the evidence-backed
    # verdict is kept (paired allow case).
    assert output.is_error is registered
    assert bool(output.findings) is not registered
    if registered:
        assert "file_download_verify_flow" in output.content


def _engine(tmp_path, **kwargs):
    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path / "logs"),
        model=ScriptedClient([]), worker_profile_ids=("general",), **kwargs,
    )
    return harness._build_engine(
        ObjectiveSpec("Assess the target"), tmp_path / "run", planner_model=None,
        revalidator=None, exporter=None,
    )


def test_engine_reservations_equal_the_gates_of_its_registered_tools(tmp_path):
    engine = _engine(tmp_path)
    names = engine._worker._registry.names()
    # The engine computes its gates before building the registry; they must be the gates of
    # what it then registered, so file_download is reserved because the flow is registered.
    assert FILE_DOWNLOAD_FLOW_TOOL in names
    profiles = restrict_snapshot(load_snapshot(), ("general",)).profiles
    gates = verifier_requirements(profiles, names)
    assert gates == GENERAL_GATE
    reserved = tuple(family for family in VERIFIER_GATES if getattr(gates, family))
    assert engine.assurance_policy.reserved_families == reserved
