"""Eligible-profile boundary and run gating for browser E2E session reuse (design v5 §5)."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType

import pytest

from base_harness import worker_profiles
from base_harness.app_research import RESEARCH_TOOL_NAMES
from base_harness.lineage_capabilities import (
    SESSION_ELIGIBLE_PROFILES,
    SESSION_SIBLINGS,
    assert_session_boundary,
    lineage_overlay,
    session_eligible_profiles,
    session_reuse_enabled,
)
from base_harness.types import CONTEXT_MODE_INTENT_LINEAGE

ROOT = Path(__file__).resolve().parents[1]
SIBLINGS = set(SESSION_SIBLINGS.values())


def _snapshot():
    return worker_profiles.load_snapshot()


def _enabled(snapshot, **override):
    options = dict(
        context_mode=CONTEXT_MODE_INTENT_LINEAGE, effective_proxy=False, custom_tools=False,
        scan_selected=False, planner_tools=(), auth_store_present=True, snapshot=snapshot,
    )
    options.update(override)
    return session_reuse_enabled(**options)


def test_g1_closed_set_equals_the_shipped_owners_of_both_base_tools():
    owners = set()
    for path in sorted((ROOT / "profiles" / "workers").glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        tools = data.get("allowed_tools") or []
        if all(base in tools for base in SESSION_SIBLINGS):
            owners.add(data["id"])
    assert owners == SESSION_ELIGIBLE_PROFILES


def test_g1_overlay_grants_only_eligible_profiles_and_is_idempotent():
    snapshot = _snapshot()
    overlaid = lineage_overlay(snapshot)
    assert overlaid.digest != snapshot.digest
    for profile_id, profile in overlaid.profiles.items():
        received = SIBLINGS.intersection(profile.allowed_tools or ())
        if profile_id in SESSION_ELIGIBLE_PROFILES:
            assert received == SIBLINGS
            assert profile.allowed_tools[: len(snapshot.profiles[profile_id].allowed_tools)] \
                == snapshot.profiles[profile_id].allowed_tools  # append-only
        else:
            assert not received
            assert profile.allowed_tools is snapshot.profiles[profile_id].allowed_tools
    again = lineage_overlay(overlaid)
    assert again is overlaid and again.digest == overlaid.digest
    # A profile outside the closed set that lists the base tools gets nothing.
    custom = replace(snapshot.profiles["general"], id="custom_flow")
    synthetic = replace(snapshot, profiles=MappingProxyType({"custom_flow": custom}))
    assert lineage_overlay(synthetic) is synthetic
    assert session_eligible_profiles(synthetic)["browser_e2e_flow"] == frozenset()
    eligible = session_eligible_profiles(overlaid)
    assert eligible["browser_e2e_flow"] == SESSION_ELIGIBLE_PROFILES
    assert eligible["browser_e2e_session_discover"] == SESSION_ELIGIBLE_PROFILES


def test_g2_an_unrestricted_profile_turns_reuse_off_and_the_post_condition_raises():
    snapshot = _snapshot()
    unrestricted = replace(snapshot, profiles=MappingProxyType({
        **snapshot.profiles,
        "general": replace(snapshot.profiles["general"], allowed_tools=None),
    }))
    assert not _enabled(unrestricted)
    names = [*SIBLINGS, "browser_e2e_discover", "browser_e2e_probe", "http_request"]
    with pytest.raises(ValueError, match="unrestricted"):
        assert_session_boundary(lineage_overlay(unrestricted), names)
    assert_session_boundary(unrestricted, ["http_request"])  # nothing registered: no-op
    overlaid = lineage_overlay(snapshot)
    assert_session_boundary(overlaid, names)  # allow pair
    receivers = {
        pid for pid, profile in overlaid.profiles.items()
        if SIBLINGS.intersection(worker_profiles.effective_tools(profile, (), names))
    }
    assert receivers == SESSION_ELIGIBLE_PROFILES
    # A forged grant to a profile outside the closed set is caught at build time.
    forged = replace(overlaid, profiles=MappingProxyType({
        **overlaid.profiles,
        "sqli_proof": replace(overlaid.profiles["sqli_proof"],
                              allowed_tools=(*overlaid.profiles["sqli_proof"].allowed_tools,
                                             "browser_e2e_session_discover")),
    }))
    with pytest.raises(ValueError, match="not eligible"):
        assert_session_boundary(forged, names)


@pytest.mark.parametrize("override", [
    {"context_mode": "legacy"},
    {"effective_proxy": True},
    {"custom_tools": True},
    {"scan_selected": True},
    {"planner_tools": ("http_request",)},
    {"auth_store_present": False},
])
def test_g3_every_gate_turns_reuse_off(override):
    snapshot = _snapshot()
    assert _enabled(snapshot)  # allow pair
    assert not _enabled(snapshot, **override)


def test_g3_a_selection_without_an_eligible_profile_is_off():
    # restrict_snapshot always keeps general; a snapshot without it is built directly.
    full = _snapshot()
    snapshot = replace(full, profiles=MappingProxyType({
        pid: full.profiles[pid] for pid in ("sqli_proof", "xss_proof")
    }))
    assert not _enabled(snapshot)
    assert lineage_overlay(snapshot) is snapshot


# ------------------------------------------------------------------ through the real builder


def _built(tmp_path, *, lineage: bool = True, use_http_proxy: bool = False, metadata=None):
    from base_harness.app import Harness
    from base_harness.config import HarnessConfig, PolicyConfig
    from base_harness.model import ScriptedClient
    from base_harness.types import ObjectiveSpec, RunConstraints

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False,
                      policy=PolicyConfig(allowed_hosts=("bank.test",))),
        model=ScriptedClient([]), use_http_proxy=use_http_proxy,
    )
    constraints = (
        RunConstraints(context_mode=CONTEXT_MODE_INTENT_LINEAGE) if lineage
        else RunConstraints()
    )
    spec = ObjectiveSpec("Assess the bank app", constraints=constraints,
                         metadata=metadata or {})
    engine = harness._build_engine(spec, tmp_path, planner_model=None, revalidator=None,
                                   exporter=None)
    return engine._worker


def test_g2_g3_builder_registers_siblings_only_in_a_direct_lineage_run(tmp_path):
    worker = _built(tmp_path / "lineage")
    names = set(worker._registry.names())
    assert names >= SIBLINGS
    assert worker._browser_sessions is not None
    assert worker._executor._quiet_schema_tools >= SIBLINGS
    for profile_id, profile in worker._snapshot.profiles.items():
        received = SIBLINGS.intersection(
            worker_profiles.effective_tools(profile, (), worker._registry.names()))
        assert bool(received) == (profile_id in SESSION_ELIGIBLE_PROFILES), profile_id

    legacy = _built(tmp_path / "legacy", lineage=False)
    assert not SIBLINGS.intersection(legacy._registry.names())
    # Iter66: only the research tools (web_search, code_sandbox) are quiet without sessions.
    assert legacy._browser_sessions is None
    assert legacy._executor._quiet_schema_tools == RESEARCH_TOOL_NAMES
    assert legacy._snapshot.digest == worker_profiles.load_snapshot().digest

    proxied = _built(tmp_path / "proxy", use_http_proxy=True)
    assert not SIBLINGS.intersection(proxied._registry.names())
    assert proxied._browser_sessions is None
