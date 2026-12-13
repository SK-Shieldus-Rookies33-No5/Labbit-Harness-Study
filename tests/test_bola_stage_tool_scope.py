"""BOLA stage-only tools reach only the intent their stage was stamped onto (Iter57a).

Live runs 35442604 (R17) and ac1ed2ac (R7): ordinary bola_idor workers that had already seen a
cross-account HTTP 200 on GET /api/inquiries/{id} spent their calls on bola_seed_inquiry_list,
bola_seed_account_list or bola_pin_account_list, which returned `stage_not_open` /
`candidate_not_selected`. The planner never selects tools (`tools: []`), so the profile-derived
set offered every pin/seed tool, even though each one succeeds only inside the stage the
planner harness opened and stamped (`_DISCOVERY_STAGE_TOOLS`, `_LIST_COLLECTION_TOOLS`).

Protected here: a profile-derived tool set omits the stage-only tools and keeps
bola_verify_case (a read case needs no seed receipt); a stamped stage set still carries its
pin/seed tool. The pin/seed host checks themselves (approval, stage, candidate, dual-principal)
are unchanged and covered by their own suites.
"""

from __future__ import annotations

from dataclasses import replace

from base_harness import worker_profiles
from base_harness.planner.planning import (
    _DISCOVERY_STAGE_TOOLS,
    _LIST_COLLECTION_TOOLS,
    _READ_CASE_TOOLS,
)
from base_harness.worker_profiles import STAGE_STAMPED_TOOLS, effective_tools

_STAGE_SHARED = {"http_request", "auth_context_handoff"}


def _bola_profile():
    return worker_profiles.load_snapshot().profiles["bola_idor"]


def _registry_names() -> tuple[str, ...]:
    allowed = _bola_profile().allowed_tools
    assert allowed is not None
    return tuple(allowed)


def test_stage_only_set_is_exactly_the_stamped_pin_and_seed_tools():
    stamped = {
        name for tools in (*_DISCOVERY_STAGE_TOOLS.values(), _LIST_COLLECTION_TOOLS)
        for name in tools
    } - _STAGE_SHARED
    assert stamped == STAGE_STAMPED_TOOLS
    assert not STAGE_STAMPED_TOOLS & set(_READ_CASE_TOOLS)


def test_profile_derived_bola_worker_gets_the_verifier_but_no_stage_only_tool():
    tools = effective_tools(_bola_profile(), (), _registry_names())

    assert not STAGE_STAMPED_TOOLS & set(tools)
    assert {"http_request", "auth_context_handoff", "bola_verify_case"} <= set(tools)
    # Everything else the profile grants is still there, in profile order.
    assert tools == tuple(
        name for name in _registry_names() if name not in STAGE_STAMPED_TOOLS
    )


def test_unrestricted_profile_derivation_also_omits_stage_only_tools():
    unrestricted = replace(_bola_profile(), allowed_tools=None)
    tools = effective_tools(unrestricted, (), _registry_names())
    assert not STAGE_STAMPED_TOOLS & set(tools)
    assert "bola_verify_case" in tools


def test_stamped_stage_sets_still_deliver_their_pin_or_seed_tool():
    names = _registry_names()
    profile = _bola_profile()
    for phase, stamped in _DISCOVERY_STAGE_TOOLS.items():
        assert effective_tools(profile, stamped, names) == stamped, phase
    assert effective_tools(profile, _LIST_COLLECTION_TOOLS, names) == _LIST_COLLECTION_TOOLS
    assert effective_tools(profile, _READ_CASE_TOOLS, names) == _READ_CASE_TOOLS
