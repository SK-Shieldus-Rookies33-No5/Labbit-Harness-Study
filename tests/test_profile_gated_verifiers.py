"""report_finding defers to a specialist verifier only when the run can dispatch one.

Contract: a general-only run must not refuse evidence-backed PASS/FAIL for a family whose
deterministic verifier profile is not active, and must not advertise specialist "REVIEW only"
rules in the report_finding description. An unrestricted run (no worker_profiles) keeps every
legacy gate, so frozen full-run fixtures stay byte-identical.

Iter52 Track B: general lists the one-call file-download verifier (file_download_verify_flow).
A run that registers it (the iterative engine always does) gates the file_download family for
every selection that includes general: report_finding defers to that verifier instead of
accepting a self-graded download verdict. A run that does not register it (direct and proxy
runs have no host GET binding) gates nothing for that listing.
"""

from __future__ import annotations

from dataclasses import replace
from types import MappingProxyType, SimpleNamespace

import pytest

import base_harness.app as app_module
import base_harness.worker_profiles as worker_profiles_module
from base_harness.app import Harness
from base_harness.config import HarnessConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.planner import Plan, PlannedTask
from base_harness.scan_selection import scoped_snapshot
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ObjectiveSpec, StopReason, ToolContext
from base_harness.worker_profiles import (
    VerifierRequirements,
    load_snapshot,
    restrict_snapshot,
    verifier_requirements,
)

CONTEXT = ToolContext("run", "call", frozenset({"http1"}), timeout_s=1.5)
CHECKS = {
    "sqli": "sql_injection",
    "bola": "BOLA",
    "xss": "reflected-xss",
    "file_download": "file-download-path-traversal",
}
REVIEW_ONLY = (
    " For BOLA/IDOR, this tool accepts REVIEW only.",
    " For XSS, this tool accepts REVIEW only.",
    " For file download, this tool accepts REVIEW only.",
)
ALL_ON = VerifierRequirements(sqli=True, bola=True, xss=True, file_download=True)
ALL_OFF = VerifierRequirements(sqli=False, bola=False, xss=False, file_download=False)
# What the shipped general profile gates on its own (file_download_verify_flow).
GENERAL = VerifierRequirements(sqli=False, bola=False, xss=False, file_download=True)


def _gates(profile_ids: tuple[str, ...] | None) -> VerifierRequirements:
    snapshot = load_snapshot()
    profiles = None if profile_ids is None else restrict_snapshot(snapshot, profile_ids).profiles
    return verifier_requirements(profiles)


def _report(gates: VerifierRequirements | None):
    tools = default_tools(TransactionStore(), ToolLimits(), verifier_requirements=gates)
    return next(tool for tool in tools if tool.name == "report_finding")


def _args(family: str, verdict: str) -> dict:
    return {
        "check": CHECKS[family],
        "verdict": verdict,
        "title": "t",
        "target": "http://localhost/",
        "rationale": "r",
        "evidence": [{"call_id": "http1", "note": "observed"}],
    }


@pytest.mark.parametrize(
    "profile_ids, expected",
    [
        (None, ALL_ON),
        (("general",), GENERAL),
        (("general", "xss_proof"), VerifierRequirements(False, False, True, True)),
        (("general", "sqli_proof"), VerifierRequirements(True, False, False, True)),
        (("general", "bola_idor"), VerifierRequirements(False, True, False, True)),
        (("general", "file_download_proof"), GENERAL),
        (
            ("general", "sqli_proof", "bola_idor", "xss_proof", "file_download_proof"),
            ALL_ON,
        ),
    ],
)
def test_gates_follow_the_shipped_profile_selection(profile_ids, expected):
    assert _gates(profile_ids) == expected


def test_unrestricted_profile_or_listed_verifier_tool_also_gates():
    snapshot = load_snapshot()
    general = snapshot.profiles["general"]
    custom = general.__class__(
        id="custom", allowed_tools=("http_request", "xss_verify_dom"),
        skill_paths=(), source=general.source,
    )
    assert verifier_requirements({"general": general, "custom": custom}) == (
        VerifierRequirements(False, False, True, True)
    )
    open_general = general.__class__(
        id="general", allowed_tools=None, skill_paths=(), source=general.source
    )
    assert verifier_requirements({"general": open_general}) == ALL_ON


def test_scan_only_selection_gates_only_selected_families():
    scoped = scoped_snapshot(load_snapshot(), ("xss_proof",))
    assert verifier_requirements(scoped.profiles) == VerifierRequirements(
        False, False, True, False
    )


@pytest.mark.parametrize("family", sorted(CHECKS))
@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
def test_general_only_accepts_evidence_backed_verdicts_without_its_verifier(family, verdict):
    output = _report(_gates(("general",))).handler(_args(family, verdict), CONTEXT)
    if family == "file_download":
        # general holds file_download_verify_flow, so the self-graded verdict is refused.
        assert output.is_error and not output.findings
        assert "file_download_verify_flow" in output.content
        return
    assert not output.is_error, output.content
    assert output.findings[0].verdict.value == verdict


def test_general_only_description_omits_specialist_review_rules():
    description = _report(_gates(("general",))).description
    assert " For file download, this tool accepts REVIEW only." in description
    for sentence in REVIEW_ONLY[:2]:
        assert sentence not in description
    assert "BOLA" not in description and "XSS" not in description


@pytest.mark.parametrize("family", sorted(CHECKS))
@pytest.mark.parametrize("verdict", ["PASS", "FAIL", "REVIEW"])
def test_xss_selection_refuses_only_xss_definitive_verdicts(family, verdict):
    report = _report(_gates(("general", "xss_proof")))
    output = report.handler(_args(family, verdict), CONTEXT)
    refused = family in ("xss", "file_download") and verdict != "REVIEW"
    assert output.is_error == refused, output.content
    assert bool(output.findings) == (not refused)
    if refused and family == "xss":
        assert "XSS PASS/FAIL must use a deterministic XSS verifier" in output.content
    assert (" For XSS, this tool accepts REVIEW only." in report.description)
    assert " For BOLA/IDOR, this tool accepts REVIEW only." not in report.description
    assert " For file download, this tool accepts REVIEW only." in report.description


@pytest.mark.parametrize("gates", [None, ALL_ON])
@pytest.mark.parametrize("family", sorted(CHECKS))
@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
def test_unrestricted_run_keeps_every_legacy_refusal(gates, family, verdict):
    report = _report(gates)
    output = report.handler(_args(family, verdict), CONTEXT)
    assert output.is_error and not output.findings
    for sentence in REVIEW_ONLY:
        assert sentence in report.description


def test_unrestricted_description_is_byte_identical_to_legacy():
    from base_harness.tools.builtin import report_finding_tool

    legacy = report_finding_tool(
        TransactionStore(),
        require_sqli_verifier=True,
        require_bola_verifier=True,
        require_xss_verifier=True,
        require_file_download_verifier=True,
    )
    assert _report(None).description == legacy.description
    assert _report(None).parameters == legacy.parameters


VERIFIERS = {
    "sqli": {"sqli_verify", "blind_sqli_verify"},
    "bola": {"bola_verify_case"},
    "xss": {"xss_verify_reflected", "xss_verify_dom", "xss_verify_stored",
            "xss_verify_stored_generic"},
    "file_download": {"file_download_verify", "file_download_verify_flow"},
}
SELECTIONS = [
    (None, ALL_ON),
    (("general",), GENERAL),
    (("general", "xss_proof"), VerifierRequirements(False, False, True, True)),
]
# A direct or proxy run registers no host GET binding, so no file_download_verify_flow: the
# general listing alone gates nothing there (the gate follows the registered tools).
DIRECT_SELECTIONS = [
    (None, ALL_ON),
    (("general",), ALL_OFF),
    (("general", "xss_proof"), VerifierRequirements(False, False, True, False)),
]


def _harness(tmp_path, profile_ids=None, **kwargs) -> Harness:
    return Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path / "logs"),
        model=ScriptedClient([]), worker_profile_ids=profile_ids, **kwargs,
    )


def _capture_run(monkeypatch, harness) -> list[dict]:
    captured: list[dict] = []

    def fake_run(task, **kwargs):
        captured.append(kwargs)
        return SimpleNamespace(result=SimpleNamespace(stop_reason=StopReason.COMPLETED))

    monkeypatch.setattr(harness, "_run", fake_run)
    return captured


def _executed_spec(executor, name):
    """The spec the executor would actually run (through a RestrictedExecutor if present)."""
    inner = getattr(executor, "_executor", executor)
    return inner.catalog.get(name)


def _assert_policy_agrees(catalog, executor, expected: VerifierRequirements) -> None:
    names = set(catalog.names())
    report = catalog.get("report_finding")
    assert report is not None and _executed_spec(executor, "report_finding") is report
    for family, tools in VERIFIERS.items():
        refused = report.handler(_args(family, "FAIL"), CONTEXT).is_error
        assert refused == getattr(expected, family), family
        if tools & names:
            # A model-visible verifier always makes report_finding defer to it.
            assert refused, family


class _StubProxy:
    def __init__(self, *_args, **_kwargs) -> None:
        pass

    def start(self) -> _StubProxy:
        return self

    def close(self) -> None:
        pass


@pytest.mark.parametrize("profile_ids, expected", DIRECT_SELECTIONS)
def test_direct_run_catalog_and_reporting_policy_agree(
    tmp_path, monkeypatch, profile_ids, expected
):
    harness = _harness(tmp_path, profile_ids)
    captured = _capture_run(monkeypatch, harness)
    harness.run("assess", out_dir=tmp_path / "out")
    catalog, executor = captured[0]["catalog"], captured[0]["executor"]
    _assert_policy_agrees(catalog, executor, expected)
    if profile_ids == ("general",):
        assert not set().union(*VERIFIERS.values()) & set(catalog.names())
        assert set(catalog.names()) <= set(load_snapshot().profiles["general"].allowed_tools)
    if profile_ids is None:
        assert catalog is harness._registry  # legacy unrestricted run is untouched


@pytest.mark.parametrize("profile_ids, expected", DIRECT_SELECTIONS)
def test_proxy_run_catalog_and_reporting_policy_agree(tmp_path, monkeypatch, profile_ids, expected):
    monkeypatch.setattr(app_module, "HttpForwardProxy", _StubProxy)
    harness = _harness(tmp_path, profile_ids, use_http_proxy=True)
    captured = _capture_run(monkeypatch, harness)
    harness.run("assess", out_dir=tmp_path / "out")
    catalog, executor = captured[0]["catalog"], captured[0]["executor"]
    _assert_policy_agrees(catalog, executor, expected)
    assert captured[0]["store"] is not harness._store
    if profile_ids == ("general",):
        assert not set().union(*VERIFIERS.values()) & set(catalog.names())


@pytest.mark.parametrize("profile_ids, expected", SELECTIONS)
def test_iterative_engine_uses_the_run_selection(tmp_path, profile_ids, expected):
    engine = _harness(tmp_path, profile_ids)._build_engine(
        ObjectiveSpec("Assess the target"), tmp_path / "run", planner_model=None,
        revalidator=None, exporter=None,
    )
    report = engine._worker._registry.get("report_finding")
    assert report.description == _report(expected).description
    for family in CHECKS:
        assert report.handler(_args(family, "FAIL"), CONTEXT).is_error == getattr(expected, family)


def test_omitted_selection_keeps_every_gate_with_a_reduced_installed_inventory(tmp_path):
    full = load_snapshot()
    reduced = replace(full, profiles=MappingProxyType({"general": full.profiles["general"]}))
    engine = _harness(tmp_path)._build_engine(
        ObjectiveSpec("Assess the target"), tmp_path / "run", planner_model=None,
        revalidator=None, exporter=None, snapshot=reduced,
    )
    report = engine._worker._registry.get("report_finding")
    assert report.description == _report(None).description
    for family in CHECKS:
        assert report.handler(_args(family, "FAIL"), CONTEXT).is_error, family


def test_explicit_scan_selection_still_uses_the_scoped_snapshot(tmp_path):
    engine = _harness(tmp_path)._build_engine(
        ObjectiveSpec("Assess the target", metadata={"scan_profiles": "xss_proof"}),
        tmp_path / "run", planner_model=None, revalidator=None, exporter=None,
    )
    report = engine._worker._registry.get("report_finding")
    refused = {f: report.handler(_args(f, "FAIL"), CONTEXT).is_error for f in CHECKS}
    assert refused == {"bola": False, "file_download": False, "sqli": False, "xss": True}


def _one_shot_plan(tools: tuple[str, ...]) -> Plan:
    return Plan("assess", (PlannedTask("t1", "assess", "assess", tools, 2, 2),))


def test_one_shot_plan_reporting_follows_the_run_snapshot(tmp_path, monkeypatch):
    harness = _harness(tmp_path, ("general",))
    captured = _capture_run(monkeypatch, harness)
    tools = ("http_request", "file_download_verify", "report_finding")
    original = load_snapshot()
    general = original.profiles["general"]
    # A general without any file-download verifier gates nothing.
    stripped = replace(
        original,
        profiles=MappingProxyType({
            **original.profiles,
            "general": replace(general, allowed_tools=tuple(
                name for name in general.allowed_tools
                if name not in VERIFIERS["file_download"]
            )),
        }),
    )
    monkeypatch.setattr(worker_profiles_module, "load_snapshot", lambda **_: stripped)

    harness.run_plan(_one_shot_plan(("http_request", "report_finding")), out_dir=tmp_path / "a")
    before = captured.pop()
    assert "file_download_verify" not in before["catalog"].names()
    _assert_policy_agrees(before["catalog"], before["executor"], ALL_OFF)

    # Profiles refreshed after construction: general now lists the file-download verifier.
    refreshed = replace(
        original,
        profiles=MappingProxyType({
            **original.profiles,
            "general": replace(
                general, allowed_tools=(*general.allowed_tools, "file_download_verify")
            ),
        }),
    )
    monkeypatch.setattr(worker_profiles_module, "load_snapshot", lambda **_: refreshed)
    harness.run_plan(_one_shot_plan(tools), out_dir=tmp_path / "b")
    after = captured.pop()
    assert "file_download_verify" in after["catalog"].names()
    _assert_policy_agrees(after["catalog"], after["executor"], GENERAL)


def _remove_profile(monkeypatch, profile_id: str) -> None:
    """Simulate a selected profile disappearing after Harness construction."""
    original = load_snapshot()
    reduced = replace(
        original,
        profiles=MappingProxyType(
            {pid: p for pid, p in original.profiles.items() if pid != profile_id}
        ),
    )
    monkeypatch.setattr(worker_profiles_module, "load_snapshot", lambda **_: reduced)


@pytest.mark.parametrize("use_proxy", [False, True], ids=["direct", "proxy"])
def test_unavailable_explicit_selection_fails_closed(tmp_path, monkeypatch, use_proxy):
    opened: list[object] = []

    class _RecordingProxy(_StubProxy):
        def __init__(self, *args, **kwargs) -> None:
            opened.append(self)

    monkeypatch.setattr(app_module, "HttpForwardProxy", _RecordingProxy)
    harness = _harness(tmp_path, ("general", "xss_proof"), use_http_proxy=use_proxy)
    captured = _capture_run(monkeypatch, harness)
    harness.run("assess", out_dir=tmp_path / "ok")  # valid at first
    assert len(captured) == 1
    captured.clear()
    opened.clear()

    _remove_profile(monkeypatch, "xss_proof")
    with pytest.raises(ValueError, match="unknown worker profile"):
        harness.run("assess", out_dir=tmp_path / "gone")
    assert captured == []  # no catalog or executor ever reached the worker
    assert opened == []  # and no proxy listener was started for the refused run
