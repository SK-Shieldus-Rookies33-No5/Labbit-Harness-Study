"""report_finding defers to a specialist verifier only when the run can dispatch one.

Contract: a general-only run must not refuse evidence-backed PASS/FAIL for a family whose
deterministic verifier profile is not active, and must not advertise specialist "REVIEW only"
rules in the report_finding description. An unrestricted run (no worker_profiles) keeps every
legacy gate, so frozen full-run fixtures stay byte-identical.
"""

from __future__ import annotations

import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.scan_selection import scoped_snapshot
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ObjectiveSpec, ToolContext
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
        (("general",), ALL_OFF),
        (("general", "xss_proof"), VerifierRequirements(False, False, True, False)),
        (("general", "sqli_proof"), VerifierRequirements(True, False, False, False)),
        (("general", "bola_idor"), VerifierRequirements(False, True, False, False)),
        (
            ("general", "file_download_proof"),
            VerifierRequirements(False, False, False, True),
        ),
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
        VerifierRequirements(False, False, True, False)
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
def test_general_only_accepts_evidence_backed_verdicts(family, verdict):
    output = _report(_gates(("general",))).handler(_args(family, verdict), CONTEXT)
    assert not output.is_error, output.content
    assert output.findings[0].verdict.value == verdict


def test_general_only_description_omits_specialist_review_rules():
    description = _report(_gates(("general",))).description
    for sentence in REVIEW_ONLY:
        assert sentence not in description
    assert "BOLA" not in description and "XSS" not in description


@pytest.mark.parametrize("family", sorted(CHECKS))
@pytest.mark.parametrize("verdict", ["PASS", "FAIL", "REVIEW"])
def test_xss_selection_refuses_only_xss_definitive_verdicts(family, verdict):
    report = _report(_gates(("general", "xss_proof")))
    output = report.handler(_args(family, verdict), CONTEXT)
    refused = family == "xss" and verdict != "REVIEW"
    assert output.is_error == refused, output.content
    assert bool(output.findings) == (not refused)
    if refused:
        assert "XSS PASS/FAIL must use a deterministic XSS verifier" in output.content
    assert (" For XSS, this tool accepts REVIEW only." in report.description)
    assert " For BOLA/IDOR, this tool accepts REVIEW only." not in report.description
    assert " For file download, this tool accepts REVIEW only." not in report.description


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


def _harness_report(tmp_path, profile_ids):
    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path / "logs"),
        model=ScriptedClient([]), worker_profile_ids=profile_ids,
    )
    return harness


@pytest.mark.parametrize(
    "profile_ids, expected",
    [(None, ALL_ON), (("general",), ALL_OFF), (("general", "xss_proof"),
     VerifierRequirements(False, False, True, False))],
)
def test_harness_registries_use_the_run_selection(tmp_path, profile_ids, expected):
    harness = _harness_report(tmp_path, profile_ids)
    one_shot = harness._registry.get("report_finding")
    engine = harness._build_engine(
        ObjectiveSpec("Assess the target"), tmp_path / "run", planner_model=None,
        revalidator=None, exporter=None,
    )
    planned = engine._worker._registry.get("report_finding")
    for spec in (one_shot, planned):
        assert spec.description == _report(expected).description
        for family in CHECKS:
            output = spec.handler(_args(family, "FAIL"), CONTEXT)
            assert output.is_error == getattr(expected, family), (family, output.content)
