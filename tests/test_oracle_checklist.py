"""Checklist matrix rows decided by host verifier findings (checklist-binding-v2).

Contract owner: report/checklist_matrix.py (`verifier_attributions», `_BINDINGS»). Design 8.3:

  | check                | item | row decision      |
  | sqli                 | I-10 | FAIL only         |
  | open_redirect        | I-22 | FAIL only         |
  | ssti                 | I-50 | FAIL only         |
  | unescaped_reflection | I-44 | none (related)    |

A row is failed only by a FAIL that a tool of HOST_VERIFIER_TOOLS attested in the
`specialist_verifier» tier for a check it may decide, and only when the title pattern names one
item. A PASS of one request never decides the item. If this breaks, a reader sees a checklist
item failed by a claim nobody verified, or passed from a single clean request. The catalog here
uses the four titles of the operator PDF (items I-10, I-22, I-50, I-44) in a short synthetic
catalog, so their ids are I-1..I-4.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import replace
from pathlib import Path

import pytest
from oracle_support import (
    ALL_BUNDLES,
    Target,
    fake_interpreter,
    install_oracle_profile,
    make_runner,
    vulnerable,
)
from test_oracle_wiring import REF, TOOL, _Model

from base_harness.app import Harness
from base_harness.config import Approval, HarnessConfig, PentestOracleSettings, PolicyConfig
from base_harness.report.checklist_matrix import (
    CHECKLIST_BINDING_VERSION,
    checklist_binding,
    checklist_matrix,
    verifier_attributions,
)
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.reporter import _render_revision_json, _render_revision_markdown
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import RunDB, _decode_public_run_result
from base_harness.traffic import ProxyConfig
from base_harness.types import (
    AssurancePolicy,
    ObjectiveSpec,
    RevalidationStatus,
    RunConstraints,
    RunLifecycleStatus,
    ScopeSpec,
    Verdict,
)
from tests.test_checklist_pdf_wiring import (
    SCOPE,
    _published,
    _revision_kwargs,
    catalog,
    decision,
    result_with,
    vuln,
)

TITLES = ("SQL Injection", "리다이렉트 기능을 이용한 피싱 공격", "서버 사이드 템플릿 인젝션",
          "크로스 사이트 스크립팅", "세션 관리")
ITEM = {"sqli": "I-1", "open_redirect": "I-2", "ssti": "I-3", "unescaped_reflection": "I-4"}
ORACLE = "pentest_oracle"
SQLMAP = "sqlmap_sqli_scan"
REVIEW = ("REVIEW", "unassessed")


def attested(vid, check, verdict=Verdict.FAIL, *, tool=ORACLE, tier=None, **changes):
    # A REVIEW is published unassessed; PASS and FAIL of a host verifier in its own tier.
    tier = tier or ("unassessed" if verdict is Verdict.REVIEW else "specialist_verifier")
    record = vuln(vid, check, verdict, tier, **changes)
    return replace(record, assessment=replace(record.assessment, producer_tool=tool))


def bound(*records, titles=TITLES):
    base = result_with(*records, binding=checklist_binding(catalog(titles)))
    # A result that carries assessments also carries the policy they were made under.
    return replace(
        base, assurance_policy=AssurancePolicy(),
        state=replace(base.state, findings=tuple(record.finding for record in records)),
    )


def by_item(matrix) -> dict[str, dict]:
    return {row["item_id"]: row for row in matrix["rows"]}


def test_binding_version_is_the_public_v2_string() -> None:
    assert CHECKLIST_BINDING_VERSION == "checklist-binding-v2"
    assert checklist_matrix(bound())["binding_version"] == "checklist-binding-v2"
    assert [item.item_id for item in catalog(TITLES).items] == [
        "I-1", "I-2", "I-3", "I-4", "I-5"]


@pytest.mark.parametrize(("check", "tool"), [
    ("sqli", ORACLE), ("open_redirect", ORACLE), ("ssti", ORACLE), ("sqli", SQLMAP),
])
def test_host_verifier_fail_fails_its_one_item_in_json_and_markdown(check, tool) -> None:
    result = bound(attested("v1", check, tool=tool))
    item = ITEM[check]
    assert verifier_attributions(result, catalog(TITLES)) == {"v1": (item,)}
    matrix = checklist_matrix(result)
    rows = by_item(matrix)
    assert decision(rows[item]) == ("FAIL", "specialist_verifier")
    assert rows[item]["reason_code"] == "CHECKLIST_ITEM_FAILED"
    assert rows[item]["supporting_evidence"] == [{
        "finding_id": "v1", "check": check, "verdict": "FAIL",
        "assurance_tier": "specialist_verifier", "scope_summary": SCOPE,
        "evidence_refs": ["snap-1"], "attribution": "host_item",
    }]
    # No other row moves, and the finding is not listed a second time as a family hint.
    assert {decision(row) for key, row in rows.items() if key != item} == {REVIEW}
    assert all(not row["supporting_evidence"] for key, row in rows.items() if key != item)
    assert matrix["summary"] == {"PASS": 0, "FAIL": 1, "REVIEW": 4, "NOT_APPLICABLE": 0}
    assert matrix["unattributed_finding_count"] == 0

    # The export, the detailed revision and a result decoded from the public export agree.
    export = json.loads(render_report_json(result))
    revision = json.loads(_render_revision_json(**_revision_kwargs(result)))
    restored = _decode_public_run_result(json.loads(json.dumps(export)), "run", "archive")
    assert export["checklist_matrix"] == revision["checklist_matrix"] == matrix
    assert checklist_matrix(restored) == matrix
    title = TITLES[int(item[2:]) - 1]
    line = (f"| {item} | I | {title} | FAIL | specialist_verifier | "
            f"`v1` {check} · FAIL · specialist_verifier · {SCOPE} |")
    for text in (render_report_markdown(result), render_report_markdown(restored),
                 _render_revision_markdown(**_revision_kwargs(result))):
        assert line in text
        assert "PASS 0 / FAIL 1 / REVIEW 4 / NOT_APPLICABLE 0" in text
        assert "요청 하나의 PASS는 항목의 PASS가 아니다" in text


@pytest.mark.parametrize("verdict", [Verdict.FAIL, Verdict.PASS, Verdict.REVIEW])
def test_reflection_is_related_evidence_of_the_xss_item_and_never_decides_it(verdict) -> None:
    result = bound(attested("v1", "unescaped_reflection", verdict))
    assert verifier_attributions(result, catalog(TITLES)) == {}
    matrix = checklist_matrix(result)
    rows = by_item(matrix)
    assert {decision(row) for row in rows.values()} == {REVIEW}
    (shown,) = rows["I-4"]["supporting_evidence"]
    assert (shown["check"], shown["verdict"], shown["attribution"]) == (
        "unescaped_reflection", verdict.value, "check_family")
    assert matrix["unattributed_finding_count"] == 0
    assert (f"| I-4 | I | 크로스 사이트 스크립팅 | REVIEW | unassessed | `v1` "
            f"unescaped_reflection · {verdict.value} · {shown['assurance_tier']}") in (
        render_report_markdown(result))


@pytest.mark.parametrize("check", ["sqli", "open_redirect", "ssti"])
@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.REVIEW])
def test_scoped_pass_and_review_stay_related_evidence(check, verdict) -> None:
    result = bound(attested("v1", check, verdict))
    assert verifier_attributions(result, catalog(TITLES)) == {}
    matrix = checklist_matrix(result)
    rows = by_item(matrix)
    assert {decision(row) for row in rows.values()} == {REVIEW}
    assert matrix["summary"] == {"PASS": 0, "FAIL": 0, "REVIEW": 5, "NOT_APPLICABLE": 0}
    (shown,) = rows[ITEM[check]]["supporting_evidence"]
    assert (shown["verdict"], shown["attribution"]) == (verdict.value, "check_family")
    # Paired: the same record as a FAIL does decide the row.
    failed = bound(attested("v1", check))
    assert decision(by_item(checklist_matrix(failed))[ITEM[check]])[0] == "FAIL"


@pytest.mark.parametrize("record", [
    # Not a host verifier tool (a worker-called verifier keeps the path it had).
    attested("v1", "sqli", tool="sqli_verify"),
    attested("v1", "open_redirect", tool=""),
    # A host tool, but not in the verifier tier.
    attested("v1", "ssti", tier="llm_assessed"),
    attested("v1", "ssti", tier="host_contract"),
    # A host tool deciding a check outside its binding.
    attested("v1", "open_redirect", tool=SQLMAP),
    # No stored snapshot, or disputed after the fact.
    attested("v1", "open_redirect", snapshots=()),
    attested("v1", "sqli", revalidation_status=RevalidationStatus.REFUTED),
    attested("v1", "ssti", revalidation_status=RevalidationStatus.INCONCLUSIVE),
])
def test_a_fail_missing_any_condition_decides_no_item(record) -> None:
    matrix = checklist_matrix(bound(record))
    rows = by_item(matrix)
    assert {decision(row) for row in rows.values()} == {REVIEW}
    assert matrix["summary"]["FAIL"] == 0
    # It is still visible under its family's row, with its own verdict.
    (shown,) = rows[ITEM[record.finding.check]]["supporting_evidence"]
    assert (shown["verdict"], shown["attribution"]) == ("FAIL", "check_family")
    # Paired: the fully attested record of the same check is attributed.
    assert verifier_attributions(bound(attested("v1", record.finding.check)),
                                 catalog(TITLES)) == {"v1": (ITEM[record.finding.check],)}


def test_legacy_record_and_unlisted_check_are_not_attributed() -> None:
    legacy = vuln("old", "open_redirect", Verdict.FAIL)  # written before assurance tiers
    other = attested("v2", "xss")  # not a check any host verifier decides
    result = bound(legacy, other)
    assert verifier_attributions(result, catalog(TITLES)) == {}
    assert {decision(row) for row in checklist_matrix(result)["rows"]} == {REVIEW}


@pytest.mark.parametrize(("check", "titles"), [
    ("open_redirect", ("리다이렉트 기능을 이용한 피싱 공격", "리다이렉트 검증", "세션 관리")),
    ("ssti", ("서버 사이드 템플릿 인젝션", "클라이언트 템플릿 인젝션", "세션 관리")),
    ("sqli", ("SQL Injection", "Blind SQL Injection", "세션 관리")),
    ("ssti", ("SQL Injection", "세션 관리")),  # no item of that family at all
])
def test_a_title_that_does_not_name_exactly_one_item_attributes_nothing(check, titles) -> None:
    result = bound(attested("v1", check), titles=titles)
    assert verifier_attributions(result, catalog(titles)) == {}
    matrix = checklist_matrix(result)
    assert {decision(row) for row in matrix["rows"]} == {REVIEW}
    assert all(not row["supporting_evidence"] for row in matrix["rows"])
    assert matrix["unattributed_finding_count"] == 1


def test_title_patterns_follow_the_normalized_title() -> None:
    # Full-width letters and spacing differences normalize to the same title (NFKC, no spaces).
    titles = (
        "ＳＱＬ  Injection", "리다이렉트기능을 이용한 피싱공격",
        "서버사이드 템플릿 인젝션(SSTI)", "세션 관리",
    )
    result = bound(attested("a", "sqli"), attested("b", "open_redirect"), attested("c", "ssti"),
                   titles=titles)
    assert verifier_attributions(result, catalog(titles)) == {
        "a": ("I-1",), "b": ("I-2",), "c": ("I-3",)}
    # "리다이렉트" must open the title: a control that only mentions it is not that item.
    elsewhere = ("SQL Injection", "로그인 후 리다이렉트 처리", "세션 관리")
    assert verifier_attributions(bound(attested("b", "open_redirect"), titles=elsewhere),
                                 catalog(elsewhere)) == {}


def test_fails_and_a_pass_of_one_item_fail_it_once_and_explicit_input_wins() -> None:
    result = bound(attested("v1", "sqli"), attested("v2", "sqli", tool=SQLMAP),
                   attested("v3", "sqli", Verdict.PASS))
    rows = by_item(checklist_matrix(result))
    assert decision(rows["I-1"]) == ("FAIL", "specialist_verifier")
    assert [(item["finding_id"], item["attribution"])
            for item in rows["I-1"]["supporting_evidence"]] == [
        ("v1", "host_item"), ("v2", "host_item"), ("v3", "check_family")]
    # A caller that passes its own attributions replaces the host's.
    explicit = by_item(checklist_matrix(result, {}))
    assert decision(explicit["I-1"]) == REVIEW
    moved = by_item(checklist_matrix(result, {"v1": ("I-5",)}))
    assert decision(moved["I-5"])[0] == "FAIL" and decision(moved["I-1"]) == REVIEW


def test_an_oracle_fail_of_a_real_run_fails_its_item_in_the_published_archive(
    tmp_path: Path, monkeypatch
) -> None:
    """Harness -> oracle worker -> finalization -> published report, read from a detached copy
    of the closed run.sqlite3. Expected rows come from the design table, not from the code."""
    install_oracle_profile(tmp_path, monkeypatch)
    python = fake_interpreter(tmp_path, make_runner(tmp_path, None))
    with Target(vulnerable) as target:
        authority = f"127.0.0.1:{target.port}"
        config = HarnessConfig(
            capture_model_exchanges=False, log_dir=tmp_path / "runs",
            policy=PolicyConfig(allowed_hosts=(authority,), approvals=(
                Approval(REF, TOOL, "GET", f"{target.url}/*", max_calls=1),)),
        )
        with Harness(
            config, model=_Model(target.url, "open_redirect"), use_http_proxy=True,
            proxy_config=ProxyConfig(max_concurrent_clients=4),
            private_oracle=PentestOracleSettings(
                python=str(python), ptai_version="1.6.2", bundles=ALL_BUNDLES, timeout_s=30.0),
            llm_admission="review_only", checklist_catalog=catalog(TITLES),
        ) as harness:
            result = harness.run_iterative(ObjectiveSpec(
                "Verify the search input", scope=ScopeSpec(target_urls=(f"{target.url}/",)),
                constraints=RunConstraints(max_rounds=3),
            ))
    assert result.status is RunLifecycleStatus.COMPLETED
    (row,) = result.vulnerabilities
    assert (row.finding.check, row.finding.verdict, row.assessment.producer_tool) == (
        "open_redirect", Verdict.FAIL, TOOL)

    run_dir = Path(result.reports["traffic_db"]).parent
    copy = tmp_path / "elsewhere" / RUN_DB_NAME
    copy.parent.mkdir()
    shutil.copy2(run_dir / RUN_DB_NAME, copy)
    report, markdown = _published(copy)
    matrix = report["checklist_matrix"]
    assert matrix["binding_version"] == "checklist-binding-v2"
    assert [(r["item_id"], r["title"], r["verdict"], r["assurance_tier"], r["reason_code"])
            for r in matrix["rows"]] == [
        ("I-1", TITLES[0], "REVIEW", "unassessed", "CHECKLIST_UNASSESSED"),
        ("I-2", TITLES[1], "FAIL", "specialist_verifier", "CHECKLIST_ITEM_FAILED"),
        ("I-3", TITLES[2], "REVIEW", "unassessed", "CHECKLIST_UNASSESSED"),
        ("I-4", TITLES[3], "REVIEW", "unassessed", "CHECKLIST_UNASSESSED"),
        ("I-5", TITLES[4], "REVIEW", "unassessed", "CHECKLIST_UNASSESSED"),
    ]
    (shown,) = matrix["rows"][1]["supporting_evidence"]
    assert (shown["finding_id"], shown["check"], shown["verdict"], shown["attribution"]) == (
        row.vulnerability_id, "open_redirect", "FAIL", "host_item")
    # The four stored snapshots (baseline replay and three attack captures) back the row.
    assert shown["evidence_refs"] == list(row.snapshot_ids) and len(row.snapshot_ids) == 4
    assert f"| I-2 | I | {TITLES[1]} | FAIL | specialist_verifier | " in markdown
    assert "PASS 0 / FAIL 1 / REVIEW 4 / NOT_APPLICABLE 0" in markdown
    # The stored bytes are the report of the result, and the restored result re-derives them.
    archive = RunDB(copy)
    assert archive.report(archive.run_id(), "json", 0) == render_report_json(result).encode()
    restored = archive.result(result.run_id)
    assert checklist_matrix(restored) == matrix
    # The matrix has no settlement authority.
    assert "checklist" not in json.dumps(report.get("settlement", {}))
