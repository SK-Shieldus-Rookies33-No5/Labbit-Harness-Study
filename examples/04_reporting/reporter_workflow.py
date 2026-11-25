"""예제 4 — 보고 워크플로: 이미 끝난 실행(run 폴더)에서 검색 → 바인딩 → 리비전 → 내보내기.

입력은 3번 예제(또는 다른 실행)가 만든 `<run-dir>/run.sqlite3`다.
이 스크립트는 원본 DB를 **읽기만** 하고, 리비전과
내보내기는 `--out-dir`(기본 `<run-dir>/reporting-example`)에 쓴다.

흐름: 취약점별 `TrafficReporter.search_traffic` → `verify_and_bind`(자동 탐색 + 선택적 명시 바인딩)
→ 리비전 이력 → `DefaultRunExporter` 로 Markdown/JSON/CSV/증거 ZIP.
바인딩이 거부되거나 증거가 없는 취약점도 있는 그대로 출력한다.

실행:  uv run python examples/04_reporting/reporter_workflow.py \
           --run-dir runs/examples/planner_rounds/<run_id> \
           [--bind VULN_ID TX_ID FIELD QUOTE]   # FIELD/QUOTE 는 "" 가능, 반복 가능
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from base_harness.report.exporter import DefaultRunExporter
from base_harness.report.reporter import EvidenceBindingSpec, TrafficReporter
from base_harness.traffic import TrafficStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EvidenceRef,
    EvidenceSnapshot,
    ExplorationState,
    ExportFormat,
    Finding,
    ObjectiveSpec,
    RevalidationStatus,
    RunLifecycleStatus,
    ScopeSpec,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument(
        "--run-dir",
        type=Path,
        required=True,
        help="끝난 실행 폴더 (run.sqlite3 포함)",
    )
    p.add_argument(
        "--out-dir", type=Path, help="리비전·내보내기 폴더 (기본: <run-dir>/reporting-example)"
    )
    p.add_argument(
        "--bind",
        nargs=4,
        action="append",
        default=[],
        metavar=("VULN_ID", "TX_ID", "FIELD", "QUOTE"),
        help="명시적 증거 바인딩. 인용이 저장된 응답과 다르면 거부된다",
    )
    p.add_argument("--note", default="reporting example", help="리비전 메모")
    args = p.parse_args(argv)
    for name in ("run.sqlite3",):
        if not (args.run_dir / name).is_file():
            p.error(f"{args.run_dir / name} not found (expected a finished run folder)")
    return args


def load_result(run_dir: Path) -> EngineRunResult:
    """현재 또는 기존 JSON 보고서에서 범위·취약점·스냅샷만 복원한다."""
    from base_harness.run_db import NAME, RunDB
    report_path = run_dir / NAME
    archive = RunDB(report_path)
    doc: dict[str, Any] = json.loads(archive.report(archive.run_id(),"json"))
    scope = doc["objective"]["scope"]
    objective = ObjectiveSpec(
        doc["objective"]["objective"],
        scope=ScopeSpec(
            allowed_hosts=tuple(scope["allowed_hosts"]), target_urls=tuple(scope["target_urls"])
        ),
    )
    vulns = []
    for v in doc["vulnerabilities"]:
        f = v["finding"]
        finding = Finding(
            check=f["check"],
            verdict=Verdict(f["verdict"]),
            title=f["title"],
            target=f["target"],
            rationale=f["rationale"],
            evidence=tuple(EvidenceRef(**e) for e in f["evidence"]),
            remediation=f.get("remediation", ""),
            reason_code=f.get("reason_code", ""),
            missing_evidence=tuple(f.get("missing_evidence", ())),
            limitations=tuple(f.get("limitations", ())),
            next_checks=tuple(f.get("next_checks", ())),
        )
        vulns.append(
            VulnerabilityRecord(
                v["vulnerability_id"],
                v["run_id"],
                v["intent_id"],
                v["worker_run_id"],
                finding,
                VulnerabilityStatus(v["status"]),
                RevalidationStatus(v["revalidation_status"]),
                tuple(v["snapshot_ids"]),
            )
        )
    return EngineRunResult(
        run_id=doc["run_id"],
        objective=objective,
        status=RunLifecycleStatus(doc["status"]),
        stop_reason=EngineStopReason(doc["stop_reason"]),
        state=ExplorationState(run_id=doc["run_id"]),
        settlement=doc.get("settlement"),
        vulnerabilities=tuple(vulns),
        # quote_span is revision metadata, not part of the captured snapshot.
        evidence_snapshots=tuple(
            EvidenceSnapshot(**{k: v for k, v in s.items() if k != "quote_span"})
            for s in doc["evidence_snapshots"]
        ),
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    out_dir = args.out_dir or args.run_dir / "reporting-example"
    result = load_result(args.run_dir)
    print(
        f"run {result.run_id}: {len(result.vulnerabilities)} vulnerabilities, "
        f"{len(result.evidence_snapshots)} snapshots"
    )
    bindings: dict[str, list[EvidenceBindingSpec]] = {}
    for vuln_id, tx_id, field, quote in args.bind:
        bindings.setdefault(vuln_id, []).append(
            EvidenceBindingSpec(tx_id, field=field, quote=quote)
        )

    from base_harness.run_db import NAME, RunDB
    out_dir.mkdir(parents=True, exist_ok=True)
    archive = RunDB(out_dir / NAME)
    RunDB(args.run_dir / NAME).backup(archive.path)
    archive.initialize(result.run_id)
    with TrafficStore(archive.path, read_only=True) as store:
        reporter = TrafficReporter(store)
        print("-- 취약점별 트래픽 검색 (intent · worker · target 범위)")
        for v in result.vulnerabilities:
            hits = reporter.search_traffic(
                run_id=result.run_id,
                intent_id=v.intent_id or None,
                worker_run_id=v.worker_run_id or None,
                target=v.finding.target or None,
            )
            print(
                f"  {v.vulnerability_id} {v.finding.check}: {len(hits)} entries "
                f"{[h.transaction_id for h in hits]} sources={sorted({h.source for h in hits})}"
            )
        print("-- 증거 바인딩 + 리비전")
        revision = reporter.verify_and_bind(
            result,
            bindings_by_vulnerability=bindings or None,
            auto_discover=True,
            out_dir=out_dir,
            note=args.note,
        )
    for o in revision.vulnerability_outcomes:
        print(
            f"  {o.vulnerability_id}: {o.status.value} found={o.discovered_count} "
            f"accepted={o.accepted_count} rejected={o.rejected_count} "
            f"reasons={list(o.reason_codes)}"
        )
    for b in revision.binding_outcomes:
        print(
            f"  binding {b.vulnerability_id}/{b.transaction_id}: "
            f"accepted={b.accepted} {b.reason_code}"
        )
    for issue in revision.issues:
        print(f"  issue: {issue}")
    print(f"-- 리비전 이력: {[(r.revision, r.note) for r in revision.history.revisions]}")

    print("-- 내보내기")
    exporter = DefaultRunExporter()
    for fmt in (
        ExportFormat.MARKDOWN,
        ExportFormat.JSON,
        ExportFormat.CSV,
        ExportFormat.EVIDENCE_ZIP,
    ):
        print(f"  {fmt.value}: {exporter.export(revision.result, fmt, out_dir).path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
