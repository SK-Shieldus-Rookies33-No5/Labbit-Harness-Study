import { finalOutcomeLabel } from "./run-view.mjs";

export function reportError({ status, code }) {
  switch (code) {
    case "not_found":
      return "보고서 조회 경로를 찾을 수 없습니다.";
    case "run_not_found":
      return "해당 실행의 보고서 기록을 찾을 수 없습니다.";
    case "revision_not_found":
      return "선택한 리비전의 보고서를 찾을 수 없습니다.";
    case "run_not_finished":
      return "아직 보고서가 게시되지 않았습니다.";
    case "revision_file_missing":
      return "등록된 리비전 파일이 없습니다.";
    case "revision_unavailable":
      return "이 조회 환경에서는 파일 기반 보고서 기록을 열 수 없습니다.";
    case "original_reference_unverifiable":
      return "원본 보존 영수증을 검증할 수 없습니다. 신뢰 공개키를 확인하세요.";
    case "invalid_export":
    case "revision_identity_mismatch":
    case "revision_schema_unsupported":
    case "revision_unreadable":
      return "공개 보고서를 검증할 수 없습니다.";
  }
  switch (status) {
    case 0:
      return "조회 서버의 보고서 응답을 받을 수 없습니다.";
    case 400:
      return "보고서 요청을 검증할 수 없거나 조회 한도를 초과했습니다.";
    case 403:
      return "보고서 기록에 접근할 수 없습니다.";
    case 410:
      return "등록된 리비전 파일이 없습니다.";
    case 413:
      return "보고서 조회 한도를 초과했습니다.";
    case 422:
      return "공개 보고서를 검증할 수 없습니다.";
    case 501:
      return "조회 서버에 보고서 읽기 기능이 구성되지 않았습니다.";
    case 502:
      return "조회 서버의 보고서 응답을 받을 수 없습니다.";
    case 503:
      return "보고서 저장소를 지금 읽을 수 없습니다. 잠시 후 다시 시도하세요.";
    default:
      return "보고서 조회 중 오류가 발생했습니다.";
  }
}

export async function readReportResource(path, kind, signal, filename) {
  let response;
  try {
    response = await fetch(path, { signal, credentials: "omit" });
  } catch {
    return { status: 0 };
  }
  if (response.status !== 200) {
    const body = await response.json().catch(() => null);
    return { status: response.status, code: body?.error?.code };
  }
  const expected = kind === "markdown" ? "text/markdown" : "application/json";
  const type = response.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
  if (
    type !== expected ||
    (filename !== undefined && response.headers.get("content-disposition") !== `attachment; filename="${filename}"`)
  ) {
    return { status: 422, code: "invalid_export" };
  }
  try {
    const data = kind === "markdown" ? await response.text() : await response.json();
    return { status: 200, data };
  } catch {
    return { status: 422, code: "invalid_export" };
  }
}

export function revisionNumbers(history, runId) {
  if (history?.run_id !== runId || !Array.isArray(history.revisions)) return null;
  if (history.latest_only === true && history.revisions.length > 1) return null;
  const numbers = new Set();
  for (const entry of history.revisions) {
    const number = entry?.revision;
    if (
      entry?.run_id !== runId ||
      entry.registered !== true ||
      !Number.isInteger(number) ||
      number < 0 ||
      number > 9999 ||
      numbers.has(number)
    ) {
      return null;
    }
    numbers.add(number);
  }
  return [...numbers].sort((a, b) => b - a);
}

export function publishedConclusion(report, runId, revision) {
  if (report?.run_id !== runId) return null;
  const settlement = report.settlement;
  if (
    settlement?.run !== runId ||
    !settlement.id ||
    typeof settlement.id !== "string" ||
    typeof settlement.stop_reason !== "string" ||
    !["complete", "incomplete"].includes(settlement.assessment)
  ) {
    return null;
  }
  const approval = report.schema_version === "base-harness-approval-workflow-rev-1";
  const sharedFields = ["status", "stop_reason", "objective_outcome"];
  if (sharedFields.some((key) => (!approval || Object.hasOwn(report, key)) && report[key] !== settlement[key])) {
    return null;
  }
  const achieved = settlement.objective_outcome === "achieved";
  if (approval) {
    if (
      !Number.isInteger(report.revision) ||
      report.revision < 0 ||
      report.revision > 9999 ||
      report.revision !== revision ||
      settlement.version !== "approval-workflow-v1" ||
      settlement.assessment !== (achieved ? "complete" : "incomplete") ||
      (achieved && settlement.stop_reason !== "planner_completed") ||
      (revision > 0 &&
        (settlement.objective_outcome !== "incomplete" || settlement.stop_reason !== "planner_completed"))
    ) {
      return null;
    }
  } else {
    const number = Object.hasOwn(report, "revision") ? report.revision : 0;
    const exportSchema = report.schema_version === "base-harness-export-1";
    const expectedSchema =
      revision === 0 || (exportSchema && typeof settlement.parent === "string" && settlement.parent.length > 0)
        ? "base-harness-export-1"
        : "base-harness-report-rev-1";
    if (
      number !== revision ||
      report.schema_version !== expectedSchema ||
      (achieved && (settlement.assessment !== "complete" || settlement.stop_reason === "planner_round_budget"))
    ) {
      return null;
    }
  }
  const label = finalOutcomeLabel(settlement.status, settlement.objective_outcome);
  return label ? { label, settlement } : null;
}

export function legacySummary(view, runId, revision) {
  if (view?.run_id !== runId || view.revision !== revision || !view.conclusion || !Array.isArray(view.items))
    return null;
  return {
    note: typeof view.note === "string" && view.note !== "legacy_unknown" ? view.note : null,
    items: view.items
      .filter((item) => typeof item?.vulnerability_id === "string")
      .map((item) => ({
        id: item.vulnerability_id,
        evidence: typeof item.evidence_state === "string" ? item.evidence_state : "legacy_unknown",
      })),
  };
}
