import { isRunId } from "./run-routes.mjs";

const lifecycleLabels = new Map([
  ["queued", "대기 중"],
  ["running", "진행 중"],
  ["pause_requested", "일시정지 요청됨"],
  ["paused", "일시정지"],
  ["cancel_requested", "취소 요청됨"],
  ["completed", "정상 종료"],
  ["cancelled", "취소됨"],
  ["failed", "실패"],
  // A CLI run whose process ended without settling (the jobs server infers it; no engine emits it).
  ["interrupted", "중단됨"],
]);

const terminal = new Set(["completed", "cancelled", "failed", "interrupted"]);
const outcomeLabels = new Map([
  ["achieved", "목표 달성"],
  ["incomplete", "목표 미달"],
  ["failed", "실패"],
  ["cancelled", "취소됨"],
  ["interrupted", "중단됨"],
]);

export async function getRunJSON(path, signal) {
  const response = await fetch(path, { signal, credentials: "omit" });
  if (response.status !== 200) return { status: response.status };
  return { status: 200, data: await response.json() };
}

export function isRunSnapshot(run) {
  return (
    isRunId(run?.run_id) &&
    typeof run.objective?.objective === "string" &&
    typeof run.status === "string" &&
    typeof run.is_terminal === "boolean"
  );
}

export function lifecycleLabel(status) {
  return lifecycleLabels.get(status) ?? "알 수 없는 상태";
}

export function currentOutcomeLabel(run) {
  if (run.is_terminal !== true || !terminal.has(run.status)) return null;
  return finalOutcomeLabel(run.status, run.objective_outcome) ?? "판정 확인 불가";
}

export function finalOutcomeLabel(status, outcome) {
  if (!terminal.has(status)) return null;
  if (status === "completed" ? !["achieved", "incomplete"].includes(outcome) : outcome !== status) {
    return null;
  }
  return outcomeLabels.get(outcome);
}
