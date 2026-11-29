import { classifyRunStatus, dashboardSources } from "./dashboard-read-model";
import { isHarnessJobSummary, isHarnessRunSnapshot, isSafeId } from "./harness-jobs";

export type OverviewRun = {
  id: string;
  job: string;
  status: Exclude<ReturnType<typeof classifyRunStatus>, "unclassified">;
  time: number | null;
};

function list(payload: unknown, source: "runs" | "jobs") {
  if (!payload || typeof payload !== "object") return null;
  const body = payload as Record<string, unknown>;
  const rows = body[source];
  if (!Array.isArray(rows)) return null;
  return { rows: rows as unknown[], partial: rows.length !== body.total };
}

export function overviewRuns(payload: unknown) {
  const result = list(payload, "runs");
  if (!result) return null;
  const active: OverviewRun[] = [];
  const terminal: OverviewRun[] = [];
  const seen = new Set<string>();
  let partial = result.partial;
  for (const row of result.rows) {
    if (
      !isHarnessRunSnapshot(row) ||
      !isSafeId(row.job_id) ||
      seen.has(row.run_id) ||
      (row.read_error !== undefined && row.read_error !== false)
    ) {
      partial = true;
      continue;
    }
    const status = classifyRunStatus(row);
    if (status === "unclassified") {
      partial = true;
      continue;
    }
    seen.add(row.run_id);
    const date = row.is_terminal ? row.ended_at : row.started_at;
    const time = typeof date === "string" ? Date.parse(date) : NaN;
    if (date != null && !Number.isFinite(time)) partial = true;
    (row.is_terminal ? terminal : active).push({
      id: row.run_id,
      job: row.job_id,
      status,
      time: Number.isFinite(time) ? time : null,
    });
  }
  terminal.sort((a, b) => (b.time ?? -Infinity) - (a.time ?? -Infinity));
  return { active, recent: terminal.slice(0, 5), partial };
}

export function overviewJobs(payload: unknown) {
  const result = list(payload, "jobs");
  const names = new Map<string, string>();
  let partial = !result || result.partial;
  for (const row of result?.rows ?? []) {
    if (isHarnessJobSummary(row) && !names.has(row.job_id)) names.set(row.job_id, row.name);
    else partial = true;
  }
  return { names, partial };
}

export async function readOverview(source: "jobs" | "runs", signal: AbortSignal): Promise<unknown> {
  try {
    const response = await fetch(dashboardSources[source], {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      signal,
    });
    return response.ok ? await response.json() : null;
  } catch {
    return null;
  }
}
