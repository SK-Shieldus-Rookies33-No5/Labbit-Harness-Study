import { isHarnessJobSummary, isHarnessProviderSummary, isHarnessRunSnapshot, isSafeId } from "./harness-jobs";

export const dashboardSources = {
  files: "/api/task-catalog",
  jobs: "/api/harness/jobs",
  providers: "/api/harness/providers",
  runs: "/api/harness/runs",
} as const;

export type DashboardSource = keyof typeof dashboardSources;
type UnavailableReason = "authentication" | "connection" | "response";
type ActiveRun = "queued" | "running" | "pause_requested" | "paused" | "cancel_requested";
type TerminalRun = "completed" | "cancelled" | "failed" | "interrupted";
type RunStatus = ActiveRun | TerminalRun | "unclassified" | "read_error";

type Summary =
  | { source: "files"; regular: number; examples: number; unknownProvider: number }
  | { source: "jobs"; regular: number; examples: number }
  | { source: "providers"; configured: number }
  | {
      source: "runs";
      active: number;
      terminal: number;
      unclassified: number;
      readErrors: number;
      runs: { id: string; status: RunStatus }[];
    };

export type DashboardResult =
  | { state: "unavailable"; reason: UnavailableReason }
  | {
      state: "ready" | "empty" | "partial";
      summary: Summary;
      rowErrors: number;
      totalMismatch: boolean;
    };

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function isExample(name: string, source: "files" | "jobs"): boolean {
  return (source === "files" ? name.replace(/\.json$/, "") : name).endsWith(".example");
}

function summarizeFiles(rows: unknown[]) {
  const summary = { source: "files" as const, regular: 0, examples: 0, unknownProvider: 0 };
  let rowErrors = 0;
  for (const value of rows) {
    const row = record(value);
    const provider = record(row?.provider);
    const validModel = (value: unknown) => {
      const item = record(value);
      return typeof item?.file === "string" && typeof item.model === "string";
    };
    const optionalModel = (value: unknown) => value === undefined || value === null || validModel(value);
    const profileProviders = row?.worker_profile_providers;
    const validProfileProviders =
      profileProviders === undefined ||
      (record(profileProviders) !== undefined &&
        Object.values(record(profileProviders) ?? {}).every((item) => item === null || validModel(item)));
    const validProvider =
      (row?.provider === null || validModel(provider)) &&
      optionalModel(row?.planner_provider) &&
      optionalModel(row?.worker_provider) &&
      validProfileProviders;
    if (
      typeof row?.file !== "string" ||
      !row.file.endsWith(".json") ||
      Object.hasOwn(row, "error") ||
      typeof row.name !== "string" ||
      typeof row.objective !== "string" ||
      typeof row.target !== "string" ||
      !validProvider
    ) {
      rowErrors++;
    } else if (isExample(row.file, "files")) {
      summary.examples++;
    } else {
      summary.regular++;
      // Legacy provider is the resolved worker provider; split-only experiments still resolve it.
      if (row.provider === null && !validModel(row.worker_provider)) summary.unknownProvider++;
    }
  }
  return { summary, rowErrors };
}

function summarizeJobs(rows: unknown[]) {
  const summary = { source: "jobs" as const, regular: 0, examples: 0 };
  let rowErrors = 0;
  for (const row of rows) {
    if (!isHarnessJobSummary(row)) rowErrors++;
    else if (isExample(row.job_id, "jobs")) summary.examples++;
    else summary.regular++;
  }
  return { summary, rowErrors };
}

function summarizeProviders(rows: unknown[]) {
  const configured = rows.filter(isHarnessProviderSummary).length;
  return { summary: { source: "providers" as const, configured }, rowErrors: rows.length - configured };
}

function isActive(status: string): status is ActiveRun {
  return (
    status === "queued" ||
    status === "running" ||
    status === "pause_requested" ||
    status === "paused" ||
    status === "cancel_requested"
  );
}

function isTerminal(status: string): status is TerminalRun {
  return (
    status === "completed" || status === "cancelled" || status === "failed" || status === "interrupted"
  );
}

export function classifyRunStatus(row: { status: string; is_terminal: boolean }) {
  if (!row.is_terminal && isActive(row.status)) return row.status;
  if (row.is_terminal && isTerminal(row.status)) return row.status;
  return "unclassified";
}

function summarizeRuns(rows: unknown[]) {
  const summary: Extract<Summary, { source: "runs" }> = {
    source: "runs",
    active: 0,
    terminal: 0,
    unclassified: 0,
    readErrors: 0,
    runs: [],
  };
  let rowErrors = 0;
  for (const row of rows) {
    const value = record(row);
    if (value?.read_error === true || value?.status === "read_error") {
      summary.readErrors++;
      if (isSafeId(value.run_id)) summary.runs.push({ id: value.run_id, status: "read_error" });
      continue;
    }
    if (!isHarnessRunSnapshot(row) || (row.read_error !== undefined && typeof row.read_error !== "boolean")) {
      rowErrors++;
      continue;
    }
    const status = classifyRunStatus(row);
    if (status === "unclassified") summary.unclassified++;
    else if (row.is_terminal) summary.terminal++;
    else summary.active++;
    summary.runs.push({ id: row.run_id, status });
  }
  return { summary, rowErrors };
}

const summarize = {
  files: summarizeFiles,
  jobs: summarizeJobs,
  providers: summarizeProviders,
  runs: summarizeRuns,
};

export function summarizeDashboardSource(source: DashboardSource, payload: unknown): DashboardResult {
  const envelope = record(payload);
  const rows = source === "files" ? payload : envelope?.[source];
  if (!Array.isArray(rows)) return { state: "unavailable", reason: "response" };

  const totalMismatch = envelope !== undefined && Object.hasOwn(envelope, "total") && envelope.total !== rows.length;
  const { summary, rowErrors } = summarize[source](rows);
  const unknownRuns = summary.source === "runs" && (summary.unclassified > 0 || summary.readErrors > 0);
  const partial = totalMismatch || rowErrors > 0 || unknownRuns;
  const completeState = rows.length === 0 ? "empty" : "ready";
  return {
    state: partial ? "partial" : completeState,
    summary,
    rowErrors,
    totalMismatch,
  };
}

export async function readDashboardSource(source: DashboardSource, signal: AbortSignal): Promise<DashboardResult> {
  let response: Response;
  try {
    response = await fetch(dashboardSources[source], {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      signal,
    });
  } catch {
    return { state: "unavailable", reason: source === "files" ? "response" : "connection" };
  }
  if (!response.ok) {
    let reason: UnavailableReason = "response";
    if (source !== "files") {
      if (response.status === 401 || response.status === 403) reason = "authentication";
      if (response.status === 502 || response.status === 503) reason = "connection";
    }
    return { state: "unavailable", reason };
  }
  try {
    return summarizeDashboardSource(source, await response.json());
  } catch {
    return { state: "unavailable", reason: "response" };
  }
}
