export type SafeId = string;

export interface HarnessProviderSummary {
  provider_id: string;
  schema_version: "provider-1";
  base_url: string;
  model: string;
  api_key_env: string;
  env_configured: boolean;
  timeout_s?: number | null;
  temperature?: number | null;
  max_output_tokens?: number | null;
  reasoning_effort?: string | null;
  max_retries?: number | null;
}

export interface HarnessJobSummary {
  job_id: string;
  name: string;
  schema_version: "experiment-1";
  objective: string;
  target: {
    base_url: string;
    allowed_hosts: string[];
  };
  budgets: Record<string, number | boolean>;
  loop: Record<string, number>;
  timeouts: Record<string, number | null>;
  required_work: Record<string, string[]>;
  has_criteria: boolean;
  criteria?: Record<string, unknown> | null;
  auto_criteria?: boolean;
  output_subdir?: string | null;
  provider_id?: string | null;
  provider: {
    source: string;
    file_name: string | null;
    exists: boolean | null;
  };
  auth_header: { name: string; value_env: string } | null;
  file_download: Record<string, unknown> | null;
  private_tools: Record<string, unknown> | null;
}

export interface HarnessRunSnapshot {
  run_id: string;
  job_id: string;
  status: string;
  is_terminal: boolean;
  read_error?: boolean;
  stop_reason: string | null;
  objective_outcome: string | null;
  settlement_missing: boolean;
  objective: string;
  started_at: string | null;
  ended_at: string | null;
  last_event_seq: number;
}

export interface PermissionRecord {
  status: string;
  approved: boolean;
  round: number | null;
  denial_seq: number | null;
  request_index: number | null;
  reason_code: string | null;
  intent_ids: string[];
  original: Record<string, unknown> | null;
  candidate: Record<string, unknown> | null;
  comparison: Record<string, unknown> | null;
}

export interface RevisionEntry {
  run_id: string;
  revision: number;
  registered: boolean;
  created_at: string;
  note: string;
}

export type StartFlowState =
  | { phase: "idle" }
  | { phase: "submitting"; jobId: string; startRequestId: string }
  | { phase: "uncertain"; jobId: string; startRequestId: string; message: string }
  | { phase: "confirmed_not_created"; jobId: string; startRequestId: string; reason: string }
  | { phase: "started"; jobId: string; startRequestId: string; runId: string; replayed: boolean };

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const START_REQ_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{7,63}$/;

export function isSafeId(value: unknown): value is string {
  return typeof value === "string" && !value.includes("..") && SAFE_ID_RE.test(value);
}

export function isStartRequestId(value: unknown): value is string {
  return typeof value === "string" && !value.includes("..") && START_REQ_RE.test(value);
}

export function createStartRequestId(): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `req-${hex}`;
}

export function isHarnessProviderSummary(value: unknown): value is HarnessProviderSummary {
  if (!value || typeof value !== "object") return false;
  const item = value as Record<string, unknown>;
  return (
    isSafeId(item.provider_id) &&
    item.schema_version === "provider-1" &&
    typeof item.base_url === "string" &&
    typeof item.model === "string" &&
    typeof item.api_key_env === "string"
  );
}

export function isHarnessJobSummary(value: unknown): value is HarnessJobSummary {
  if (!value || typeof value !== "object") return false;
  const item = value as Record<string, unknown>;
  return (
    isSafeId(item.job_id) &&
    typeof item.name === "string" &&
    item.schema_version === "experiment-1" &&
    typeof item.objective === "string" &&
    Boolean(item.target && typeof item.target === "object")
  );
}

export function isHarnessRunSnapshot(value: unknown): value is HarnessRunSnapshot {
  if (!value || typeof value !== "object") return false;
  const run = value as Record<string, unknown>;
  return (
    isSafeId(run.run_id) &&
    typeof run.job_id === "string" &&
    typeof run.status === "string" &&
    typeof run.is_terminal === "boolean" &&
    typeof run.settlement_missing === "boolean"
  );
}

export function canSubmitNewStart(state: StartFlowState): boolean {
  return state.phase !== "submitting" && state.phase !== "uncertain";
}

export function beginStart(state: StartFlowState, jobId: string, startRequestId: string): StartFlowState {
  if (!canSubmitNewStart(state)) return state;
  if (!isSafeId(jobId) || !isStartRequestId(startRequestId)) return state;
  return { phase: "submitting", jobId, startRequestId };
}

export function onStartTransportError(state: StartFlowState): StartFlowState {
  if (state.phase !== "submitting") return state;
  return {
    phase: "uncertain",
    jobId: state.jobId,
    startRequestId: state.startRequestId,
    message: "시작 여부 확인 불가 — 자동 재시도하지 않습니다. 기존 요청 상태로 확인하세요.",
  };
}

export function onStartHttpResponse(
  state: StartFlowState,
  status: number,
  body: Record<string, unknown> | null,
): StartFlowState {
  if (state.phase !== "submitting") return state;
  if ((status === 200 || status === 201) && body && isSafeId(body.run_id)) {
    return {
      phase: "started",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      runId: body.run_id,
      replayed: body.idempotent_replay === true,
    };
  }
  if (status === 400 || status === 403 || status === 404) {
    const err = body?.error as Record<string, unknown> | undefined;
    const reason = typeof err?.message === "string" ? err.message : `시작이 거부되었습니다 (${status}).`;
    return {
      phase: "confirmed_not_created",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      reason,
    };
  }
  return {
    phase: "uncertain",
    jobId: state.jobId,
    startRequestId: state.startRequestId,
    message: "시작 여부 확인 불가 — 자동 재시도하지 않습니다. 기존 요청 상태로 확인하세요.",
  };
}

export function onLookupResponse(
  state: StartFlowState,
  status: number,
  body: Record<string, unknown> | null,
): StartFlowState {
  if (state.phase !== "uncertain") return state;
  if (status === 200 && body?.status === "pending") {
    return {
      ...state,
      message: "시작 요청이 처리 중입니다. 완료될 때까지 새 실행을 시작하지 마세요.",
    };
  }
  if (status === 200 && body?.status === "created" && isSafeId(body.run_id)) {
    return {
      phase: "started",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      runId: body.run_id,
      replayed: true,
    };
  }
  if (status === 200 && body?.status === "denied") {
    return {
      phase: "confirmed_not_created",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      reason:
        typeof body.reason_code === "string"
          ? `시작 요청이 거부되어 실행이 생성되지 않았습니다 (${body.reason_code}).`
          : "시작 요청이 거부되어 실행이 생성되지 않았습니다.",
    };
  }
  if (status === 200 && body?.status === "failed_before_start") {
    return {
      phase: "confirmed_not_created",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      reason:
        typeof body.reason_code === "string"
          ? `실행 시작 전 오류가 발생해 실행이 생성되지 않았습니다 (${body.reason_code}).`
          : "실행 시작 전 오류가 발생해 실행이 생성되지 않았습니다.",
    };
  }
  const err = body?.error as Record<string, unknown> | undefined;
  if (status === 404 && err?.code === "start_request_not_found") {
    return {
      phase: "confirmed_not_created",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      reason: "해당 시작 요청으로 생성된 실행이 없습니다. 이제 별도의 새 실행을 시작할 수 있습니다.",
    };
  }
  // Lookup failure (e.g. 500/502/503 or transport failure) is NEVER proof of non-creation.
  return state;
}

export function resetForExplicitNewRun(state: StartFlowState): StartFlowState {
  if (state.phase === "submitting" || state.phase === "uncertain") {
    return state;
  }
  return { phase: "idle" };
}

export function classifyRunOutcome(run: HarnessRunSnapshot): { code: string; label: string } | null {
  if (run.read_error || run.status === "read_error") return null;
  if (!run.is_terminal) return null;
  if (run.status === "completed" && (run.settlement_missing || !run.objective_outcome)) {
    return { code: "incomplete", label: "목표 미달 (정산 없음)" };
  }
  switch (run.objective_outcome) {
    case "achieved":
      return { code: "achieved", label: "목표 달성" };
    case "incomplete":
      return { code: "incomplete", label: "목표 미달" };
    case "failed":
      return { code: "failed", label: "실패" };
    case "cancelled":
      return { code: "cancelled", label: "취소됨" };
    default:
      return { code: "incomplete", label: "목표 미달" };
  }
}

export function formatPermissionStatus(record: Pick<PermissionRecord, "status">): {
  label: string;
  approved: boolean;
} {
  switch (record.status) {
    case "approved":
      return { label: "재신청 승인됨", approved: true };
    case "submitted":
      return { label: "범위 축소 재신청 제출됨 (미승인)", approved: false };
    case "original_denial":
      return { label: "권한 거부됨", approved: false };
    case "denied":
    case "gate_denied":
    case "reviewer_declined":
      return { label: "재신청 거부됨", approved: false };
    case "discarded":
    case "invalid_revision":
    case "revision_failed":
      return { label: "재신청 미반영", approved: false };
    default:
      return { label: "권한 확인 필요", approved: false };
  }
}

export type PublicationView =
  | { state: "unpublished"; label: string }
  | { state: "read_error"; label: string }
  | {
      state: "published";
      revision: number;
      settlement: Record<string, unknown>;
      outcomeLabel: string;
      markdown: string;
    };

export function classifyPublication(
  revisionsResponse: { status: number; data?: { published?: boolean; revisions?: unknown[] } | null },
  reportJsonResponse: { status: number; data?: Record<string, unknown> | null } | null,
  reportMdResponse: { status: number; text?: string | null } | null,
  expectedRunId: string,
  expectedRevision: number | null,
): PublicationView {
  if (revisionsResponse.status !== 200) {
    return { state: "read_error", label: "조회 오류" };
  }
  const revData = revisionsResponse.data;
  if (!revData || !Array.isArray(revData.revisions)) {
    return { state: "read_error", label: "조회 오류" };
  }
  if (revData.published === false || revData.revisions.length === 0) {
    return { state: "unpublished", label: "아직 게시되지 않음" };
  }
  if (expectedRevision === null || !reportJsonResponse || !reportMdResponse) {
    return { state: "read_error", label: "조회 오류" };
  }
  if (reportJsonResponse.status !== 200 || reportMdResponse.status !== 200) {
    return { state: "read_error", label: "조회 오류" };
  }
  const report = reportJsonResponse.data;
  const markdown = reportMdResponse.text;
  if (!report || typeof markdown !== "string") {
    return { state: "read_error", label: "조회 오류" };
  }
  if (report.run_id !== expectedRunId) {
    return { state: "read_error", label: "조회 오류" };
  }
  const revInReport = Object.hasOwn(report, "revision") ? report.revision : 0;
  if (revInReport !== expectedRevision) {
    return { state: "read_error", label: "조회 오류" };
  }
  const settlement = report.settlement as Record<string, unknown> | undefined;
  if (
    !settlement ||
    typeof settlement !== "object" ||
    settlement.run !== expectedRunId ||
    typeof settlement.id !== "string" ||
    !settlement.id ||
    !["achieved", "incomplete", "failed", "cancelled"].includes(String(settlement.objective_outcome))
  ) {
    return { state: "read_error", label: "조회 오류" };
  }
  const outcomeLabels: Record<string, string> = {
    achieved: "목표 달성",
    incomplete: "목표 미달",
    failed: "실패",
    cancelled: "취소됨",
  };
  return {
    state: "published",
    revision: expectedRevision,
    settlement,
    outcomeLabel: outcomeLabels[String(settlement.objective_outcome)] ?? "목표 미달",
    markdown,
  };
}
