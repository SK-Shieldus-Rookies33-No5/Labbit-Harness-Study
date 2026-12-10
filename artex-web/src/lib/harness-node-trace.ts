/**
 * Read model of `GET /api/harness/runs/<run_id>/node-trace` (base_harness/ui_node_trace.py) for
 * the Intent Graph double-click viewer. The server returns only redacted, bounded text; this
 * module validates the shape and supplies safe defaults, it never decides anything.
 */

const PUBLIC_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const RUN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export interface NodeTraceTarget {
  scope: "planner" | "worker";
  intentId?: string;
  workerRunId?: string;
  /** Display title of the node, e.g. `intent:root_headers`. */
  title: string;
}

interface TraceNode {
  id: string;
  kind: string;
}

interface TraceEdge {
  source: string;
  target: string;
  relation: string;
}

/**
 * What a graph node's trace covers: the objective node is the planner, an intent node all of
 * its workers, a worker node that worker (with its intent when a worker edge names it).
 */
export function nodeTraceTarget(node: TraceNode, edges: readonly TraceEdge[] = []): NodeTraceTarget | null {
  const [prefix, ...rest] = node.id.split(":");
  const value = rest.join(":");
  if (node.kind === "objective" && prefix === "objective") return { scope: "planner", title: "계획기 (목표 노드)" };
  if (node.kind === "intent" && prefix === "intent" && PUBLIC_ID_RE.test(value)) {
    return { scope: "worker", intentId: value, title: node.id };
  }
  if (node.kind === "worker" && prefix === "worker" && PUBLIC_ID_RE.test(value)) {
    const parent = edges.find((edge) => edge.relation === "worker" && edge.target === node.id)?.source ?? "";
    const intentId = parent.startsWith("intent:") ? parent.slice("intent:".length) : "";
    return {
      scope: "worker",
      workerRunId: value,
      ...(PUBLIC_ID_RE.test(intentId) ? { intentId } : {}),
      title: node.id,
    };
  }
  return null;
}

export function nodeTraceUrl(runId: string, target: NodeTraceTarget): string | null {
  if (!RUN_ID_RE.test(runId) || runId.includes("..")) return null;
  const query = new URLSearchParams();
  if (target.scope === "planner") query.set("scope", "planner");
  if (target.intentId) query.set("intent_id", target.intentId);
  if (target.workerRunId) query.set("worker_run_id", target.workerRunId);
  return `/api/harness/runs/${encodeURIComponent(runId)}/node-trace?${query.toString()}`;
}

export interface TraceToolCall {
  id: string;
  name: string;
  arguments: string;
  argumentsTruncated: boolean;
  status: string;
  durationMs: number | null;
  resultTruncated: boolean;
}

export interface TraceUsage {
  promptTokens: number | null;
  completionTokens: number | null;
  totalTokens: number | null;
}

export interface TraceTurn {
  source: string;
  step: number | null;
  phase: string;
  attempt: number | null;
  disposition: string;
  roundIndex: number | null;
  finishReason: string;
  model: string;
  latencyS: number | null;
  usage: TraceUsage | null;
  reasoning: string;
  content: string;
  toolCalls: TraceToolCall[];
  omittedToolCalls: number;
  truncated: boolean;
}

export interface TraceWorker {
  intentId: string;
  workerRunId: string;
  roundIndex: number | null;
  stopReason: string;
  workerLog: string;
  publicCounts: { modelRequest: number; modelResponse: number; toolCall: number; toolResult: number };
  firstTs: string;
  lastTs: string;
  turns: TraceTurn[];
  omittedTurns: number;
}

export interface TracePlannerRound {
  roundIndex: number | null;
  action: string;
  summary: string;
  intentIds: string[];
}

export interface NodeTraceView {
  scope: "planner" | "worker";
  modelExchanges: string;
  truncated: boolean;
  workers: TraceWorker[];
  planner: { rounds: TracePlannerRound[]; turns: TraceTurn[]; omittedTurns: number } | null;
}

type Json = Record<string, unknown>;

function obj(value: unknown): Json | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Json) : null;
}

function str(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function num(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function count(value: unknown): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function list(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function toolCall(value: unknown): TraceToolCall[] {
  const call = obj(value);
  if (!call) return [];
  return [
    {
      id: str(call.id),
      name: str(call.name) || "(unknown)",
      arguments: str(call.arguments),
      argumentsTruncated: call.arguments_truncated === true,
      status: str(call.status),
      durationMs: num(call.duration_ms),
      resultTruncated: call.result_truncated === true,
    },
  ];
}

function turn(value: unknown): TraceTurn[] {
  const item = obj(value);
  if (!item) return [];
  const usage = obj(item.usage);
  return [
    {
      source: str(item.source),
      step: num(item.step),
      phase: str(item.phase),
      attempt: num(item.attempt),
      disposition: str(item.disposition),
      roundIndex: num(item.round_index),
      finishReason: str(item.finish_reason),
      model: str(item.model),
      latencyS: num(item.latency_s),
      usage: usage
        ? {
            promptTokens: num(usage.prompt_tokens),
            completionTokens: num(usage.completion_tokens),
            totalTokens: num(usage.total_tokens),
          }
        : null,
      reasoning: str(item.reasoning),
      content: str(item.content),
      toolCalls: list(item.tool_calls).flatMap(toolCall),
      omittedToolCalls: count(item.omitted_tool_calls),
      truncated: item.truncated === true,
    },
  ];
}

function worker(value: unknown): TraceWorker[] {
  const item = obj(value);
  if (!item) return [];
  const counts = obj(item.public);
  return [
    {
      intentId: str(item.intent_id),
      workerRunId: str(item.worker_run_id),
      roundIndex: num(item.round_index),
      stopReason: str(item.stop_reason),
      workerLog: str(item.worker_log),
      publicCounts: {
        modelRequest: count(counts?.model_request),
        modelResponse: count(counts?.model_response),
        toolCall: count(counts?.tool_call),
        toolResult: count(counts?.tool_result),
      },
      firstTs: str(counts?.first_ts),
      lastTs: str(counts?.last_ts),
      turns: list(item.turns).flatMap(turn),
      omittedTurns: count(item.omitted_turns),
    },
  ];
}

function plannerRound(value: unknown): TracePlannerRound[] {
  const round = obj(value);
  if (!round) return [];
  return [
    {
      roundIndex: num(round.round_index),
      action: str(round.action),
      summary: str(round.summary),
      intentIds: list(round.intent_ids).filter((id): id is string => typeof id === "string"),
    },
  ];
}

/** The trace of runId, or null when the body is not a node trace of that run. */
export function parseNodeTrace(value: unknown, runId: string): NodeTraceView | null {
  const doc = obj(value);
  if (doc?.schema !== "node-trace-1" || doc.run_id !== runId) return null;
  if (doc.scope !== "planner" && doc.scope !== "worker") return null;
  const planner = obj(doc.planner);
  return {
    scope: doc.scope,
    modelExchanges: str(obj(doc.sources)?.model_exchanges),
    truncated: doc.truncated === true,
    workers: list(doc.workers).flatMap(worker),
    planner: planner
      ? {
          rounds: list(planner.rounds).flatMap(plannerRound),
          turns: list(planner.turns).flatMap(turn),
          omittedTurns: count(planner.omitted_turns),
        }
      : null,
  };
}

export const TRACE_SOURCE_LABELS: Record<string, string> = {
  model_exchanges: "모델 교환 기록",
  worker_log: "워커 로그",
};

export const EXCHANGE_STATUS_LABELS: Record<string, string> = {
  read: "모델 교환 기록(private/model_exchanges.sqlite3)의 정규화 응답을 함께 사용했습니다.",
  absent: "이 실행에는 모델 교환 기록이 없어 워커 로그와 공개 이벤트만 표시합니다.",
  not_closed: "모델 교환 기록이 아직 기록 중이라 워커 로그와 공개 이벤트만 표시합니다.",
  unavailable: "모델 교환 기록을 읽을 수 없어 워커 로그와 공개 이벤트만 표시합니다.",
};

/** HTTP error of the job server as one sentence for the dialog. */
export function nodeTraceError(status: number, body: unknown): string {
  const code = str(obj(obj(body)?.error)?.code);
  if (status === 404 && code === "node_not_found") return "이 노드는 실행의 공개 기록에 없습니다.";
  if (status === 404) return "작업 서버에서 이 실행을 찾을 수 없습니다(보관본 전용 실행일 수 있습니다).";
  if (status === 409) return "실행 기록이 아직 게시되지 않았습니다.";
  if (status === 422) return "실행 보관본을 읽을 수 없습니다.";
  if (status === 400) return "요청한 노드 식별자가 올바르지 않습니다.";
  return `추적 기록을 불러오지 못했습니다 (HTTP ${status}).`;
}
