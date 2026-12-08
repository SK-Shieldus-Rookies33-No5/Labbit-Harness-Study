/*
 * Adapted on 2026-11-28 from web/lib/intent-graph.mjs and Artex KO Plus
 * ExplorationGraph.computeLayout (web/src/components/exploration-graph.tsx
 * at 556495c, AGPL-3.0).
 */

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

function isSafeId(value: unknown): value is string {
  return typeof value === "string" && !value.includes("..") && SAFE_ID_RE.test(value);
}

export const INTENT_EVENT_LABELS = {
  intent_scheduled: "예약 기록",
  intent_started: "시작 기록",
  intent_completed: "워커 종료 기록",
  intent_skipped: "건너뜀 기록",
} as const;

export type IntentEventKind = keyof typeof INTENT_EVENT_LABELS;
export type IntentNodeKind = "objective" | "intent" | "worker";
export type IntentEdgeRelation = "scheduled" | "worker";
export type IntentEvidenceKind = "state" | "summary" | "event";

export interface IntentGraphStateNode {
  node_id: string;
  kind: string;
}

export interface IntentGraphStateEdge {
  source_id: string;
  target_id: string;
  relation: string;
}

export interface IntentGraphStateSummary {
  intent_id?: string | null;
  worker_run_id?: string | null;
  round_index?: number | null;
  stop_reason?: string | null;
}

export interface IntentGraphState {
  run_id: string;
  nodes: IntentGraphStateNode[];
  edges: IntentGraphStateEdge[];
  summaries: IntentGraphStateSummary[];
}

export interface IntentGraphEvent {
  seq: number;
  ts?: string;
  run_id: string;
  event: string;
  round_index?: number;
  intent_id?: string;
  worker_run_id?: string;
}

export interface IntentWorkerSummary {
  stopReason: string | null;
  roundIndex: number | null;
}

export interface IntentGraphNode {
  id: string;
  kind: IntentNodeKind;
  label: string;
  connected: boolean;
  lastEvent?: { kind: IntentEventKind; seq: number };
  summary?: IntentWorkerSummary | null;
  eventPair?: boolean;
}

export interface IntentGraphEdge {
  key: string;
  source: string;
  target: string;
  relation: IntentEdgeRelation;
  evidence: IntentEvidenceKind[];
}

export interface IntentGraphData {
  nodes: IntentGraphNode[];
  edges: IntentGraphEdge[];
}

export interface IntentNodePosition {
  x: number;
  y: number;
}

export interface IntentLayoutResult {
  positions: Map<string, IntentNodePosition>;
  width: number;
  height: number;
}

const LIVE_RUN_STATUSES = new Set(["queued", "running", "pause_requested", "paused", "cancel_requested"]);

const WORKER_STOP_REASONS = new Set([
  "completed",
  "max_steps",
  "max_tool_calls",
  "model_error",
  "model_exchange_capture_failed",
  "output_truncated",
  "timeout",
]);

function isRecordId(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(value);
}

export function isLiveRunStatus(status: string | null | undefined): boolean {
  return typeof status === "string" && LIVE_RUN_STATUSES.has(status);
}

export function isIntentGraphState(state: unknown, runId: string): state is IntentGraphState {
  if (!isSafeId(runId) || !state || typeof state !== "object") return false;
  const candidate = state as Record<string, unknown>;
  return (
    candidate.run_id === runId &&
    Array.isArray(candidate.nodes) &&
    Array.isArray(candidate.edges) &&
    Array.isArray(candidate.summaries)
  );
}

export interface InFlightGuard {
  mount(controller: AbortController): void;
  unmount(controller: AbortController): void;
  tryEnter(queueOnBusy: boolean): AbortController | null;
  leave(controller: AbortController): boolean;
}

export function createInFlightGuard(): InFlightGuard {
  let activeController: AbortController | null = null;
  let inFlightOwner: AbortController | null = null;
  let pending = false;

  return {
    mount(controller) {
      activeController = controller;
      inFlightOwner = null;
      pending = false;
    },
    unmount(controller) {
      if (activeController === controller) activeController = null;
      if (inFlightOwner === controller) inFlightOwner = null;
      pending = false;
    },
    tryEnter(queueOnBusy) {
      if (!activeController || activeController.signal.aborted) return null;
      if (inFlightOwner === activeController) {
        if (queueOnBusy) pending = true;
        return null;
      }
      inFlightOwner = activeController;
      return activeController;
    },
    leave(controller) {
      if (inFlightOwner !== controller) return false;
      inFlightOwner = null;
      if (pending && activeController === controller && !controller.signal.aborted) {
        pending = false;
        return true;
      }
      pending = false;
      return false;
    },
  };
}

export interface MergeIntentEventResult {
  events: IntentGraphEvent[];
  cursor: number;
  added: number;
}

export function mergeIntentEventBatch(
  prevEvents: readonly IntentGraphEvent[],
  prevCursor: number,
  incoming: readonly IntentGraphEvent[],
  nextCursor: number,
  runId: string,
): MergeIntentEventResult {
  const seen = new Set<number>();
  const added: IntentGraphEvent[] = [];
  let maxSeq = prevCursor;

  for (const item of incoming) {
    if (!item || typeof item !== "object") continue;
    if (item.run_id !== runId || !Number.isSafeInteger(item.seq) || item.seq <= prevCursor) continue;
    if (seen.has(item.seq)) continue;
    seen.add(item.seq);
    if (item.seq > maxSeq) maxSeq = item.seq;
    if (item.intent_id || item.worker_run_id) {
      added.push(item);
    }
  }

  const cursor = Math.max(prevCursor, Number.isSafeInteger(nextCursor) ? nextCursor : prevCursor, maxSeq);
  return {
    events: added.length > 0 ? prevEvents.concat(added) : [...prevEvents],
    cursor,
    added: added.length,
  };
}

export function buildIntentGraph(
  runId: string,
  state: IntentGraphState | null | undefined,
  events: readonly IntentGraphEvent[] = [],
): IntentGraphData {
  const nodes = new Map<string, Omit<IntentGraphNode, "connected">>();
  const edges = new Map<string, IntentGraphEdge>();
  const connected = new Set<string>();
  const objectiveId = `objective:${runId}`;

  function addEdge(source: string, target: string, relation: IntentEdgeRelation, evidence: IntentEvidenceKind): void {
    const key = `${source}>${target}`;
    const existing = edges.get(key);
    if (!existing) {
      edges.set(key, { key, source, target, relation, evidence: [evidence] });
    } else if (!existing.evidence.includes(evidence)) {
      existing.evidence.push(evidence);
    }
    connected.add(source);
    connected.add(target);
  }

  function addNode(id: string, kind: IntentNodeKind, label: string): Omit<IntentGraphNode, "connected"> {
    let existing = nodes.get(id);
    if (!existing) {
      existing = { id, kind, label };
      nodes.set(id, existing);
    }
    return existing;
  }

  function addWorkerRecord(
    record: IntentGraphStateSummary | IntentGraphEvent | null | undefined,
    source: "summary" | "event",
  ): Omit<IntentGraphNode, "connected"> | null {
    const intentId = isRecordId(record?.intent_id) ? `intent:${record.intent_id}` : null;
    const workerId = isRecordId(record?.worker_run_id) ? `worker:${record.worker_run_id}` : null;
    const intent = intentId ? addNode(intentId, "intent", intentId) : null;
    if (intentId && workerId) {
      addEdge(intentId, workerId, "worker", source);
    }
    if (workerId && record?.worker_run_id) {
      const worker = addNode(workerId, "worker", record.worker_run_id);
      if (source === "summary") {
        const summaryRecord = record as IntentGraphStateSummary;
        const stopReason =
          typeof summaryRecord.stop_reason === "string" && WORKER_STOP_REASONS.has(summaryRecord.stop_reason)
            ? summaryRecord.stop_reason
            : null;
        const roundIndex =
          typeof summaryRecord.round_index === "number" &&
          Number.isSafeInteger(summaryRecord.round_index) &&
          summaryRecord.round_index >= 0
            ? summaryRecord.round_index
            : null;
        if (worker.summary === undefined) {
          worker.summary = { stopReason, roundIndex };
        } else if (worker.summary?.stopReason !== stopReason || worker.summary?.roundIndex !== roundIndex) {
          worker.summary = null;
        }
      } else if (intentId) {
        worker.eventPair = true;
      }
    }
    return intent;
  }

  if (isIntentGraphState(state, runId)) {
    for (const node of state.nodes) {
      const id = node?.node_id;
      if (node?.kind === "objective" && id === objectiveId) {
        addNode(id, "objective", id);
      } else if (
        node?.kind === "intent" &&
        typeof id === "string" &&
        id.startsWith("intent:") &&
        isRecordId(id.slice("intent:".length))
      ) {
        addNode(id, "intent", id);
      }
    }
    for (const edge of state.edges) {
      if (
        edge?.relation === "scheduled" &&
        edge.source_id === objectiveId &&
        nodes.has(objectiveId) &&
        nodes.get(edge.target_id)?.kind === "intent"
      ) {
        addEdge(edge.source_id, edge.target_id, "scheduled", "state");
      }
    }
    for (const summary of state.summaries) {
      addWorkerRecord(summary, "summary");
    }
  }

  if (isSafeId(runId)) {
    for (const event of events) {
      if (event?.run_id !== runId) continue;
      const intent = addWorkerRecord(event, "event");
      if (
        intent &&
        typeof event.event === "string" &&
        Object.hasOwn(INTENT_EVENT_LABELS, event.event) &&
        Number.isSafeInteger(event.seq) &&
        event.seq > (intent.lastEvent?.seq ?? 0)
      ) {
        intent.lastEvent = { kind: event.event as IntentEventKind, seq: event.seq };
      }
    }
  }

  return {
    nodes: Array.from(nodes.values(), (node) => ({ ...node, connected: connected.has(node.id) })),
    edges: Array.from(edges.values()),
  };
}

export const GRAPH_NODE_WIDTH = 232;
const COL_W = 304;
const ROW_H = 184;
const PADDING = 24;

function pushMap<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const values = map.get(key);
  if (values) values.push(value);
  else map.set(key, [value]);
}

export function computeIntentLayout(
  nodes: readonly IntentGraphNode[],
  edges: readonly IntentGraphEdge[],
): IntentLayoutResult {
  if (nodes.length === 0) {
    return { positions: new Map(), width: 0, height: 0 };
  }

  const order = nodes.map((node) => node.id);
  const successors = new Map<string, string[]>();
  const indegree = new Map<string, number>(order.map((id) => [id, 0]));
  for (const edge of edges) {
    pushMap(successors, edge.source, edge.target);
    indegree.set(edge.target, (indegree.get(edge.target) ?? 0) + 1);
  }

  const layer = new Map<string, number>(order.map((id) => [id, 0]));
  const queue = order.filter((id) => indegree.get(id) === 0);
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i];
    const currentLayer = layer.get(id) ?? 0;
    for (const target of successors.get(id) ?? []) {
      layer.set(target, Math.max(layer.get(target) ?? 0, currentLayer + 1));
      const degree = (indegree.get(target) ?? 0) - 1;
      indegree.set(target, degree);
      if (degree === 0) queue.push(target);
    }
  }

  let columnCount = 1;
  if (edges.some((edge) => layer.get(edge.target) === 2)) {
    columnCount = 3;
  } else if (edges.length > 0) {
    columnCount = 2;
  }
  const columns: string[][] = Array.from({ length: columnCount }, () => []);
  for (const id of order) {
    const col = Math.min(layer.get(id) ?? 0, columnCount - 1);
    columns[col].push(id);
  }

  const neighbors = new Map<string, string[]>();
  for (const edge of edges) {
    if ((layer.get(edge.target) ?? 0) - (layer.get(edge.source) ?? 0) !== 1) continue;
    pushMap(neighbors, edge.source, edge.target);
    pushMap(neighbors, edge.target, edge.source);
  }

  function sweep(direction: 1 | -1): void {
    const start = direction === 1 ? 1 : columns.length - 2;
    const end = direction === 1 ? columns.length : -1;
    for (let column = start; column !== end; column += direction) {
      const refIndex = new Map(columns[column - direction].map((id, i) => [id, i]));
      const scored = columns[column].map((id, i) => {
        const adjacent = (neighbors.get(id) ?? [])
          .map((neighbor) => refIndex.get(neighbor))
          .filter((index): index is number => index !== undefined);
        const bary = adjacent.length > 0 ? adjacent.reduce((a, b) => a + b, 0) / adjacent.length : i;
        return { id, bary, i };
      });
      scored.sort((a, b) => a.bary - b.bary || a.i - b.i);
      columns[column] = scored.map(({ id }) => id);
    }
  }

  for (let i = 0; i < 4; i++) {
    sweep(1);
    sweep(-1);
  }

  const maxCount = Math.max(1, ...columns.map((column) => column.length));
  const midline = ((maxCount - 1) * ROW_H) / 2;
  const positions = new Map<string, IntentNodePosition>();
  columns.forEach((ids, column) => {
    const startY = PADDING + midline - ((ids.length - 1) * ROW_H) / 2;
    ids.forEach((id, i) => {
      positions.set(id, { x: PADDING + column * COL_W, y: startY + i * ROW_H });
    });
  });

  return {
    positions,
    width: (columnCount - 1) * COL_W + GRAPH_NODE_WIDTH + PADDING * 2,
    height: maxCount * ROW_H + PADDING * 2,
  };
}
