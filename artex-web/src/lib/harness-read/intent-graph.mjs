import { isRunId } from "./run-routes.mjs";

export const INTENT_EVENT_LABELS = Object.freeze({
  intent_scheduled: "예약 기록",
  intent_started: "시작 기록",
  intent_completed: "워커 종료 기록",
  intent_skipped: "건너뜀 기록",
});

const workerStopReasons = new Set([
  "completed",
  "max_steps",
  "max_tool_calls",
  "model_error",
  "model_refused",
  "model_exchange_capture_failed",
  "output_truncated",
  "timeout",
]);

function isRecordId(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{1,64}$/.exec(value)?.[0] === value;
}

export function isGraphState(state, runId) {
  return (
    isRunId(runId) &&
    state?.run_id === runId &&
    Array.isArray(state.nodes) &&
    Array.isArray(state.edges) &&
    Array.isArray(state.summaries)
  );
}

export function buildIntentGraph(runId, state, events = []) {
  const nodes = new Map();
  const edges = new Map();
  const connected = new Set();
  const objectiveId = `objective:${runId}`;

  function addEdge(source, target, relation, evidence) {
    const key = `${source}>${target}`;
    const existing = edges.get(key);
    if (!existing) edges.set(key, { key, source, target, relation, evidence: [evidence] });
    else if (!existing.evidence.includes(evidence)) existing.evidence.push(evidence);
    connected.add(source);
    connected.add(target);
  }

  function addNode(id, kind, label) {
    if (!nodes.has(id)) nodes.set(id, { id, kind, label });
    return nodes.get(id);
  }

  function addWorkerRecord(record, source) {
    const intentId = isRecordId(record?.intent_id) ? `intent:${record.intent_id}` : null;
    const workerId = isRecordId(record?.worker_run_id) ? `worker:${record.worker_run_id}` : null;
    const intent = intentId ? addNode(intentId, "intent", intentId) : null;
    if (intentId && workerId) addEdge(intentId, workerId, "worker", source);
    if (workerId) {
      const worker = addNode(workerId, "worker", record.worker_run_id);
      if (source === "summary") {
        const stopReason = workerStopReasons.has(record.stop_reason) ? record.stop_reason : null;
        const roundIndex =
          Number.isSafeInteger(record.round_index) && record.round_index >= 0 ? record.round_index : null;
        if (worker.summary === undefined) worker.summary = { stopReason, roundIndex };
        else if (worker.summary?.stopReason !== stopReason || worker.summary?.roundIndex !== roundIndex) {
          worker.summary = null;
        }
      } else if (intentId) {
        worker.eventPair = true;
      }
    }
    return intent;
  }

  if (isGraphState(state, runId)) {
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
    for (const summary of state.summaries) addWorkerRecord(summary, "summary");
  }

  if (isRunId(runId)) {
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
        intent.lastEvent = { kind: event.event, seq: event.seq };
      }
    }
  }

  return {
    nodes: Array.from(nodes.values(), (node) => ({ ...node, connected: connected.has(node.id) })),
    edges: Array.from(edges.values()),
  };
}

/*
 * Adapted on 2026-11-26 from Artex KO Plus ExplorationGraph.computeLayout,
 * web/src/components/exploration-graph.tsx at 556495c (AGPL-3.0, see web/LICENSE).
 * The public edge directions bound the layout to three layers.
 */
export const GRAPH_NODE_WIDTH = 232;
const COL_W = 304;
const ROW_H = 184;
const PADDING = 24;

function pushMap(map, key, value) {
  const values = map.get(key);
  if (values) values.push(value);
  else map.set(key, [value]);
}

export function computeIntentLayout(nodes, edges) {
  const order = nodes.map((node) => node.id);
  const successors = new Map();
  const indegree = new Map(order.map((id) => [id, 0]));
  for (const edge of edges) {
    pushMap(successors, edge.source, edge.target);
    indegree.set(edge.target, indegree.get(edge.target) + 1);
  }

  const layer = new Map(order.map((id) => [id, 0]));
  const queue = order.filter((id) => indegree.get(id) === 0);
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i];
    for (const target of successors.get(id) ?? []) {
      layer.set(target, Math.max(layer.get(target), layer.get(id) + 1));
      const degree = indegree.get(target) - 1;
      indegree.set(target, degree);
      if (degree === 0) queue.push(target);
    }
  }

  const columnCount = edges.some((edge) => layer.get(edge.target) === 2) ? 3 : edges.length ? 2 : 1;
  const columns = Array.from({ length: columnCount }, () => []);
  for (const id of order) columns[layer.get(id)].push(id);

  const neighbors = new Map();
  for (const edge of edges) {
    if (layer.get(edge.target) - layer.get(edge.source) !== 1) continue;
    pushMap(neighbors, edge.source, edge.target);
    pushMap(neighbors, edge.target, edge.source);
  }
  function sweep(direction) {
    const start = direction === 1 ? 1 : columns.length - 2;
    const end = direction === 1 ? columns.length : -1;
    for (let column = start; column !== end; column += direction) {
      const refIndex = new Map(columns[column - direction].map((id, i) => [id, i]));
      const scored = columns[column].map((id, i) => {
        const adjacent = (neighbors.get(id) ?? [])
          .map((neighbor) => refIndex.get(neighbor))
          .filter((index) => index !== undefined);
        const bary = adjacent.length ? adjacent.reduce((a, b) => a + b, 0) / adjacent.length : i;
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

  const maxCount = Math.max(...columns.map((column) => column.length));
  const midline = ((maxCount - 1) * ROW_H) / 2;
  const positions = new Map();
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
