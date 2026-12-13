/*
 * Adapted on 2026-11-28 from web/lib/intent-graph.mjs and Artex KO Plus
 * ExplorationGraph.computeLayout (web/src/components/exploration-graph.tsx
 * at 556495c, AGPL-3.0).
 */

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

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
export type IntentEdgeRelation = "scheduled" | "followed_by" | "worker";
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
  /** Only `intent_scheduled.data.prior_intent_refs` is read; every other field is ignored. */
  data?: unknown;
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
  /** Column guides in left-to-right order: 목표, 의도 1차, 워커 1차, 의도 2차, ... */
  columns: IntentLayoutColumn[];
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

const MAX_PRIOR_INTENT_REFS = 64;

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
  // The cursor is a server position, not proof that every older page has arrived.
  const seen = new Set(prevEvents.map((item) => item.seq));
  const added: IntentGraphEvent[] = [];
  let maxSeq = prevCursor;
  let trustCursor = Number.isSafeInteger(nextCursor);

  for (const item of incoming) {
    if (!item || item.run_id !== runId || !Number.isSafeInteger(item.seq) || item.seq <= 0) {
      trustCursor = false;
      continue;
    }
    if (item.seq > maxSeq) maxSeq = item.seq;
    if ((item.intent_id || item.worker_run_id) && !seen.has(item.seq)) {
      seen.add(item.seq);
      added.push(item);
    }
  }

  // Mixed batches only attest to positions explicitly observed for this run.
  const cursor = trustCursor ? Math.max(maxSeq, nextCursor) : maxSeq;
  return {
    events: added.length > 0 ? prevEvents.concat(added).sort((a, b) => a.seq - b.seq) : [...prevEvents],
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
  const objectiveId = `objective:${runId}`;

  function addEdge(source: string, target: string, relation: IntentEdgeRelation, evidence: IntentEvidenceKind): void {
    const key = `${source}>${target}`;
    const existing = edges.get(key);
    if (!existing) {
      edges.set(key, { key, source, target, relation, evidence: [evidence] });
    } else if (!existing.evidence.includes(evidence)) {
      existing.evidence.push(evidence);
    }
  }

  function addNode(id: string, kind: IntentNodeKind, label: string): Omit<IntentGraphNode, "connected"> {
    let existing = nodes.get(id);
    if (!existing) {
      existing = { id, kind, label };
      nodes.set(id, existing);
    }
    return existing;
  }

  // `intent_scheduled.data.prior_intent_refs` names the intents a follow-up builds on.
  function addPriorIntentRefs(childId: string, childRecordId: string, data: unknown): void {
    const refs = data && typeof data === "object" ? (data as { prior_intent_refs?: unknown }).prior_intent_refs : null;
    if (!Array.isArray(refs)) return;
    for (const parent of refs.slice(0, MAX_PRIOR_INTENT_REFS)) {
      if (!isRecordId(parent) || parent === childRecordId) continue;
      const parentId = `intent:${parent}`;
      addNode(parentId, "intent", parentId);
      addEdge(parentId, childId, "followed_by", "event");
    }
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
      } else if (
        edge?.relation === "followed_by" &&
        edge.source_id !== edge.target_id &&
        nodes.get(edge.source_id)?.kind === "intent" &&
        nodes.get(edge.target_id)?.kind === "intent"
      ) {
        addEdge(edge.source_id, edge.target_id, "followed_by", "state");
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
      if (intent && event.event === "intent_scheduled" && typeof event.intent_id === "string") {
        addPriorIntentRefs(intent.id, event.intent_id, event.data);
      }
    }
  }

  dropShadowedScheduledEdges(edges);
  const connected = new Set<string>();
  for (const { source, target } of edges.values()) {
    connected.add(source);
    connected.add(target);
  }
  return {
    nodes: Array.from(nodes.values(), (node) => ({ ...node, connected: connected.has(node.id) })),
    edges: Array.from(edges.values()),
  };
}

/*
 * A follow-up intent hangs off its lineage parent instead of the objective, but only when the
 * objective still reaches it: from the objective edges of intents with no lineage parent, then
 * along `followed_by`. An intent whose parents are all unreached (an event-only parent with no
 * objective edge, or a parent-only cycle in corrupt input) keeps its objective edge, so pruning
 * never disconnects a scheduled intent from the objective.
 */
function dropShadowedScheduledEdges(edges: Map<string, IntentGraphEdge>): void {
  const children = new Map<string, string[]>();
  const hasLineageParent = new Set<string>();
  for (const edge of edges.values()) {
    if (edge.relation !== "followed_by") continue;
    pushMap(children, edge.source, edge.target);
    hasLineageParent.add(edge.target);
  }
  if (hasLineageParent.size === 0) return;
  const reached = new Set<string>();
  const queue: string[] = [];
  for (const edge of edges.values()) {
    if (edge.relation === "scheduled" && !hasLineageParent.has(edge.target) && !reached.has(edge.target)) {
      reached.add(edge.target);
      queue.push(edge.target);
    }
  }
  for (let i = 0; i < queue.length; i++) {
    for (const child of children.get(queue[i]) ?? []) {
      if (reached.has(child)) continue;
      reached.add(child);
      queue.push(child);
    }
  }
  for (const [key, edge] of edges) {
    if (edge.relation === "scheduled" && hasLineageParent.has(edge.target) && reached.has(edge.target)) {
      edges.delete(key);
    }
  }
}

/*
 * Alternating vertical columns: 목표 | 의도 1차 | 워커 1차 | 의도 2차 | 워커 2차 | ...
 * Intent depth comes only from the intent lineage DAG (followed_by, cycles broken): a root intent
 * is depth 1, a follow-up of depth d is d + 1, so workers never shift intent columns. Each worker
 * column sits right after its intents' column and every worker takes its parent intent's row; an
 * intent with several workers reserves that many rows, so cards never overlap and every
 * intent -> worker edge is short and horizontal. Workers without a parent intent go to a final
 * '워커' column. A header strip on top keeps column titles clear of row-0 cards.
 */
export const GRAPH_NODE_WIDTH = 232;
/** Vertical space reserved for one card. */
export const GRAPH_NODE_HEIGHT = 160;
export const EDGE_ANCHOR_Y = 28;
/** Height of the column-title strip above the first row. */
export const GRAPH_HEADER_HEIGHT = 32;
const COL_W = 304;
const ROW_H = 184;
const PADDING = 24;
const GUTTER = (COL_W - GRAPH_NODE_WIDTH) / 2;

export type IntentColumnKind = "objective" | "intent" | "worker";

export interface IntentLayoutColumn {
  x: number;
  kind: IntentColumnKind;
  depth: number;
  label: string;
}

function pushMap<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const values = map.get(key);
  if (values) values.push(value);
  else map.set(key, [value]);
}

function nodeKind(node: { id: string; kind?: string }): IntentColumnKind {
  if (node.kind === "objective" || node.kind === "intent" || node.kind === "worker") return node.kind;
  if (node.id.startsWith("objective:")) return "objective";
  return node.id.startsWith("worker:") ? "worker" : "intent";
}

/*
 * Edges that close a cycle (only possible in corrupt input) are found by an iterative DFS in
 * node order and left out of layering, so every node still gets a finite column.
 */
function findBackEdges(order: readonly string[], successors: ReadonlyMap<string, string[]>): Set<string> {
  const visit = new Map<string, 1 | 2>();
  const back = new Set<string>();
  for (const start of order) {
    if (visit.has(start)) continue;
    visit.set(start, 1);
    const stack: [string, number][] = [[start, 0]];
    while (stack.length > 0) {
      const top = stack[stack.length - 1];
      const next = (successors.get(top[0]) ?? [])[top[1]++];
      if (next === undefined) {
        visit.set(top[0], 2);
        stack.pop();
      } else if (visit.get(next) === 1) {
        back.add(`${top[0]}>${next}`);
      } else if (!visit.has(next)) {
        visit.set(next, 1);
        stack.push([next, 0]);
      }
    }
  }
  return back;
}

export function computeIntentLayout(
  nodes: readonly { id: string; kind?: string }[],
  edges: readonly Pick<IntentGraphEdge, "source" | "target">[],
): IntentLayoutResult {
  if (nodes.length === 0) return { positions: new Map(), width: 0, height: 0, columns: [] };
  const objectives: string[] = [];
  const intents: string[] = [];
  const workers: string[] = [];
  for (const node of nodes) {
    const kind = nodeKind(node);
    if (kind === "objective") objectives.push(node.id);
    else if (kind === "worker") workers.push(node.id);
    else intents.push(node.id);
  }
  const intentIds = new Set(intents);
  const workerIds = new Set(workers);

  const allSuccessors = new Map<string, string[]>();
  const workerParent = new Map<string, string>();
  for (const edge of edges) {
    if (edge.source === edge.target || !intentIds.has(edge.source)) continue;
    if (intentIds.has(edge.target)) pushMap(allSuccessors, edge.source, edge.target);
    else if (workerIds.has(edge.target) && !workerParent.has(edge.target)) workerParent.set(edge.target, edge.source);
  }
  const back = findBackEdges(intents, allSuccessors);

  const successors = new Map<string, string[]>();
  const predecessors = new Map<string, string[]>();
  const indegree = new Map<string, number>(intents.map((id) => [id, 0]));
  for (const [source, targets] of allSuccessors) {
    for (const target of targets) {
      if (back.has(`${source}>${target}`)) continue;
      pushMap(successors, source, target);
      pushMap(predecessors, target, source);
      indegree.set(target, (indegree.get(target) ?? 0) + 1);
    }
  }

  // Longest-path depth, 0-based here (column label adds 1).
  const layer = new Map<string, number>(intents.map((id) => [id, 0]));
  const queue = intents.filter((id) => indegree.get(id) === 0);
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i];
    const current = layer.get(id) ?? 0;
    for (const target of successors.get(id) ?? []) {
      if (current + 1 > (layer.get(target) ?? 0)) layer.set(target, current + 1);
      const degree = (indegree.get(target) ?? 0) - 1;
      indegree.set(target, degree);
      if (degree === 0) queue.push(target);
    }
  }

  // Loops, not Math.max(...spread): a spread of a very wide graph overflows the call stack.
  let depthCount = 0;
  for (const value of layer.values()) if (value + 1 > depthCount) depthCount = value + 1;
  const intentColumns: string[][] = Array.from({ length: depthCount }, () => []);
  for (const id of intents) intentColumns[layer.get(id) ?? 0].push(id);

  // Barycentre sweeps over the intent columns; rank is centred per column.
  const rank = new Map<string, number>();
  const updateRanks = (ids: string[]): void => {
    ids.forEach((id, i) => {
      rank.set(id, i - (ids.length - 1) / 2);
    });
  };
  intentColumns.forEach(updateRanks);
  function sweep(direction: 1 | -1): void {
    const reference = direction === 1 ? predecessors : successors;
    const start = direction === 1 ? 1 : intentColumns.length - 2;
    const end = direction === 1 ? intentColumns.length : -1;
    for (let column = start; column !== end; column += direction) {
      const scored = intentColumns[column].map((id, i) => {
        const adjacent = (reference.get(id) ?? []).map((neighbor) => rank.get(neighbor) ?? 0);
        const bary = adjacent.length > 0 ? adjacent.reduce((a, b) => a + b, 0) / adjacent.length : (rank.get(id) ?? 0);
        return { id, bary, i };
      });
      scored.sort((a, b) => a.bary - b.bary || a.i - b.i);
      intentColumns[column] = scored.map(({ id }) => id);
      updateRanks(intentColumns[column]);
    }
  }
  // Sweeps need two intent columns; 0 or 1 (objective-only, orphan-worker-only) have nothing to order.
  if (intentColumns.length > 1) {
    for (let i = 0; i < 4; i++) {
      sweep(1);
      sweep(-1);
    }
  }

  const workersOf = new Map<string, string[]>();
  const orphans: string[] = [];
  for (const id of workers) {
    const parent = workerParent.get(id);
    if (parent === undefined) orphans.push(id);
    else pushMap(workersOf, parent, id);
  }
  // Rows each intent column needs: an intent reserves one row per worker (at least one).
  const span = (id: string): number => {
    const count = workersOf.get(id)?.length ?? 0;
    return count > 1 ? count : 1;
  };
  const columnRows = intentColumns.map((ids) => {
    let rows = 0;
    for (const id of ids) rows += span(id);
    return rows;
  });
  let maxRows = Math.max(objectives.length, orphans.length);
  for (const rows of columnRows) if (rows > maxRows) maxRows = rows;
  const top = PADDING + GRAPH_HEADER_HEIGHT;
  const startY = (rows: number): number => top + ((maxRows - rows) * ROW_H) / 2;

  const positions = new Map<string, IntentNodePosition>();
  const columns: IntentLayoutColumn[] = [];
  const addColumn = (kind: IntentColumnKind, depth: number, label: string): number => {
    const x = PADDING + columns.length * COL_W;
    columns.push({ x, kind, depth, label });
    return x;
  };
  const stack = (ids: string[], x: number): void => {
    const y0 = startY(ids.length);
    ids.forEach((id, i) => {
      positions.set(id, { x, y: y0 + i * ROW_H });
    });
  };
  if (objectives.length > 0) stack(objectives, addColumn("objective", 0, "목표"));
  intentColumns.forEach((ids, index) => {
    const depth = index + 1;
    const intentX = addColumn("intent", depth, `의도 ${depth}차`);
    const hasWorkers = ids.some((id) => workersOf.has(id));
    const workerX = hasWorkers ? addColumn("worker", depth, `워커 ${depth}차`) : 0;
    let y = startY(columnRows[index]);
    for (const id of ids) {
      positions.set(id, { x: intentX, y });
      (workersOf.get(id) ?? []).forEach((workerId, row) => {
        positions.set(workerId, { x: workerX, y: y + row * ROW_H });
      });
      y += span(id) * ROW_H;
    }
  });
  if (orphans.length > 0) stack(orphans, addColumn("worker", 0, "워커"));

  return {
    positions,
    columns,
    width: (columns.length - 1) * COL_W + GRAPH_NODE_WIDTH + PADDING * 2,
    height: top + maxRows * ROW_H + PADDING,
  };
}

/*
 * SVG path from the right edge of `from` to the left edge of `to`.
 * - Adjacent columns (objective -> intent, intent -> worker): one cubic Bezier, horizontal when
 *   the rows match.
 * - A longer forward jump (intent -> follow-up intent across other columns) leaves through the
 *   gutter, runs along a horizontal corridor and enters the target through the gutter before it.
 *   Given `cards` (every laid-out card position), the corridor is the free y nearest the row gap
 *   below the source that clears every card it passes over; columns are centred independently,
 *   so their row gaps need not line up and the corridor may fall below the lowest such card
 *   (always inside the layout's bottom padding). Without `cards`, the row gap is used as is.
 * - A backwards edge (a broken cycle) loops below both cards.
 */
export function intentEdgePath(
  from: IntentNodePosition,
  to: IntentNodePosition,
  _relation?: string,
  cards?: Iterable<IntentNodePosition>,
): string {
  const startX = from.x + GRAPH_NODE_WIDTH;
  const startY = from.y + EDGE_ANCHOR_Y;
  const endY = to.y + EDGE_ANCHOR_Y;
  if (to.x > startX) {
    if (to.x - startX <= GUTTER * 2 + 1) {
      const handle = Math.max(24, (to.x - startX) / 2);
      return `M ${startX},${startY} C ${startX + handle},${startY} ${to.x - handle},${endY} ${to.x},${endY}`;
    }
    const outX = startX + GUTTER;
    const inX = to.x - GUTTER;
    const laneY = corridorY(from.y + ROW_H - 12, outX, inX, cards);
    return `M ${startX},${startY} C ${outX},${startY} ${startX},${laneY} ${outX},${laneY} L ${inX},${laneY} C ${to.x},${laneY} ${inX},${endY} ${to.x},${endY}`;
  }
  const loopY = Math.max(startY, endY) + ROW_H / 2;
  return `M ${startX},${startY} C ${startX + 120},${loopY} ${to.x - 120},${loopY} ${to.x},${endY}`;
}

const CORRIDOR_MARGIN = 8;

/*
 * Free y nearest `preferred` for a horizontal run from `left` to `right` that crosses no card.
 * Only cards overlapping the run's x-range block it, each as [top - margin, bottom + margin]; a y
 * on an interval's edge counts as free. O(k) when the preferred row gap is clear, otherwise
 * O(k log k): the blocked intervals are sorted and merged (strict overlap only, so a point where
 * two intervals just touch stays free) and the nearest merged edge at or below the title strip
 * wins, ties going to the lower one. Nothing below the lowest card blocks, so its edge is always
 * a valid fallback.
 */
function corridorY(preferred: number, left: number, right: number, cards?: Iterable<IntentNodePosition>): number {
  if (!cards) return preferred;
  const blocked: [number, number][] = [];
  let preferredClear = true;
  for (const card of cards) {
    if (card.x + GRAPH_NODE_WIDTH <= left || card.x >= right) continue;
    const top = card.y - CORRIDOR_MARGIN;
    const bottom = card.y + GRAPH_NODE_HEIGHT + CORRIDOR_MARGIN;
    blocked.push([top, bottom]);
    if (preferred > top && preferred < bottom) preferredClear = false;
  }
  // Never route through the column-title strip.
  const ceiling = PADDING + GRAPH_HEADER_HEIGHT;
  if (preferredClear && (blocked.length === 0 || preferred >= ceiling)) return preferred;

  blocked.sort((a, b) => a[0] - b[0]);
  const merged: [number, number][] = [];
  for (const [top, bottom] of blocked) {
    const last = merged[merged.length - 1];
    if (last && top < last[1]) {
      if (bottom > last[1]) last[1] = bottom;
    } else {
      merged.push([top, bottom]);
    }
  }
  let best = merged[merged.length - 1][1];
  for (const [top, bottom] of merged) {
    for (const y of [top, bottom]) {
      if (y < ceiling) continue;
      const distance = Math.abs(y - preferred);
      const bestDistance = Math.abs(best - preferred);
      if (distance < bestDistance || (distance === bestDistance && y < best)) best = y;
    }
  }
  return best;
}

export interface IntentLineageFocus {
  nodes: Set<string>;
  edges: Set<string>;
}

/*
 * Upstream and downstream closure of one node over every recorded edge, for highlighting
 * a selected card's lineage. Returns node IDs and edge keys.
 */
export function collectLineage(
  edges: readonly Pick<IntentGraphEdge, "key" | "source" | "target">[],
  nodeId: string,
): IntentLineageFocus {
  type FocusEdge = Pick<IntentGraphEdge, "key" | "source" | "target">;
  const outgoing = new Map<string, FocusEdge[]>();
  const incoming = new Map<string, FocusEdge[]>();
  for (const edge of edges) {
    pushMap(outgoing, edge.source, edge);
    pushMap(incoming, edge.target, edge);
  }
  const nodeIds = new Set([nodeId]);
  const edgeKeys = new Set<string>();
  const walks: [Map<string, FocusEdge[]>, "source" | "target"][] = [
    [outgoing, "target"],
    [incoming, "source"],
  ];
  for (const [map, next] of walks) {
    const seen = new Set([nodeId]);
    const queue = [nodeId];
    for (let i = 0; i < queue.length; i++) {
      for (const edge of map.get(queue[i]) ?? []) {
        edgeKeys.add(edge.key);
        const id = edge[next];
        nodeIds.add(id);
        if (!seen.has(id)) {
          seen.add(id);
          queue.push(id);
        }
      }
    }
  }
  return { nodes: nodeIds, edges: edgeKeys };
}

/*
 * Status line above the canvas. It states only what was recorded: the number of `followed_by`
 * links, or that none were recorded. It never claims objective edges, because an event-only
 * graph (state unpublished) has no objective node at all.
 */
export function lineageSummary(edges: readonly Pick<IntentGraphEdge, "relation">[]): string {
  let count = 0;
  for (const { relation } of edges) {
    if (relation === "followed_by") count++;
  }
  return count > 0
    ? `후속 의도 연결(followed_by) ${count}개. 카드를 누르면 선행·후속 리니지를 강조합니다.`
    : "기록된 후속 의도 연결(followed_by)이 없습니다.";
}
