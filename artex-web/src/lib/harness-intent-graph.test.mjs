import {
  buildIntentGraph,
  computeIntentLayout,
  createInFlightGuard,
  GRAPH_NODE_WIDTH,
  isIntentGraphState,
  isLiveRunStatus,
  mergeIntentEventBatch,
} from "./harness-intent-graph.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("isLiveRunStatus identifies active non-terminal statuses", () => {
  assert.equal(isLiveRunStatus("queued"), true);
  assert.equal(isLiveRunStatus("running"), true);
  assert.equal(isLiveRunStatus("cancel_requested"), true);
  assert.equal(isLiveRunStatus("pause_requested"), true);
  assert.equal(isLiveRunStatus("paused"), true);
  assert.equal(isLiveRunStatus("completed"), false);
  assert.equal(isLiveRunStatus("cancelled"), false);
  assert.equal(isLiveRunStatus("failed"), false);
  assert.equal(isLiveRunStatus(null), false);
});

test("buildIntentGraph merges state nodes/edges/summaries with live events and filters foreign runs", () => {
  const state = {
    run_id: "run-1",
    nodes: [
      { node_id: "objective:run-1", kind: "objective" },
      { node_id: "intent:i-1", kind: "intent" },
      { node_id: "intent:i-2", kind: "intent" },
      { node_id: "asset:secret-url", kind: "asset" },
    ],
    edges: [
      { source_id: "objective:run-1", target_id: "intent:i-1", relation: "scheduled" },
      { source_id: "objective:run-1", target_id: "asset:secret-url", relation: "scheduled" },
    ],
    summaries: [{ intent_id: "i-1", worker_run_id: "w-1", round_index: 1, stop_reason: "completed" }],
  };
  const events = [
    { seq: 1, run_id: "run-1", event: "intent_started", intent_id: "i-1", worker_run_id: "w-1" },
    { seq: 2, run_id: "run-1", event: "intent_completed", intent_id: "i-1", worker_run_id: "w-1" },
    { seq: 3, run_id: "other-run", event: "intent_started", intent_id: "i-foreign", worker_run_id: "w-foreign" },
  ];

  assert.equal(isIntentGraphState(state, "run-1"), true);
  assert.equal(isIntentGraphState(state, "other-run"), false);

  const graph = buildIntentGraph("run-1", state, events);
  assert.deepEqual(
    graph.nodes.map((n) => n.id),
    ["objective:run-1", "intent:i-1", "intent:i-2", "worker:w-1"],
  );
  const i1 = graph.nodes.find((n) => n.id === "intent:i-1");
  const i2 = graph.nodes.find((n) => n.id === "intent:i-2");
  const w1 = graph.nodes.find((n) => n.id === "worker:w-1");
  assert.deepEqual(i1?.lastEvent, { kind: "intent_completed", seq: 2 });
  assert.equal(i2?.connected, false);
  assert.deepEqual(w1?.summary, { stopReason: "completed", roundIndex: 1 });

  const workerEdge = graph.edges.find((e) => e.key === "intent:i-1>worker:w-1");
  assert.deepEqual(workerEdge?.evidence, ["summary", "event"]);
});

test("buildIntentGraph builds event-only pairs when state is unpublished without inventing objective edges", () => {
  const graph = buildIntentGraph("run-2", null, [
    { seq: 5, run_id: "run-2", event: "intent_started", intent_id: "i-live", worker_run_id: "w-live" },
  ]);
  assert.deepEqual(
    graph.nodes.map((n) => n.id),
    ["intent:i-live", "worker:w-live"],
  );
  assert.equal(graph.edges.length, 1);
  assert.equal(graph.edges[0].relation, "worker");
  assert.deepEqual(graph.edges[0].evidence, ["event"]);
  assert.equal(graph.nodes[1].eventPair, true);
});

test("computeIntentLayout handles empty graphs and places 3-layer graphs left-to-right", () => {
  const empty = computeIntentLayout([], []);
  assert.equal(empty.positions.size, 0);
  assert.equal(empty.width, 0);
  assert.equal(empty.height, 0);

  const graph = buildIntentGraph(
    "run-3",
    {
      run_id: "run-3",
      nodes: [
        { node_id: "objective:run-3", kind: "objective" },
        { node_id: "intent:i-1", kind: "intent" },
      ],
      edges: [{ source_id: "objective:run-3", target_id: "intent:i-1", relation: "scheduled" }],
      summaries: [{ intent_id: "i-1", worker_run_id: "w-1", round_index: 0, stop_reason: "completed" }],
    },
    [],
  );
  const layout = computeIntentLayout(graph.nodes, graph.edges);
  const objPos = layout.positions.get("objective:run-3");
  const intentPos = layout.positions.get("intent:i-1");
  const workerPos = layout.positions.get("worker:w-1");
  assert.ok(objPos && intentPos && workerPos);
  assert.ok(objPos.x < intentPos.x && intentPos.x < workerPos.x);
  assert.ok(layout.width >= workerPos.x + GRAPH_NODE_WIDTH);
});

test("mergeIntentEventBatch commits atomically, filters unrelated/foreign events, and deduplicates", () => {
  const initial = [{ seq: 1, run_id: "run-1", event: "intent_started", intent_id: "i-1", worker_run_id: "w-1" }];
  const incoming = [
    { seq: 1, run_id: "run-1", event: "intent_started", intent_id: "i-1", worker_run_id: "w-1" },
    { seq: 2, run_id: "run-1", event: "engine_heartbeat" },
    { seq: 3, run_id: "other-run", event: "intent_started", intent_id: "i-x", worker_run_id: "w-x" },
    { seq: 4, run_id: "run-1", event: "intent_completed", intent_id: "i-1", worker_run_id: "w-1" },
    { seq: 4, run_id: "run-1", event: "intent_completed", intent_id: "i-1", worker_run_id: "w-1" },
  ];
  const merged = mergeIntentEventBatch(initial, 1, incoming, 4, "run-1");
  assert.equal(merged.cursor, 4);
  assert.equal(merged.added, 1);
  assert.equal(merged.events.length, 2);
  assert.equal(merged.events[1].seq, 4);
  // Original array was not mutated
  assert.equal(initial.length, 1);
});

test("buildIntentGraph marks conflicting worker summaries null, rejects malformed IDs, and lays out 2-column event graphs", () => {
  const graph = buildIntentGraph(
    "run-4",
    {
      run_id: "run-4",
      nodes: [
        { node_id: "objective:run-4", kind: "objective" },
        { node_id: "intent:", kind: "intent" },
        { node_id: "intent:../bad", kind: "intent" },
      ],
      edges: [],
      summaries: [
        { intent_id: "i-1", worker_run_id: "w-1", round_index: 0, stop_reason: "completed" },
        { intent_id: "i-1", worker_run_id: "w-1", round_index: 1, stop_reason: "timeout" },
      ],
    },
    [{ seq: 1, run_id: "run-4", event: "intent_started", intent_id: "i-2", worker_run_id: "w-2" }],
  );
  assert.equal(
    graph.nodes.some((n) => n.id === "intent:" || n.id === "intent:../bad"),
    false,
  );
  const w1 = graph.nodes.find((n) => n.id === "worker:w-1");
  assert.equal(w1?.summary, null);

  const eventOnly = buildIntentGraph("run-5", null, [
    { seq: 1, run_id: "run-5", event: "intent_started", intent_id: "i-2", worker_run_id: "w-2" },
  ]);
  const layout = computeIntentLayout(eventOnly.nodes, eventOnly.edges);
  const iPos = layout.positions.get("intent:i-2");
  const wPos = layout.positions.get("worker:w-2");
  assert.ok(iPos && wPos && iPos.x < wPos.x);
});

test("createInFlightGuard allows remount fetch immediately after StrictMode abort and isolates stale leave()", () => {
  const guard = createInFlightGuard();
  const c1 = new AbortController();
  guard.mount(c1);
  assert.equal(guard.tryEnter(true), c1);

  // StrictMode cleanup aborts c1 and remounts c2 before c1's finally runs.
  guard.unmount(c1);
  c1.abort();
  const c2 = new AbortController();
  guard.mount(c2);

  // Remount's initial fetch enters immediately on c2.
  assert.equal(guard.tryEnter(true), c2);

  // While c2 is in-flight, a manual refresh queues one follow-up on c2.
  assert.equal(guard.tryEnter(true), null);

  // Stale c1 finally runs: must NOT clear c2's ownership or consume c2's pending flag.
  assert.equal(guard.leave(c1), false);

  // When c2 finishes, it consumes the queued follow-up once.
  assert.equal(guard.leave(c2), true);
  assert.equal(guard.tryEnter(false), c2);
  assert.equal(guard.leave(c2), false);
});
