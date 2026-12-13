import {
  buildIntentGraph,
  collectLineage,
  computeIntentLayout,
  createInFlightGuard,
  GRAPH_HEADER_HEIGHT,
  GRAPH_NODE_HEIGHT,
  GRAPH_NODE_WIDTH,
  intentEdgePath,
  isIntentGraphState,
  isLiveRunStatus,
  lineageSummary,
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
  assert.ok(objPos.x < intentPos.x);
  assert.ok(intentPos.x < workerPos.x);
  assert.equal(workerPos.y, intentPos.y);
  assertColumns(graph.nodes, graph.edges, layout);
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

test("late, overlapping and repeated pages preserve lineage and the latest event", () => {
  const root = { seq: 1, run_id: "run", event: "intent_scheduled", intent_id: "root" };
  const child = { ...root, seq: 3, intent_id: "child", data: { prior_intent_refs: ["root"] } };
  const done = { ...child, seq: 20, event: "intent_completed", data: undefined };
  const early = [[root, child], 10];
  const late = [[done], 20];
  const expected = buildIntentGraph("run", null, [root, child, done]);
  assert.deepEqual(edgeTriples(expected), [["intent:root", "intent:child", "followed_by"]]);
  for (const pages of [[early, late], [late, early], [late, late, early], [[[done, child], 20], early]]) {
    let state = { events: [], cursor: 0 };
    for (const [events, cursor] of pages) {
      state = mergeIntentEventBatch(state.events, state.cursor, events, cursor, "run");
    }
    assert.equal(state.cursor, 20);
    assert.deepEqual(state.events, [root, child, done]);
    assert.deepEqual(buildIntentGraph("run", null, state.events), expected);
  }
});

test("only pages for this run advance the cursor, including non-intent activity", () => {
  const beat = { seq: 8, run_id: "run", event: "heartbeat" };
  const other = { seq: 99, run_id: "other", event: "intent_started", intent_id: "x" };
  const merge = (events, cursor) => mergeIntentEventBatch([], 5, events, cursor, "run");
  assert.deepEqual(merge([other], 99), { cursor: 5, events: [], added: 0 });
  assert.equal(merge([beat, other], 99).cursor, 8);
  assert.deepEqual(merge([beat], 10), { cursor: 10, events: [], added: 0 });
  assert.equal(merge([], 10).cursor, 10);
  assert.equal(merge([], 5).cursor, 5);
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
  assert.ok(iPos && wPos && iPos.x < wPos.x && wPos.y === iPos.y);
  assertColumns(eventOnly.nodes, eventOnly.edges, layout);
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

const lineageState = (runId, intents, edges, summaries = []) => ({
  run_id: runId,
  nodes: [
    { node_id: `objective:${runId}`, kind: "objective" },
    ...intents.map((id) => ({ node_id: `intent:${id}`, kind: "intent" })),
  ],
  edges: [
    ...intents.map((id) => ({ source_id: `objective:${runId}`, target_id: `intent:${id}`, relation: "scheduled" })),
    ...edges.map(([source, target]) => ({
      source_id: `intent:${source}`,
      target_id: `intent:${target}`,
      relation: "followed_by",
    })),
  ],
  summaries,
});
const edgeTriples = (graph) => graph.edges.map(({ source, target, relation }) => [source, target, relation]);
const assertAllPlaced = (graph, layout) => {
  assert.equal(layout.positions.size, graph.nodes.length);
  for (const { id } of graph.nodes) {
    const pos = layout.positions.get(id);
    assert.ok(pos && Number.isFinite(pos.x) && Number.isFinite(pos.y), id);
  }
  assert.equal(new Set(Array.from(layout.positions.values(), ({ x, y }) => `${x},${y}`)).size, graph.nodes.length);
};

test("followed_by state edges form a multi-hop lineage DAG laid out in strictly increasing columns", () => {
  const graph = buildIntentGraph(
    "run-6",
    lineageState(
      "run-6",
      ["root", "child", "grandchild"],
      [
        ["root", "child"],
        ["child", "grandchild"],
        ["child", "child"],
        ["child", "missing"],
      ],
      [{ intent_id: "grandchild", worker_run_id: "w-gc", round_index: 2, stop_reason: "completed" }],
    ),
    [],
  );
  assert.deepEqual(edgeTriples(graph), [
    ["objective:run-6", "intent:root", "scheduled"],
    ["intent:root", "intent:child", "followed_by"],
    ["intent:child", "intent:grandchild", "followed_by"],
    ["intent:grandchild", "worker:w-gc", "worker"],
  ]);
  assert.deepEqual(graph.edges[1].evidence, ["state"]);
  assert.equal(
    graph.nodes.some((n) => n.id === "intent:missing"),
    false,
  );
  const layout = computeIntentLayout(graph.nodes, graph.edges);
  assertAllPlaced(graph, layout);
  const x = (id) => layout.positions.get(id).x;
  assert.ok(x("objective:run-6") < x("intent:root"));
  assert.ok(x("intent:root") < x("intent:child"));
  assert.ok(x("intent:child") < x("intent:grandchild"));
  assert.ok(x("intent:grandchild") < x("worker:w-gc"));
  assertColumns(graph.nodes, graph.edges, layout);
});

test("prior_intent_refs on live intent_scheduled events build followed_by edges without published state", () => {
  const events = [
    { seq: 1, run_id: "run-7", event: "intent_scheduled", intent_id: "root" },
    { seq: 2, run_id: "run-7", event: "intent_scheduled", intent_id: "child", data: { prior_intent_refs: ["root"] } },
    {
      seq: 3,
      run_id: "run-7",
      event: "intent_scheduled",
      intent_id: "gc",
      data: { prior_intent_refs: ["child", "late"] },
    },
    { seq: 4, run_id: "other", event: "intent_scheduled", intent_id: "gc", data: { prior_intent_refs: ["foreign"] } },
    { seq: 5, run_id: "run-7", event: "intent_started", intent_id: "gc", worker_run_id: "w-gc" },
  ];
  const merged = mergeIntentEventBatch([], 0, events, 5, "run-7");
  assert.equal(merged.events[1].data.prior_intent_refs[0], "root");
  const graph = buildIntentGraph("run-7", null, merged.events);
  assert.deepEqual(edgeTriples(graph), [
    ["intent:root", "intent:child", "followed_by"],
    ["intent:child", "intent:gc", "followed_by"],
    ["intent:late", "intent:gc", "followed_by"],
    ["intent:gc", "worker:w-gc", "worker"],
  ]);
  assert.ok(graph.edges.every(({ evidence }) => evidence.length === 1 && evidence[0] === "event"));
  assert.equal(
    graph.nodes.some((n) => n.id === "intent:foreign"),
    false,
  );
  const layout = computeIntentLayout(graph.nodes, graph.edges);
  assertAllPlaced(graph, layout);
  const x = (id) => layout.positions.get(id).x;
  assert.ok(
    x("intent:root") < x("intent:child") && x("intent:child") < x("intent:gc") && x("intent:gc") < x("worker:w-gc"),
  );

  const both = buildIntentGraph(
    "run-7",
    lineageState("run-7", ["root", "child"], [["root", "child"]]),
    events.slice(0, 2),
  );
  assert.deepEqual(
    both.edges.map(({ key, evidence }) => [key, evidence]),
    [
      ["objective:run-7>intent:root", ["state"]],
      ["intent:root>intent:child", ["state", "event"]],
    ],
  );
});

test("self-referencing and malformed prior_intent_refs are rejected without leaking values", () => {
  const secret = "PRIVATE SYNTHETIC TEXT";
  const graph = buildIntentGraph("run-8", lineageState("run-8", ["root", "child"], []), [
    {
      seq: 1,
      run_id: "run-8",
      event: "intent_scheduled",
      intent_id: "child",
      data: { prior_intent_refs: ["child", "../root", "a b", "x".repeat(65), 3, null, { id: "root" }, secret] },
    },
    { seq: 2, run_id: "run-8", event: "intent_scheduled", intent_id: "child", data: { prior_intent_refs: "root" } },
    { seq: 3, run_id: "run-8", event: "intent_started", intent_id: "child", data: { prior_intent_refs: ["root"] } },
    { seq: 4, run_id: "run-8", event: "intent_scheduled", intent_id: "../x", data: { prior_intent_refs: ["root"] } },
  ]);
  assert.deepEqual(edgeTriples(graph), [
    ["objective:run-8", "intent:root", "scheduled"],
    ["objective:run-8", "intent:child", "scheduled"],
  ]);
  assert.equal(JSON.stringify(graph).includes(secret), false);
});

test("a followed_by cycle neither crashes the layout nor drops nodes or every incoming edge", () => {
  const isolated = buildIntentGraph(
    "run-9",
    lineageState(
      "run-9",
      ["a", "b"],
      [
        ["a", "b"],
        ["b", "a"],
      ],
    ),
    [],
  );
  assert.deepEqual(
    isolated.edges.filter((e) => e.relation === "scheduled").map((e) => e.target),
    ["intent:a", "intent:b"],
  );
  assertAllPlaced(isolated, computeIntentLayout(isolated.nodes, isolated.edges));

  const rooted = buildIntentGraph(
    "run-9",
    lineageState(
      "run-9",
      ["root", "a", "b"],
      [
        ["root", "a"],
        ["a", "b"],
        ["b", "a"],
      ],
    ),
    [],
  );
  assert.deepEqual(
    rooted.edges.filter((e) => e.relation === "scheduled").map((e) => e.target),
    ["intent:root"],
  );
  const layout = computeIntentLayout(rooted.nodes, rooted.edges);
  assertAllPlaced(rooted, layout);
  const back = intentEdgePath(layout.positions.get("intent:b"), layout.positions.get("intent:a"));
  assert.ok(!back.includes("NaN"));

  const focus = collectLineage(rooted.edges, "intent:a");
  assert.ok(focus.nodes.has("objective:run-9") && focus.nodes.has("intent:b"));
  assert.ok(focus.edges.has("intent:b>intent:a"));
});

test("an event-only lineage parent with no objective path keeps the scheduled child's objective edge", () => {
  const graph = buildIntentGraph("run-10", lineageState("run-10", ["root", "child", "both"], []), [
    { seq: 1, run_id: "run-10", event: "intent_scheduled", intent_id: "child", data: { prior_intent_refs: ["ghost"] } },
    {
      seq: 2,
      run_id: "run-10",
      event: "intent_scheduled",
      intent_id: "both",
      data: { prior_intent_refs: ["ghost", "root"] },
    },
  ]);
  assert.deepEqual(edgeTriples(graph), [
    ["objective:run-10", "intent:root", "scheduled"],
    ["objective:run-10", "intent:child", "scheduled"],
    ["intent:ghost", "intent:child", "followed_by"],
    ["intent:ghost", "intent:both", "followed_by"],
    ["intent:root", "intent:both", "followed_by"],
  ]);
  assertAllPlaced(graph, computeIntentLayout(graph.nodes, graph.edges));
});

test("computeIntentLayout handles a 200k-wide layer without a spread call-stack overflow", () => {
  const count = 200_000;
  const nodes = [{ id: "objective:wide" }];
  const edges = [];
  for (let i = 0; i < count; i++) {
    nodes.push({ id: `intent:i-${i}` });
    edges.push({ source: "objective:wide", target: `intent:i-${i}` });
  }
  const layout = computeIntentLayout(nodes, edges);
  assert.equal(layout.positions.size, count + 1);
  assert.ok(Number.isFinite(layout.height) && layout.height > count * 100);
});

test("lineageSummary never claims objective edges for an event-only graph", () => {
  const eventOnly = buildIntentGraph("run-11", null, [
    { seq: 1, run_id: "run-11", event: "intent_started", intent_id: "i-live", worker_run_id: "w-live" },
  ]);
  assert.equal(
    eventOnly.nodes.some((n) => n.kind === "objective"),
    false,
  );
  const note = lineageSummary(eventOnly.edges);
  assert.equal(note, "기록된 후속 의도 연결(followed_by)이 없습니다.");
  assert.doesNotMatch(note, /목표|objective/);
  const chained = buildIntentGraph("run-11", null, [
    { seq: 1, run_id: "run-11", event: "intent_scheduled", intent_id: "child", data: { prior_intent_refs: ["root"] } },
  ]);
  assert.match(lineageSummary(chained.edges), /^후속 의도 연결\(followed_by\) 1개\./);
});

test("columns alternate objective, intent and worker by depth, with each worker on its parent's row", () => {
  const summary = (intent_id, worker_run_id) => ({
    intent_id,
    worker_run_id,
    round_index: 0,
    stop_reason: "completed",
  });
  const graph = buildIntentGraph(
    "run-12",
    lineageState(
      "run-12",
      ["root", "a", "b", "c"],
      [
        ["root", "a"],
        ["root", "b"],
        ["a", "c"],
      ],
      [summary("b", "w-b"), summary("a", "w-a"), summary("root", "w-root"), summary("b", "w-b2"), summary("c", "w-c")],
    ),
    [],
  );
  const layout = computeIntentLayout(graph.nodes, graph.edges);
  assertColumns(graph.nodes, graph.edges, layout);
  assert.deepEqual(
    layout.columns.map(({ label }) => label),
    ["목표", "의도 1차", "워커 1차", "의도 2차", "워커 2차", "의도 3차", "워커 3차"],
  );
  const pos = (id) => layout.positions.get(id);
  const chain = [
    "objective:run-12",
    "intent:root",
    "worker:w-root",
    "intent:a",
    "worker:w-a",
    "intent:c",
    "worker:w-c",
  ];
  for (let i = 1; i < chain.length; i++) assert.ok(pos(chain[i - 1]).x < pos(chain[i]).x, chain[i]);
  assert.equal(pos("worker:w-root").y, pos("intent:root").y);
  assert.equal(pos("worker:w-a").y, pos("intent:a").y);
  // b has two workers: the first shares its row, the second takes the row it reserved below.
  const bWorkers = [pos("worker:w-b").y, pos("worker:w-b2").y].sort((p, q) => p - q);
  assert.equal(bWorkers[0], pos("intent:b").y);
  assert.ok(bWorkers[1] - bWorkers[0] >= GRAPH_NODE_HEIGHT);
  const flat = intentEdgePath(pos("intent:root"), pos("worker:w-root"), "worker")
    .match(/-?[\d.]+/g)
    .map(Number);
  assert.equal(flat[1], flat[flat.length - 1]);
  assert.match(intentEdgePath(pos("intent:root"), pos("intent:a"), "followed_by"), / L /);
});

test("an event-only graph starts at 의도 1차 and an orphan worker gets a final 워커 column", () => {
  const graph = buildIntentGraph("run-13", null, [
    { seq: 1, run_id: "run-13", event: "intent_scheduled", intent_id: "root" },
    { seq: 2, run_id: "run-13", event: "intent_scheduled", intent_id: "child", data: { prior_intent_refs: ["root"] } },
    { seq: 3, run_id: "run-13", event: "intent_started", intent_id: "child", worker_run_id: "w-child" },
    { seq: 4, run_id: "run-13", event: "worker_event", worker_run_id: "w-orphan" },
  ]);
  const layout = computeIntentLayout(graph.nodes, graph.edges);
  assertColumns(graph.nodes, graph.edges, layout);
  assert.deepEqual(
    layout.columns.map(({ label }) => label),
    ["의도 1차", "의도 2차", "워커 2차", "워커"],
  );
  assert.equal(layout.positions.get("worker:w-child").y, layout.positions.get("intent:child").y);
});

test("an intent-only graph adds no worker column and keeps a header strip above row 0", () => {
  const layout = computeIntentLayout(
    [
      { id: "objective:o", kind: "objective" },
      { id: "intent:i", kind: "intent" },
    ],
    [{ source: "objective:o", target: "intent:i", relation: "scheduled" }],
  );
  assert.deepEqual(
    layout.columns.map(({ kind, label }) => [kind, label]),
    [
      ["objective", "목표"],
      ["intent", "의도 1차"],
    ],
  );
  for (const { y } of layout.positions.values()) assert.ok(y >= 24 + GRAPH_HEADER_HEIGHT);
});

test("a multi-column edge routes in a corridor that clears every intervening card", () => {
  const summary = (intent_id, worker_run_id) => ({
    intent_id,
    worker_run_id,
    round_index: 0,
    stop_reason: "completed",
  });
  const graph = buildIntentGraph(
    "run-14",
    lineageState(
      "run-14",
      ["a", "b", "c"],
      [
        ["a", "b"],
        ["b", "c"],
        ["a", "c"],
      ],
      [summary("b", "w-b1"), summary("b", "w-b2")],
    ),
    [],
  );
  const layout = computeIntentLayout(graph.nodes, graph.edges);
  assertColumns(graph.nodes, graph.edges, layout);
  const cards = Array.from(layout.positions.values());
  const pos = (id) => layout.positions.get(id);
  const skip = intentEdgePath(pos("intent:a"), pos("intent:c"), "followed_by", cards);
  // The old row-gap corridor ran straight through b's second worker card.
  assert.notDeepEqual(
    cardsCrossed(intentEdgePath(pos("intent:a"), pos("intent:c"), "followed_by"), layout, ["intent:a", "intent:c"]),
    [],
  );
  assert.deepEqual(cardsCrossed(skip, layout, ["intent:a", "intent:c"]), []);
  for (const { source, target, relation } of graph.edges) {
    assert.deepEqual(
      cardsCrossed(intentEdgePath(pos(source), pos(target), relation, cards), layout, [source, target]),
      [],
      `${source}>${target}`,
    );
  }
  for (const { y } of pathPoints(skip)) assert.ok(y > 0 && y < layout.height);
});

test("graphs with no intent (objective-only, orphan-worker-only, both) lay out without crashing", () => {
  for (const [graph, labels] of [
    [
      buildIntentGraph("run-15", {
        run_id: "run-15",
        nodes: [{ node_id: "objective:run-15", kind: "objective" }],
        edges: [],
        summaries: [],
      }),
      ["목표"],
    ],
    [
      buildIntentGraph("run-15", null, [
        { seq: 1, run_id: "run-15", event: "worker_event", worker_run_id: "w-orphan" },
      ]),
      ["워커"],
    ],
    [
      buildIntentGraph("run-15", {
        run_id: "run-15",
        nodes: [{ node_id: "objective:run-15", kind: "objective" }],
        edges: [],
        summaries: [{ intent_id: "", worker_run_id: "w-orphan", round_index: 0, stop_reason: "completed" }],
      }),
      ["목표", "워커"],
    ],
  ]) {
    const layout = computeIntentLayout(graph.nodes, graph.edges);
    assert.deepEqual(
      layout.columns.map(({ label }) => label),
      labels,
    );
    assert.equal(layout.positions.size, graph.nodes.length);
    for (const { x, y } of layout.positions.values()) assert.ok(Number.isFinite(x) && Number.isFinite(y));
    assert.ok(Number.isFinite(layout.width) && Number.isFinite(layout.height) && layout.width > 0);
    assertColumns(graph.nodes, graph.edges, layout);
  }
});

// The pre-optimisation corridor search, kept as the reference for the nearest-corridor contract.
function referenceCorridor(preferred, left, right, cards) {
  const blocked = [];
  for (const card of cards) {
    if (card.x + GRAPH_NODE_WIDTH <= left || card.x >= right) continue;
    blocked.push([card.y - 8, card.y + GRAPH_NODE_HEIGHT + 8]);
  }
  if (blocked.length === 0) return preferred;
  const isFree = (y) => blocked.every(([top, bottom]) => y <= top || y >= bottom);
  let best = Math.max(...blocked.map(([, bottom]) => bottom));
  for (const y of [preferred, ...blocked.flat()]) {
    if (y >= 24 + GRAPH_HEADER_HEIGHT && isFree(y) && Math.abs(y - preferred) < Math.abs(best - preferred)) best = y;
  }
  return { best, isFree };
}

const laneOf = (d) => Number(/ L [\d.-]+,([\d.-]+)/.exec(d)[1]);

test("the corridor search matches the exhaustive nearest free corridor on random card sets", () => {
  let seed = 7;
  const random = () => {
    seed = (seed * 1103515245 + 12345) % 2 ** 31;
    return seed / 2 ** 31;
  };
  for (let round = 0; round < 400; round++) {
    const from = { x: 24, y: 56 + Math.floor(random() * 8) * 184 };
    const to = { x: 24 + 4 * 304, y: 56 + random() * 1200 };
    const cards = [from, to];
    const count = Math.floor(random() * 30);
    for (let i = 0; i < count; i++) {
      cards.push({ x: 24 + (1 + Math.floor(random() * 3)) * 304, y: 56 + Math.round(random() * 1500) });
    }
    const preferred = from.y + 184 - 12;
    const lane = laneOf(intentEdgePath(from, to, "followed_by", cards));
    const reference = referenceCorridor(preferred, from.x + GRAPH_NODE_WIDTH + 36, to.x - 36, cards);
    if (typeof reference === "number") {
      assert.equal(lane, reference);
      continue;
    }
    assert.ok(reference.isFree(lane) && lane >= 24 + GRAPH_HEADER_HEIGHT, `round ${round}: lane ${lane} is clear`);
    assert.equal(Math.abs(lane - preferred), Math.abs(reference.best - preferred), `round ${round}: equally near`);
  }
});

test("800 roots with one worker and one follow-up each route every edge quickly", () => {
  const roots = Array.from({ length: 800 }, (_, i) => `r${i}`);
  const graph = buildIntentGraph(
    "run-16",
    lineageState(
      "run-16",
      [...roots, ...roots.map((id) => `${id}-next`)],
      roots.map((id) => [id, `${id}-next`]),
      roots.map((id) => ({ intent_id: id, worker_run_id: `w-${id}`, round_index: 0, stop_reason: "completed" })),
    ),
    [],
  );
  const layout = computeIntentLayout(graph.nodes, graph.edges);
  const cards = Array.from(layout.positions.values());
  const started = performance.now();
  const paths = graph.edges.map(({ source, target, relation }) =>
    intentEdgePath(layout.positions.get(source), layout.positions.get(target), relation, cards),
  );
  const elapsed = performance.now() - started;
  assert.equal(paths.length, graph.edges.length);
  assert.ok(elapsed < 500, `${graph.edges.length} paths took ${elapsed.toFixed(1)}ms`);
  // Spot-check long edges against the exhaustive reference (it is too slow to run on all of them).
  const long = graph.edges.filter(({ relation }) => relation === "followed_by");
  for (let i = 0; i < long.length; i += 97) {
    const from = layout.positions.get(long[i].source);
    const to = layout.positions.get(long[i].target);
    const lane = laneOf(intentEdgePath(from, to, "followed_by", cards));
    const reference = referenceCorridor(from.y + 184 - 12, from.x + GRAPH_NODE_WIDTH + 36, to.x - 36, cards);
    const best = typeof reference === "number" ? reference : reference.best;
    assert.equal(Math.abs(lane - (from.y + 172)), Math.abs(best - (from.y + 172)));
  }
});

test("corridorY breaks equal-distance ties in favor of the lower y boundary", () => {
  // preferred = 56 + 172 = 228; blocking card at y=148..308 with 8px margin -> boundaries 140 and 316 (both distance 88)
  const from = { x: 24, y: 56 };
  const to = { x: 632, y: 56 };
  const blocker = { x: 328, y: 148 };
  const lane = laneOf(intentEdgePath(from, to, "followed_by", [from, blocker, to]));
  assert.equal(lane, 140);
});
function assertColumns(nodes, edges, layout) {
  const pos = (id) => layout.positions.get(id);
  const columnAt = new Map(layout.columns.map((column) => [column.x, column]));
  layout.columns.forEach((column, i) => {
    const expected = {
      objective: "목표",
      intent: `의도 ${column.depth}차`,
      worker: column.depth > 0 ? `워커 ${column.depth}차` : "워커",
    }[column.kind];
    assert.equal(column.label, expected);
    if (i > 0) assert.ok(column.x > layout.columns[i - 1].x);
    if (column.kind === "worker" && column.depth > 0) {
      assert.deepEqual([layout.columns[i - 1].kind, layout.columns[i - 1].depth], ["intent", column.depth]);
    }
  });
  for (const node of nodes) {
    const column = columnAt.get(pos(node.id).x);
    assert.ok(column, `${node.id} sits in a declared column`);
    if (node.kind) assert.equal(column.kind, node.kind, node.id);
  }
  const workerCount = new Map();
  for (const { source, relation } of edges) {
    if (relation === "worker") workerCount.set(source, (workerCount.get(source) ?? 0) + 1);
  }
  for (const { source, target, relation } of edges) {
    if (relation !== "worker") continue;
    assert.ok(pos(target).x > pos(source).x, `${target} right of its intent`);
    for (const child of edges.filter((edge) => edge.relation === "followed_by" && edge.source === source)) {
      if (pos(child.target).x > pos(source).x)
        assert.ok(pos(target).x < pos(child.target).x, `${target} left of ${child.target}`);
    }
    if (workerCount.get(source) === 1) assert.equal(pos(target).y, pos(source).y, `${target} on its intent's row`);
  }
  const byColumn = new Map();
  for (const { x, y } of layout.positions.values()) byColumn.set(x, [...(byColumn.get(x) ?? []), y]);
  for (const ys of byColumn.values()) {
    ys.sort((a, b) => a - b);
    for (let i = 1; i < ys.length; i++)
      assert.ok(ys[i] - ys[i - 1] >= GRAPH_NODE_HEIGHT, "cards in a column never overlap");
  }
  for (const { x, y } of layout.positions.values()) {
    assert.ok(x >= 0 && x + GRAPH_NODE_WIDTH < layout.width);
    assert.ok(y >= GRAPH_HEADER_HEIGHT && y + GRAPH_NODE_HEIGHT <= layout.height);
  }
}

function pathPoints(d) {
  const tokens = d.match(/[MCL]|-?\d+(?:\.\d+)?/g);
  const points = [];
  let current = null;
  for (let i = 0; i < tokens.length; ) {
    const command = tokens[i++];
    const take = (n) => {
      const values = tokens.slice(i, i + n).map(Number);
      i += n;
      return values;
    };
    if (command === "M") {
      const [x, y] = take(2);
      current = { x, y };
      points.push(current);
    } else if (command === "L") {
      const [x, y] = take(2);
      for (let s = 1; s <= 24; s++)
        points.push({ x: current.x + ((x - current.x) * s) / 24, y: current.y + ((y - current.y) * s) / 24 });
      current = { x, y };
    } else if (command === "C") {
      const [x1, y1, x2, y2, x, y] = take(6);
      for (let s = 1; s <= 48; s++) {
        const t = s / 48;
        const u = 1 - t;
        points.push({
          x: u * u * u * current.x + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * x,
          y: u * u * u * current.y + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * y,
        });
      }
      current = { x, y };
    } else {
      throw new Error(`unexpected path command ${command}`);
    }
  }
  return points;
}

function cardsCrossed(d, layout, endpoints) {
  const crossed = new Set();
  for (const point of pathPoints(d)) {
    for (const [id, card] of layout.positions) {
      if (endpoints.includes(id)) continue;
      if (
        point.x > card.x &&
        point.x < card.x + GRAPH_NODE_WIDTH &&
        point.y > card.y &&
        point.y < card.y + GRAPH_NODE_HEIGHT
      ) {
        crossed.add(id);
      }
    }
  }
  return Array.from(crossed);
}
