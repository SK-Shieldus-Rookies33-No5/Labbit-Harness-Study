import {
  buildIntentGraph,
  collectLineage,
  computeIntentLayout,
  GRAPH_HEADER_HEIGHT,
  GRAPH_NODE_HEIGHT,
  GRAPH_NODE_WIDTH,
  intentEdgePath,
  isGraphState,
  lineageSummary,
} from "./intent-graph.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const runId = "run-007";
const objective = { node_id: "objective:run-007", kind: "objective" };
const intent = (id) => ({ node_id: `intent:${id}`, kind: "intent" });
const scheduled = (target, source = objective.node_id) => ({
  source_id: source,
  target_id: target,
  relation: "scheduled",
});
const worker = (intent_id, worker_run_id) => ({ intent_id, worker_run_id });
const event = (intent_id, worker_run_id, run_id = runId) => ({
  run_id,
  ...worker(intent_id, worker_run_id),
});
const state = (fields = {}) => ({ run_id: runId, nodes: [], edges: [], summaries: [], ...fields });
const relations = (graph) => graph.edges.map(({ source, target, relation }) => [source, target, relation]);
const statusEvent = (id, seq, kind, selectedRun = runId) => ({
  ...event(id, null, selectedRun),
  seq,
  event: kind,
});

test("only state nodes with both retained endpoints can carry a scheduled edge", () => {
  const graph = buildIntentGraph(
    runId,
    state({
      nodes: [
        objective,
        intent("planned"),
        intent("isolated"),
        { node_id: "objective:foreign", kind: "objective" },
        { node_id: "asset:https://fixture.invalid/", kind: "asset" },
      ],
      edges: [
        scheduled("intent:planned"),
        scheduled("intent:planned"),
        scheduled("intent:summary-only"),
        scheduled("intent:event-only"),
        scheduled("intent:isolated", "objective:foreign"),
        scheduled("asset:https://fixture.invalid/"),
        scheduled(objective.node_id, "intent:isolated"),
        { ...scheduled("intent:isolated"), relation: "invented" },
      ],
      summaries: [worker("summary-only", "worker-summary")],
    }),
    [event("event-only", "worker-event")],
  );

  assert.deepEqual(relations(graph), [
    ["objective:run-007", "intent:planned", "scheduled"],
    ["intent:summary-only", "worker:worker-summary", "worker"],
    ["intent:event-only", "worker:worker-event", "worker"],
  ]);
  assert.deepEqual(
    graph.nodes.filter(({ connected }) => !connected).map(({ id }) => id),
    ["intent:isolated"],
  );
  assert.equal(graph.nodes.length, 7);
});

test("each worker edge requires both IDs in one same-run event or one summary", () => {
  const graph = buildIntentGraph(
    runId,
    state({
      summaries: [worker("summary-intent", null), worker(null, "summary-worker"), worker("paired", "worker-paired")],
    }),
    [
      event("event-intent", null),
      event(null, "event-worker"),
      event("paired", "worker-paired"),
      event("event-intent", "event-worker", "foreign"),
      { ...event("event-intent", null), data: { worker_run_id: "event-worker" } },
    ],
  );
  assert.deepEqual(relations(graph), [["intent:paired", "worker:worker-paired", "worker"]]);
  assert.deepEqual(
    graph.nodes.filter(({ connected }) => !connected).map(({ id }) => id),
    ["intent:summary-intent", "worker:summary-worker", "intent:event-intent", "worker:event-worker"],
  );
});

test("private fields and unsafe identifier candidates cannot reach the graph", () => {
  const privateValue = "PRIVATE SYNTHETIC TEXT";
  const maxId = "a".repeat(64);
  const graph = buildIntentGraph(
    runId,
    state({
      nodes: [
        { ...objective, label: privateValue, metadata: { command: privateValue } },
        intent(`${maxId}a`),
        intent("trailing-newline\n"),
        intent("https://fixture.invalid/"),
      ],
      summaries: [{ ...worker(maxId, "worker_1"), stop_reason: privateValue, final_text: privateValue }],
    }),
    [
      { ...event("event_a", "worker-2"), data: { url: privateValue, message: privateValue } },
      event("https://fixture.invalid/", "space id"),
    ],
  );
  assert.deepEqual(
    graph.nodes.map(({ label }) => label),
    [objective.node_id, `intent:${maxId}`, "worker_1", "intent:event_a", "worker-2"],
  );
  assert.equal(JSON.stringify(graph).includes(privateValue), false);
});

test("an empty graph stays empty and foreign state cannot hide same-run event fallback", () => {
  assert.deepEqual(buildIntentGraph(runId, state()), { nodes: [], edges: [] });
  const foreignState = state({
    run_id: "foreign",
    nodes: [intent("old")],
    summaries: [worker("old", "worker-old")],
  });
  assert.equal(isGraphState(foreignState, runId), false);
  assert.equal(isGraphState(state({ edges: null }), runId), false);
  const graph = buildIntentGraph(runId, foreignState, [
    event("new", "worker-new"),
    event("old", "worker-old", "foreign"),
  ]);
  assert.deepEqual(
    graph.nodes.map(({ id }) => id),
    ["intent:new", "worker:worker-new"],
  );
  assert.deepEqual(relations(graph), [["intent:new", "worker:worker-new", "worker"]]);
});

test("intent cards use the greatest recorded sequence among allowed same-run events", () => {
  const events = [
    statusEvent("retried", 21, "intent_started"),
    statusEvent("retried", 39, "worker_event"),
    statusEvent("retried", 40, "intent_skipped", "foreign"),
    statusEvent("retried", 13, "intent_completed"),
    statusEvent("retried", 6, "intent_scheduled"),
    statusEvent("retried", "45", "intent_skipped"),
    statusEvent("retried", 46, ["intent_scheduled"]),
    statusEvent("retried", 47, "constructor"),
    statusEvent("skipped", 22, "intent_skipped"),
    statusEvent("scheduled", 4, "intent_scheduled"),
    statusEvent("reported", 20, "intent_completed"),
    statusEvent("no-status", 42, "engine_run_finished"),
  ];
  const lastEvents = (rows) =>
    Object.fromEntries(buildIntentGraph(runId, null, rows).nodes.map(({ label, lastEvent }) => [label, lastEvent]));
  const expected = {
    "intent:retried": { kind: "intent_started", seq: 21 },
    "intent:skipped": { kind: "intent_skipped", seq: 22 },
    "intent:scheduled": { kind: "intent_scheduled", seq: 4 },
    "intent:reported": { kind: "intent_completed", seq: 20 },
    "intent:no-status": undefined,
  };
  assert.deepEqual(lastEvents(events), expected);
  assert.deepEqual(lastEvents(events.toReversed()), expected);
  assert.equal(events[0].seq, 21);
});

test("worker cards and edge evidence distinguish a published summary from a public event pair", () => {
  const graph = buildIntentGraph(
    runId,
    state({
      nodes: [objective, intent("planned")],
      edges: [scheduled("intent:planned")],
      summaries: [
        { ...worker("planned", "both"), stop_reason: "max_steps", round_index: 0 },
        { ...worker("planned", "summary"), stop_reason: "timeout", round_index: 8 },
      ],
    }),
    [
      { ...event("planned", "both"), stop_reason: "completed", round_index: 10 },
      event("planned", "both"),
      { ...event("planned", "event-only"), stop_reason: "completed", round_index: 11 },
      event(null, "id-only"),
    ],
  );
  const byId = new Map(graph.nodes.map((node) => [node.id, node]));
  assert.deepEqual(byId.get("worker:both").summary, { stopReason: "max_steps", roundIndex: 0 });
  assert.deepEqual(byId.get("worker:summary").summary, { stopReason: "timeout", roundIndex: 8 });
  assert.equal(byId.get("worker:event-only").summary, undefined);
  assert.equal(byId.get("worker:event-only").eventPair, true);
  assert.equal(byId.get("worker:id-only").eventPair, undefined);
  assert.deepEqual(
    graph.edges.map(({ target, evidence }) => [target, evidence]),
    [
      ["intent:planned", ["state"]],
      ["worker:both", ["summary", "event"]],
      ["worker:summary", ["summary"]],
      ["worker:event-only", ["event"]],
    ],
  );
});

test("only allowed worker stop reasons and safe rounds are shown, without guessing between conflicting summaries", () => {
  const record = (id, stop_reason, round_index) => ({ ...worker("planned", id), stop_reason, round_index });
  const graph = buildIntentGraph(
    runId,
    state({
      summaries: [
        record("invalid", "https://fixture.invalid/", Number.MAX_SAFE_INTEGER + 1),
        record("partial", "output_truncated", -1),
        record("refused", "model_refused", 2),
        record("duplicate", "model_exchange_capture_failed", 3),
        record("duplicate", "model_exchange_capture_failed", 3),
        record("conflict", "completed", 17),
        record("conflict", "model_error", 17),
      ],
    }),
    [event("planned", "conflict")],
  );
  const summaries = Object.fromEntries(
    graph.nodes.filter(({ kind }) => kind === "worker").map(({ label, summary }) => [label, summary]),
  );
  assert.deepEqual(summaries, {
    invalid: { stopReason: null, roundIndex: null },
    partial: { stopReason: "output_truncated", roundIndex: null },
    refused: { stopReason: "model_refused", roundIndex: 2 },
    duplicate: { stopReason: "model_exchange_capture_failed", roundIndex: 3 },
    conflict: null,
  });
  assert.equal(JSON.stringify(graph).includes("https://fixture.invalid/"), false);
});

test("the layout keeps recorded directions left to right and leaves room for every node", () => {
  const { nodes, edges } = buildIntentGraph(
    runId,
    state({
      nodes: [objective, intent("planned"), intent("isolated")],
      edges: [scheduled("intent:planned")],
    }),
    [event("planned", "worker-1"), event("event-only", "worker-2")],
  );
  const { positions, width, height } = computeIntentLayout(nodes, edges);
  assert.equal(positions.size, nodes.length);
  assert.equal(new Set(Array.from(positions.values(), ({ x, y }) => `${x},${y}`)).size, nodes.length);
  for (const { source, target, relation } of edges) {
    if (relation !== "worker") assert.ok(positions.get(source).x + GRAPH_NODE_WIDTH < positions.get(target).x);
  }
  assertColumns(nodes, edges, computeIntentLayout(nodes, edges));
  for (const { x, y } of positions.values()) {
    assert.ok(x >= 0 && x + GRAPH_NODE_WIDTH < width && y >= 0 && y < height);
  }
  assert.equal(computeIntentLayout([], []).positions.size, 0);
});

const followed = (source, target) => ({
  source_id: `intent:${source}`,
  target_id: `intent:${target}`,
  relation: "followed_by",
});
const scheduledEvent = (id, seq, refs, selectedRun = runId) => ({
  ...statusEvent(id, seq, "intent_scheduled", selectedRun),
  ...(refs === undefined ? {} : { data: { prior_intent_refs: refs } }),
});
const assertFinitePositions = (nodes, layout) => {
  assert.equal(layout.positions.size, nodes.length);
  for (const { id } of nodes) {
    const position = layout.positions.get(id);
    assert.ok(Number.isFinite(position?.x) && Number.isFinite(position?.y), id);
  }
  assert.equal(new Set(Array.from(layout.positions.values(), ({ x, y }) => `${x},${y}`)).size, nodes.length);
  assert.ok(Number.isFinite(layout.width) && Number.isFinite(layout.height));
};

test("a multi-hop followed_by chain from state hangs off its root instead of fanning out from the objective", () => {
  const graph = buildIntentGraph(
    runId,
    state({
      nodes: [objective, intent("root"), intent("child"), intent("grandchild"), intent("sibling")],
      edges: [
        scheduled("intent:root"),
        scheduled("intent:child"),
        scheduled("intent:grandchild"),
        scheduled("intent:sibling"),
        followed("root", "child"),
        followed("child", "grandchild"),
        followed("root", "sibling"),
        { source_id: "discovery:d-1", target_id: "intent:child", relation: "followed_by" },
        { source_id: objective.node_id, target_id: "intent:child", relation: "followed_by" },
        { source_id: "intent:child", target_id: "intent:unlisted", relation: "followed_by" },
      ],
      summaries: [worker("grandchild", "worker-gc"), worker("root", "worker-root")],
    }),
  );
  assert.deepEqual(relations(graph), [
    ["objective:run-007", "intent:root", "scheduled"],
    ["intent:root", "intent:child", "followed_by"],
    ["intent:child", "intent:grandchild", "followed_by"],
    ["intent:root", "intent:sibling", "followed_by"],
    ["intent:grandchild", "worker:worker-gc", "worker"],
    ["intent:root", "worker:worker-root", "worker"],
  ]);
  assert.deepEqual(
    graph.edges.filter(({ relation }) => relation === "followed_by").map(({ evidence }) => evidence),
    [["state"], ["state"], ["state"]],
  );
  assert.equal(
    graph.nodes.some(({ id }) => id === "intent:unlisted" || id.startsWith("discovery:")),
    false,
  );
  assert.ok(graph.nodes.every(({ connected }) => connected));

  const layout = computeIntentLayout(graph.nodes, graph.edges);
  assertFinitePositions(graph.nodes, layout);
  const x = (id) => layout.positions.get(id).x;
  assert.ok(x("objective:run-007") < x("intent:root"));
  assert.ok(x("intent:root") < x("intent:child"));
  assert.ok(x("intent:child") < x("intent:grandchild"));
  assert.ok(x("intent:grandchild") < x("worker:worker-gc"));
  for (const { source, target, relation } of graph.edges) {
    if (relation === "worker") continue;
    assert.ok(layout.positions.get(source).x + GRAPH_NODE_WIDTH < layout.positions.get(target).x);
  }
  assertColumns(graph.nodes, graph.edges, layout);
  for (const { x: left, y } of layout.positions.values()) {
    assert.ok(left >= 0 && left + GRAPH_NODE_WIDTH < layout.width && y >= 0 && y < layout.height);
  }
});

test("prior_intent_refs on same-run intent_scheduled events build lineage while state is unpublished", () => {
  const events = [
    scheduledEvent("root", 1),
    scheduledEvent("child", 2, ["root"]),
    scheduledEvent("grandchild", 3, ["child", "unseen-parent"]),
    { ...event("grandchild", "worker-gc"), seq: 4, event: "intent_started" },
  ];
  const graph = buildIntentGraph(runId, null, events);
  assert.deepEqual(relations(graph), [
    ["intent:root", "intent:child", "followed_by"],
    ["intent:child", "intent:grandchild", "followed_by"],
    ["intent:unseen-parent", "intent:grandchild", "followed_by"],
    ["intent:grandchild", "worker:worker-gc", "worker"],
  ]);
  assert.ok(graph.edges.slice(0, 3).every(({ evidence }) => evidence.join() === "event"));
  assert.deepEqual(
    graph.nodes.map(({ id }) => id),
    ["intent:root", "intent:child", "intent:grandchild", "intent:unseen-parent", "worker:worker-gc"],
  );
  const layout = computeIntentLayout(graph.nodes, graph.edges);
  assertFinitePositions(graph.nodes, layout);
  const x = (id) => layout.positions.get(id).x;
  assert.ok(x("intent:root") < x("intent:child") && x("intent:child") < x("intent:grandchild"));
  assert.ok(x("intent:grandchild") < x("worker:worker-gc"));
  assertColumns(graph.nodes, graph.edges, layout);

  const merged = buildIntentGraph(
    runId,
    state({
      nodes: [objective, intent("root"), intent("child")],
      edges: [scheduled("intent:root"), scheduled("intent:child"), followed("root", "child")],
    }),
    [scheduledEvent("child", 2, ["root"])],
  );
  assert.deepEqual(
    merged.edges.map(({ key, evidence }) => [key, evidence]),
    [
      ["objective:run-007>intent:root", ["state"]],
      ["intent:root>intent:child", ["state", "event"]],
    ],
  );
});

test("self-loops, malformed refs, foreign runs and other event kinds never create lineage edges", () => {
  const privateValue = "PRIVATE SYNTHETIC TEXT";
  const graph = buildIntentGraph(
    runId,
    state({
      nodes: [objective, intent("root"), intent("child")],
      edges: [scheduled("intent:root"), scheduled("intent:child"), followed("child", "child")],
    }),
    [
      scheduledEvent("child", 1, [
        "child",
        "../root",
        "space id",
        "x".repeat(65),
        7,
        null,
        { id: "root" },
        privateValue,
      ]),
      { ...statusEvent("child", 2, "intent_scheduled"), data: { prior_intent_refs: "root" } },
      { ...statusEvent("child", 3, "intent_scheduled"), data: "root" },
      { ...statusEvent("child", 4, "intent_scheduled"), prior_intent_refs: ["root"] },
      { ...statusEvent("child", 5, "intent_started"), data: { prior_intent_refs: ["root"] } },
      scheduledEvent("child", 6, ["root"], "foreign"),
      scheduledEvent("bad id", 7, ["root"]),
      scheduledEvent(null, 8, ["root"]),
    ],
  );
  assert.deepEqual(relations(graph), [
    ["objective:run-007", "intent:root", "scheduled"],
    ["objective:run-007", "intent:child", "scheduled"],
  ]);
  assert.equal(JSON.stringify(graph).includes(privateValue), false);
  assert.equal(
    graph.nodes.some(({ id }) => id.includes("..") || id.includes(" ")),
    false,
  );
});

test("a followed_by cycle keeps every node placed and keeps objective edges where no root reaches the cycle", () => {
  const isolatedCycle = buildIntentGraph(
    runId,
    state({
      nodes: [objective, intent("a"), intent("b")],
      edges: [scheduled("intent:a"), scheduled("intent:b"), followed("a", "b"), followed("b", "a")],
    }),
  );
  assert.deepEqual(
    isolatedCycle.edges.filter(({ relation }) => relation === "scheduled").map(({ target }) => target),
    ["intent:a", "intent:b"],
  );
  assertFinitePositions(isolatedCycle.nodes, computeIntentLayout(isolatedCycle.nodes, isolatedCycle.edges));

  const rootedCycle = buildIntentGraph(
    runId,
    state({
      nodes: [objective, intent("root"), intent("a"), intent("b")],
      edges: [
        scheduled("intent:root"),
        scheduled("intent:a"),
        scheduled("intent:b"),
        followed("root", "a"),
        followed("a", "b"),
        followed("b", "a"),
      ],
    }),
    [event("b", "worker-b")],
  );
  assert.deepEqual(
    rootedCycle.edges.filter(({ relation }) => relation === "scheduled").map(({ target }) => target),
    ["intent:root"],
  );
  const layout = computeIntentLayout(rootedCycle.nodes, rootedCycle.edges);
  assertFinitePositions(rootedCycle.nodes, layout);
  const x = (id) => layout.positions.get(id).x;
  assert.ok(x("objective:run-007") < x("intent:root") && x("intent:root") < x("intent:a"));
  assert.ok(x("intent:a") < x("intent:b") && x("intent:b") < x("worker:worker-b"));
  assertColumns(rootedCycle.nodes, rootedCycle.edges, layout);
  assert.match(
    intentEdgePath(layout.positions.get("intent:b"), layout.positions.get("intent:a")),
    /^M [\d.]+,[\d.]+ C /,
  );

  const selfOnly = computeIntentLayout(
    [{ id: "intent:x" }, { id: "intent:y" }],
    [
      { key: "x>x", source: "intent:x", target: "intent:x" },
      { key: "x>ghost", source: "intent:x", target: "intent:ghost" },
    ],
  );
  assert.equal(selfOnly.positions.size, 2);
});

test("lineage focus collects upstream and downstream records of the selected card only", () => {
  const graph = buildIntentGraph(
    runId,
    state({
      nodes: [objective, intent("root"), intent("child"), intent("other")],
      edges: [
        scheduled("intent:root"),
        scheduled("intent:child"),
        scheduled("intent:other"),
        followed("root", "child"),
      ],
      summaries: [worker("child", "worker-child"), worker("other", "worker-other")],
    }),
  );
  const focus = collectLineage(graph.edges, "intent:child");
  assert.deepEqual(Array.from(focus.nodes).sort(), [
    "intent:child",
    "intent:root",
    "objective:run-007",
    "worker:worker-child",
  ]);
  assert.deepEqual(Array.from(focus.edges).sort(), [
    "intent:child>worker:worker-child",
    "intent:root>intent:child",
    "objective:run-007>intent:root",
  ]);
});

test("an event-only lineage parent with no objective path never strips a scheduled child's objective edge", () => {
  const graph = buildIntentGraph(
    runId,
    state({
      nodes: [objective, intent("root"), intent("child"), intent("both")],
      edges: [scheduled("intent:root"), scheduled("intent:child"), scheduled("intent:both")],
    }),
    [scheduledEvent("child", 1, ["ghost"]), scheduledEvent("both", 2, ["ghost", "root"])],
  );
  assert.deepEqual(relations(graph), [
    ["objective:run-007", "intent:root", "scheduled"],
    ["objective:run-007", "intent:child", "scheduled"],
    ["intent:ghost", "intent:child", "followed_by"],
    ["intent:ghost", "intent:both", "followed_by"],
    ["intent:root", "intent:both", "followed_by"],
  ]);
  const layout = computeIntentLayout(graph.nodes, graph.edges);
  assertFinitePositions(graph.nodes, layout);
  const x = (id) => layout.positions.get(id).x;
  assert.ok(x("objective:run-007") < x("intent:child") && x("intent:ghost") < x("intent:child"));
});

test("a very wide layer lays out without spreading an unbounded array into a call", () => {
  const count = 200_000;
  const nodes = [{ id: "objective:wide" }];
  const edges = [];
  for (let i = 0; i < count; i++) {
    nodes.push({ id: `intent:i-${i}` });
    edges.push({ key: `o>${i}`, source: "objective:wide", target: `intent:i-${i}` });
  }
  const layout = computeIntentLayout(nodes, edges);
  assert.equal(layout.positions.size, count + 1);
  assert.ok(Number.isFinite(layout.height) && layout.height > count * 100);
  assert.ok(layout.positions.get(`intent:i-${count - 1}`).x > layout.positions.get("objective:wide").x);
});

test("the lineage note for an event-only graph reports no followed_by links without claiming objective edges", () => {
  const eventOnly = buildIntentGraph(runId, null, [
    { ...event("live", "worker-live"), seq: 1, event: "intent_started" },
  ]);
  assert.equal(
    eventOnly.nodes.some(({ kind }) => kind === "objective"),
    false,
  );
  const note = lineageSummary(eventOnly.edges);
  assert.equal(note, "기록된 후속 의도 연결(followed_by)이 없습니다.");
  assert.doesNotMatch(note, /목표|objective/);
  const chained = buildIntentGraph(runId, null, [scheduledEvent("child", 1, ["root"])]);
  assert.match(lineageSummary(chained.edges), /^후속 의도 연결\(followed_by\) 1개\./);
});

test("columns alternate objective, intent and worker by depth, with each worker on its parent's row", () => {
  const graph = buildIntentGraph(
    runId,
    state({
      nodes: [objective, intent("root"), intent("a"), intent("b"), intent("c")],
      edges: [scheduled("intent:root"), followed("root", "a"), followed("root", "b"), followed("a", "c")],
      summaries: [
        worker("b", "w-b"),
        worker("a", "w-a"),
        worker("root", "w-root"),
        worker("b", "w-b2"),
        worker("c", "w-c"),
      ],
    }),
  );
  const layout = computeIntentLayout(graph.nodes, graph.edges);
  assertColumns(graph.nodes, graph.edges, layout);
  assert.deepEqual(
    layout.columns.map(({ label }) => label),
    ["목표", "의도 1차", "워커 1차", "의도 2차", "워커 2차", "의도 3차", "워커 3차"],
  );
  const pos = (id) => layout.positions.get(id);
  const chain = [
    "objective:run-007",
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
  const graph = buildIntentGraph(runId, null, [
    scheduledEvent("root", 1),
    scheduledEvent("child", 2, ["root"]),
    { ...event("child", "w-child"), seq: 3, event: "intent_started" },
    { ...event(null, "w-orphan"), seq: 4, event: "worker_event" },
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
  const graph = buildIntentGraph(
    runId,
    state({
      nodes: [objective, intent("a"), intent("b"), intent("c")],
      edges: [scheduled("intent:a"), followed("a", "b"), followed("b", "c"), followed("a", "c")],
      summaries: [worker("b", "w-b1"), worker("b", "w-b2")],
    }),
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
    [buildIntentGraph(runId, state({ nodes: [objective] })), ["목표"]],
    [buildIntentGraph(runId, null, [{ ...event(null, "w-orphan"), seq: 1, event: "worker_event" }]), ["워커"]],
    [buildIntentGraph(runId, state({ nodes: [objective], summaries: [worker(null, "w-orphan")] })), ["목표", "워커"]],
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
    runId,
    state({
      nodes: [objective, ...roots.map((id) => intent(id)), ...roots.map((id) => intent(`${id}-next`))],
      edges: [...roots.map((id) => scheduled(`intent:${id}`)), ...roots.map((id) => followed(id, `${id}-next`))],
      summaries: roots.map((id) => worker(id, `w-${id}`)),
    }),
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
