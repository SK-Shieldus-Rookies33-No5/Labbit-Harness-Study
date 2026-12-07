import { buildIntentGraph, computeIntentLayout, GRAPH_NODE_WIDTH, isGraphState } from "./intent-graph.mjs";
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
  for (const { source, target } of edges) {
    assert.ok(positions.get(source).x + GRAPH_NODE_WIDTH < positions.get(target).x);
  }
  for (const { x, y } of positions.values()) {
    assert.ok(x >= 0 && x + GRAPH_NODE_WIDTH < width && y >= 0 && y < height);
  }
  assert.equal(computeIntentLayout([], []).positions.size, 0);
});
