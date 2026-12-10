import { nodeTraceError, nodeTraceTarget, nodeTraceUrl, parseNodeTrace } from "./harness-node-trace.ts";
import assert from "node:assert/strict";
import test from "node:test";

// Shape served by base_harness/ui_node_trace.read_node_trace (schema node-trace-1).
const WORKER_TRACE = {
  schema: "node-trace-1",
  run_id: "run-1",
  scope: "worker",
  intent_id: "root_headers",
  worker_run_id: null,
  sources: { public_events: true, model_exchanges: "read", worker_log: ["read"] },
  planner: null,
  truncated: false,
  workers: [
    {
      intent_id: "root_headers",
      worker_run_id: "a".repeat(32),
      round_index: 1,
      stop_reason: "completed",
      worker_log: "read",
      public: { model_request: 2, model_response: 2, tool_call: 1, tool_result: 1, first_ts: "t0", last_ts: "t1" },
      omitted_turns: 0,
      turns: [
        {
          step: 1,
          phase: "worker",
          attempt: 1,
          disposition: "",
          source: "model_exchanges",
          finish_reason: "tool_calls",
          model: "m-1",
          latency_s: 1.5,
          usage: { prompt_tokens: 10, completion_tokens: 2, total_tokens: 12 },
          reasoning: "why",
          content: "",
          tool_calls: [
            {
              id: "call_1",
              name: "http_request",
              arguments: '{\n  "url": "https://t/"\n}',
              arguments_truncated: false,
              status: "ok",
              duration_ms: 42,
              result_truncated: false,
            },
            "not a call",
          ],
          omitted_tool_calls: 0,
          truncated: false,
        },
        null,
      ],
    },
  ],
};

test("graph nodes map to the trace scope the server accepts", () => {
  const edges = [{ source: "intent:root_headers", target: "worker:abc", relation: "worker" }];
  assert.deepEqual(nodeTraceTarget({ id: "objective:run-1", kind: "objective" }), {
    scope: "planner",
    title: "계획기 (목표 노드)",
  });
  assert.deepEqual(nodeTraceTarget({ id: "intent:root_headers", kind: "intent" }), {
    scope: "worker",
    intentId: "root_headers",
    title: "intent:root_headers",
  });
  assert.deepEqual(nodeTraceTarget({ id: "worker:abc", kind: "worker" }, edges), {
    scope: "worker",
    workerRunId: "abc",
    intentId: "root_headers",
    title: "worker:abc",
  });
  assert.deepEqual(nodeTraceTarget({ id: "worker:abc", kind: "worker" }), {
    scope: "worker",
    workerRunId: "abc",
    title: "worker:abc",
  });
  // Ids the server would refuse never become a request.
  assert.equal(nodeTraceTarget({ id: "intent:../private", kind: "intent" }), null);
  assert.equal(nodeTraceTarget({ id: "intent:a&scope=planner", kind: "intent" }), null);
  assert.equal(nodeTraceTarget({ id: "worker:x", kind: "intent" }), null);
});

test("trace URLs carry only validated ids and refuse unsafe run ids", () => {
  assert.equal(
    nodeTraceUrl("run-1", { scope: "worker", intentId: "root_headers", workerRunId: "abc", title: "" }),
    "/api/harness/runs/run-1/node-trace?intent_id=root_headers&worker_run_id=abc",
  );
  assert.equal(
    nodeTraceUrl("run-1", { scope: "planner", title: "" }),
    "/api/harness/runs/run-1/node-trace?scope=planner",
  );
  assert.equal(nodeTraceUrl("run..1", { scope: "planner", title: "" }), null);
  assert.equal(nodeTraceUrl("../x", { scope: "planner", title: "" }), null);
});

test("a served trace parses into turns, tool calls and public counts; other runs are refused", () => {
  const view = parseNodeTrace(WORKER_TRACE, "run-1");
  assert.equal(view.modelExchanges, "read");
  const [worker] = view.workers;
  assert.deepEqual(worker.publicCounts, { modelRequest: 2, modelResponse: 2, toolCall: 1, toolResult: 1 });
  assert.equal(worker.turns.length, 1, "a malformed turn is dropped");
  const [turn] = worker.turns;
  assert.deepEqual([turn.step, turn.source, turn.reasoning, turn.latencyS], [1, "model_exchanges", "why", 1.5]);
  assert.deepEqual(turn.usage, { promptTokens: 10, completionTokens: 2, totalTokens: 12 });
  assert.deepEqual(
    turn.toolCalls.map((call) => [call.name, call.status, call.durationMs]),
    [["http_request", "ok", 42]],
  );
  assert.equal(parseNodeTrace(WORKER_TRACE, "run-2"), null);
  assert.equal(parseNodeTrace({ ...WORKER_TRACE, schema: "other" }, "run-1"), null);
  assert.equal(parseNodeTrace({ ...WORKER_TRACE, scope: "all" }, "run-1"), null);

  const planner = parseNodeTrace(
    {
      schema: "node-trace-1",
      run_id: "run-1",
      scope: "planner",
      sources: { model_exchanges: "absent" },
      workers: [],
      planner: {
        rounds: [{ round_index: 1, action: "continue", summary: "s", intent_ids: ["a", 3] }],
        turns: [],
        omitted_turns: 0,
      },
    },
    "run-1",
  );
  assert.deepEqual(planner.planner.rounds, [{ roundIndex: 1, action: "continue", summary: "s", intentIds: ["a"] }]);
});

test("server errors become one readable sentence", () => {
  assert.match(nodeTraceError(404, { error: { code: "node_not_found" } }), /공개 기록에 없습니다/);
  assert.match(nodeTraceError(404, { error: { code: "run_not_found" } }), /찾을 수 없습니다/);
  assert.match(nodeTraceError(500, null), /HTTP 500/);
});
