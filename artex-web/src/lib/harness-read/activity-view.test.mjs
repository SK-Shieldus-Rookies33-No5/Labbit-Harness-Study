import { createActivityReader, parseActivityPage, readActivityStream } from "./activity-view.mjs";
import { buildIntentGraph, computeIntentLayout } from "./intent-graph.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const run = "local-fixture";
const event = (seq, values = {}) => ({
  run_id: run,
  seq,
  ts: "2026-11-26T00:02:00.000000+00:00",
  event: "worker_event",
  round_index: 1,
  intent_id: "intent-local",
  worker_run_id: "worker-local",
  ...values,
});
const page = (events, next_cursor, has_more = false) => ({ run_id: run, events, next_cursor, has_more });
const json = (value, status = 200) => Response.json(value, { status });
const frame = (name, id, value) => `event: ${name}\r\nid: ${id}\r\ndata: ${JSON.stringify(value)}\r\n\r\n`;
const row = (value) => frame(value.event, value.seq, value);
const end = (last_seq) =>
  frame("stream_end", last_seq, {
    run_id: run,
    last_seq,
    reason: "terminal",
    status: "completed",
  });
const timeout = (next_cursor) =>
  frame("stream_timeout", next_cursor, {
    run_id: run,
    next_cursor,
    reason: "max_stream_duration_reached",
  });
const stream = (text) => new Response(text, { headers: { "content-type": "text/event-stream; charset=utf-8" } });

test("history binds every row and the cursor to its run, increasing seq, and public fields", () => {
  assert.deepEqual(parseActivityPage(page([event(1, { data: { internal: "fixture" } }), event(3)], 3), run, 0), {
    events: [event(1), event(3)],
    cursor: 3,
    gap: true,
    hasMore: false,
  });
  assert.equal(parseActivityPage(page([], 4), run, 4).cursor, 4);
  for (const value of [
    page([event(1), event(1)], 1),
    page([event(2), event(1)], 1),
    page([event(1), event(2, { run_id: "other-run" })], 2),
    page([event(1)], 2),
    page([event(1, { worker_run_id: "worker/local" })], 1),
    page([event(1, { event: "worker_event\n" })], 1),
    page([], 0, true),
  ]) {
    assert.throws(() => parseActivityPage(value, run, 0), /invalid_response/);
  }
});

test("split named SSE preserves accepted rows, consumes future event names and closes on exact end", async () => {
  const one = event(1);
  const two = event(2, { event: "new_public_event", ts: "", worker_run_id: "" });
  const bytes = new TextEncoder().encode(
    `: keep-alive\n\n${row(one)}${row(one)}${row(two)}${row(one)}${end(2)}${row(event(3))}`,
  );
  const size = 11;
  let pos = 0;
  let canceled = false;
  const source = new ReadableStream({
    pull(controller) {
      if (pos < bytes.length) controller.enqueue(bytes.slice(pos, pos + size));
      pos += size;
    },
    cancel() {
      canceled = true;
    },
  });
  const seen = [];
  assert.equal(await readActivityStream(source, run, 0, (value) => seen.push(value)), "ended");
  assert.deepEqual(seen, [one, two]);
  assert.equal(canceled, true);
});

test("wrong run, event name, frame id, or control cursor cannot advance the SSE cursor", async () => {
  for (const text of [
    row(event(1, { run_id: "other-run" })),
    frame("worker_event", 2, event(1)),
    frame("wrong_name", 1, event(1)),
    frame("worker_event", "01", event(1)),
    frame("worker_event", 1, "malformed_record"),
    end(1),
    timeout(1),
  ]) {
    const seen = [];
    await assert.rejects(
      readActivityStream(stream(text).body, run, 0, (value) => seen.push(value)),
      /invalid_response/,
    );
    assert.deepEqual(seen, []);
  }
  await assert.rejects(
    readActivityStream(stream(row(event(2))).body, run, 0, () => undefined),
    /stream_gap/,
  );
  await assert.rejects(
    readActivityStream(stream(row(event(1)).slice(0, -2)).body, run, 0, () => {
      assert.fail("unterminated frame was accepted");
    }),
    /stream_closed/,
  );
});

test("reader recovers once from the accepted cursor and closes on the terminal cursor", async () => {
  const calls = [];
  const replies = [
    json(page([event(1)], 1)),
    stream(row(event(2)) + row(event(2)) + timeout(2)),
    json(page([event(3)], 3)),
    stream(row(event(4)) + end(4)),
  ];
  const views = [];
  const reader = createActivityReader(run, {
    stream: true,
    signal: new AbortController().signal,
    onChange: (view) => views.push(view),
    fetcher: async (path, options) => {
      calls.push(path);
      assert.equal(options.credentials, "omit");
      assert.equal(options.headers, undefined);
      assert.equal(options.redirect, "error");
      return replies.shift();
    },
  });
  await reader.advance();
  assert.deepEqual(calls, [
    `/api/harness-read/runs/${run}/events?after_seq=0&limit=100`,
    `/api/harness-read/runs/${run}/events/stream?after_seq=1`,
    `/api/harness-read/runs/${run}/events?after_seq=2&limit=100`,
    `/api/harness-read/runs/${run}/events/stream?after_seq=3`,
  ]);
  assert.ok(views.some(({ stream, coverage }) => stream === "recovering" && coverage === "partial"));
  assert.deepEqual(
    views.at(-1).events.map(({ seq }) => seq),
    [1, 2, 3, 4],
  );
  assert.equal(views.at(-1).stream, "ended");
  assert.equal(views.at(-1).coverage, "complete");
});

test("unpublished, bounded connection failure, and page-only history are distinct", async () => {
  for (const plan of [
    {
      stream: true,
      replies: [json(page([event(1)], 1)), json({ error: { code: "run_not_finished" } }, 409)],
      mode: "unpublished",
      coverage: "complete",
      error: null,
    },
    {
      stream: true,
      replies: [json(page([event(1)], 1)), json({}, 429), json(page([], 1)), json({}, 429)],
      mode: "error",
      coverage: "partial",
      error: /429/,
    },
    {
      stream: false,
      replies: [json(page([event(1)], 1, true)), json(page([event(3)], 3))],
      mode: "idle",
      coverage: "partial",
      error: null,
    },
  ]) {
    let latest;
    const reader = createActivityReader(run, {
      stream: plan.stream,
      signal: new AbortController().signal,
      onChange: (view) => {
        latest = view;
      },
      fetcher: async (path) => {
        if (!plan.stream) assert.doesNotMatch(path, /\/stream/);
        return plan.replies.shift();
      },
    });
    await reader.advance();
    if (!plan.stream) await reader.advance();
    assert.equal(plan.replies.length, 0);
    assert.equal(latest.stream, plan.mode);
    assert.equal(latest.coverage, plan.coverage);
    if (plan.error) assert.match(latest.error, plan.error);
    else assert.equal(latest.error, null);
    assert.deepEqual(
      latest.events.map(({ seq }) => seq),
      plan.stream ? [1] : [1, 3],
    );
  }
});

test("reader cancellation rejects late page responses and cancels an open SSE body", async () => {
  const late = new AbortController();
  const views = [];
  let resolvePage;
  const reader = createActivityReader(run, {
    stream: true,
    signal: late.signal,
    onChange: (view) => views.push(view),
    fetcher: () =>
      new Promise((resolve) => {
        resolvePage = resolve;
      }),
  });
  const advancing = reader.advance();
  late.abort();
  resolvePage(json(page([event(1)], 1)));
  await advancing;
  assert.equal(views.length, 1);
  assert.deepEqual(views[0].events, []);

  const open = new AbortController();
  let canceled = false;
  const body = new ReadableStream({
    cancel() {
      canceled = true;
    },
  });
  const reading = readActivityStream(body, run, 0, () => assert.fail("canceled stream emitted a row"), open.signal);
  open.abort();
  await assert.rejects(reading, { name: "AbortError" });
  assert.equal(canceled, true);
});

test("archive rows keep only sanitized intent_scheduled prior_intent_refs, so event-only lineage survives both transports", async () => {
  const secret = "PRIVATE SYNTHETIC TEXT";
  const many = Array.from({ length: 70 }, (_, i) => `p-${i}`);
  const root = event(1, { event: "intent_scheduled", intent_id: "root", worker_run_id: "" });
  const child = event(2, {
    event: "intent_scheduled",
    intent_id: "child",
    worker_run_id: "",
    data: { prior_intent_refs: ["root", "root", "bad id", "../x", "x".repeat(65), 7, null, secret], secret },
  });
  const wide = event(3, {
    event: "intent_scheduled",
    intent_id: "wide",
    worker_run_id: "",
    data: { prior_intent_refs: many },
  });
  const other = event(4, { event: "intent_started", intent_id: "child", data: { prior_intent_refs: ["root"] } });
  const junk = event(5, {
    event: "intent_scheduled",
    intent_id: "junk",
    worker_run_id: "",
    data: { prior_intent_refs: "root" },
  });
  const expected = [
    root,
    { ...child, data: { prior_intent_refs: ["root"] } },
    { ...wide, data: { prior_intent_refs: many.slice(0, 64) } },
    (({ data, ...rest }) => rest)(other),
    (({ data, ...rest }) => rest)(junk),
  ];

  const parsed = parseActivityPage(page([root, child, wide, other, junk], 5), run, 0).events;
  assert.deepEqual(parsed, expected);
  const streamed = [];
  await readActivityStream(stream([root, child, wide, other, junk].map(row).join("") + end(5)).body, run, 0, (value) =>
    streamed.push(value),
  );
  assert.deepEqual(streamed, expected);
  assert.equal(JSON.stringify(parsed).includes(secret), false);

  const graph = buildIntentGraph(run, null, parsed);
  const lineage = graph.edges.filter(({ relation }) => relation === "followed_by");
  assert.deepEqual(
    lineage.slice(0, 1).map(({ key, evidence }) => [key, evidence]),
    [["intent:root>intent:child", ["event"]]],
  );
  assert.equal(lineage.length, 1 + 64);
  // The archive-normalized lineage lays out as alternating depth columns, child right of its parent.
  const layout = computeIntentLayout(graph.nodes, graph.edges);
  assert.deepEqual(
    layout.columns.map(({ label }) => label),
    ["의도 1차", "의도 2차", "워커 2차"],
  );
  assert.ok(layout.positions.get("intent:root").x < layout.positions.get("intent:child").x);
});
