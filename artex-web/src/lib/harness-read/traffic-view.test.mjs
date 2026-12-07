import { parseTrafficPage, readTrafficPage, TRAFFIC_LIMIT, trafficPath, trafficQuery } from "./traffic-view.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const run = "local-fixture";
const initial = { offset: 0, asOf: null, query: "" };
const entry = (seq, changes = {}) => ({
  seq,
  run_id: run,
  created_at: "2026-11-26T00:02:00Z",
  method: "POST",
  url: "http://127.0.0.1/fixture?value=%5BREDACTED%5D",
  status_code: 201,
  record: {
    request: { headers: [{ name: "Authorization", value: "[REDACTED]" }] },
    response: {
      headers: [{ name: "Content-Type", value: "text/html" }],
      body: { text: "<p>[REDACTED]</p>", bytes: 19, truncated: true },
    },
    execution: { error: "not displayed" },
  },
  ...changes,
});

function response(entries, body = {}, search = {}) {
  return {
    run_id: run,
    entries,
    total: entries.length,
    returned_count: entries.length,
    matched_total: entries.length,
    has_more: false,
    ...body,
    search: {
      storage: "available",
      coverage: "complete",
      scanned: entries.length,
      scan_limit: null,
      as_of_seq: 80,
      ...search,
    },
  };
}

test("bounded Unicode text forms and explicit zero snapshot stay within the public query shape", () => {
  assert.equal(trafficQuery(""), "");
  assert.equal(trafficQuery("  가 +  ?  "), "가 +  ?");
  assert.equal(trafficQuery("😺".repeat(200)), "😺".repeat(200));
  for (const invalid of [
    "\u2000  ",
    "\u00a0",
    "😺".repeat(201),
    "hi\u0000",
    "hi\t",
    "hi\u007f",
    "hi\u009f",
    "\ud800",
  ]) {
    assert.equal(trafficQuery(invalid), null);
  }
  assert.equal(
    trafficPath(run, { ...initial, asOf: 0, query: "가+ ?" }),
    `/api/harness-read/runs/${run}/traffic?limit=50&offset=0&as_of_seq=0&text_query=%EA%B0%80%2B+%3F`,
  );
  assert.equal(trafficPath(run, initial), `/api/harness-read/runs/${run}/traffic?limit=50&offset=0`);
});

test("paging is tied to the accepted snapshot and projects only masked HTTP details", () => {
  const entries = Array.from({ length: TRAFFIC_LIMIT }, (_, i) => entry(i + 1));
  const first = parseTrafficPage(response(entries, { matched_total: 51, has_more: true }), run, initial);
  assert.equal(first.hasMore, true);
  assert.equal(first.snapshot, 80);
  assert.equal(first.matched, 51);
  const second = { ...initial, asOf: first.snapshot, offset: first.entries.length };
  assert.match(trafficPath(run, second), /offset=50&as_of_seq=80$/);
  const payload = response([entry(52)], { matched_total: 51 });
  const next = parseTrafficPage(payload, run, second);
  assert.deepEqual(next.entries[0], {
    seq: 52,
    time: "2026-11-26T00:02:00Z",
    method: "POST",
    host: "127.0.0.1",
    url: "http://127.0.0.1/fixture?value=%5BREDACTED%5D",
    status: 201,
    contentType: "text/html",
    request: { headers: [{ name: "Authorization", value: "[REDACTED]" }], body: "", bytes: null, truncated: false },
    response: {
      headers: [{ name: "Content-Type", value: "text/html" }],
      body: "<p>[REDACTED]</p>",
      bytes: 19,
      truncated: true,
    },
  });
  assert.equal(next.hasMore, false);
  assert.equal(parseTrafficPage({ ...payload, search: { ...payload.search, as_of_seq: 81 } }, run, second), null);
  assert.equal(parseTrafficPage(response([entry(81)]), run, initial), null);
  assert.equal(parseTrafficPage(response([entry(1, { run_id: "other-run" })]), run, initial), null);
  assert.equal(parseTrafficPage(response([entry(1), entry(1)]), run, initial), null);
  assert.equal(parseTrafficPage(response([entry(2), entry(1)]), run, initial), null);
});

test("configured zero, unconfigured storage, and partial scan semantics remain distinct", () => {
  assert.equal(parseTrafficPage(response([], {}, { as_of_seq: 0 }), run, initial).matched, 0);
  const missing = response([], { matched_total: null }, { storage: "not_configured", as_of_seq: null });
  assert.equal(parseTrafficPage(missing, run, initial).storage, "not_configured");
  assert.equal(parseTrafficPage(missing, run, { ...initial, asOf: 0 }), null);

  const limited = { coverage: "scan_limited", scanned: 5000, scan_limit: 5000 };
  const request = { ...initial, query: "fixture" };
  const unknown = response([], { matched_total: null, has_more: null }, limited);
  assert.equal(parseTrafficPage(unknown, run, request).hasMore, null);
  const entries = Array.from({ length: TRAFFIC_LIMIT }, (_, i) => entry(i + 1));
  const confirmedNext = response(entries, { matched_total: null, has_more: true }, limited);
  assert.equal(parseTrafficPage(confirmedNext, run, request).hasMore, true);
  assert.equal(parseTrafficPage({ ...unknown, has_more: false }, run, request), null);
  assert.equal(parseTrafficPage({ ...unknown, matched_total: 0 }, run, request), null);
  assert.equal(parseTrafficPage(unknown, run, initial), null);
});

test("traffic transport distinguishes busy and unreadable from invalid success responses", async () => {
  const signal = new AbortController().signal;
  async function read(value) {
    return readTrafficPage(run, initial, signal, async (path, options) => {
      assert.equal(path, trafficPath(run, initial));
      assert.equal(options.credentials, "omit");
      assert.equal(options.redirect, "error");
      assert.equal(options.headers, undefined);
      return value;
    });
  }
  assert.match((await read(Response.json({ error: { code: "traffic_store_busy" } }, { status: 503 }))).error, /503/);
  assert.match(
    (await read(Response.json({ error: { code: "traffic_store_unreadable" } }, { status: 500 }))).error,
    /저장소를 읽을 수 없습니다/,
  );
  assert.match((await read(new Response("not JSON"))).error, /검증할 수 없습니다/);
  assert.match((await read(Response.json({ ...response([]), run_id: "other-run" }))).error, /검증할 수 없습니다/);
  assert.equal((await read(Response.json(response([])))).page.matched, 0);
});

test("an already aborted selection never returns a delayed traffic page", async () => {
  const controller = new AbortController();
  let complete;
  const inFlight = readTrafficPage(
    run,
    initial,
    controller.signal,
    () =>
      new Promise((resolve) => {
        complete = resolve;
      }),
  );
  controller.abort();
  complete(Response.json(response([])));
  assert.equal((await inFlight).page, undefined);
});
