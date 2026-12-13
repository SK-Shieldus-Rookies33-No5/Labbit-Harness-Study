import { registerTestResolution } from "./ts-resolution-hooks.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const hooks = registerTestResolution({
  "./dashboard-read-model": "./dashboard-read-model.ts",
  "./harness-jobs": "./harness-jobs.ts",
});
const { overviewJobs, overviewRuns, readOverview } = await import("./diagnostic-overview.ts");
hooks.deregister();
const makeRun = (run_id, status, is_terminal) => ({
  run_id,
  status,
  is_terminal,
  job_id: "job-A",
  settlement_missing: false,
});

test("active lifecycle comes from status and terminal flag, recent list is sorted before limiting", () => {
  const runs = [
    ...["queued", "running", "cancel_requested"].map((status) => makeRun(status, status, false)),
    ...[4, 1, 2, 5, 3, 6].map((day) => ({
      ...makeRun(`end-${day}`, "completed", true),
      objective_outcome: "incomplete",
      ended_at: `2026-11-0${day}T12:00:00Z`,
    })),
    makeRun("cancelled", "cancelled", true),
    makeRun("failed", "failed", true),
  ];
  const result = overviewRuns({ runs, total: runs.length });
  assert.equal(result.partial, false);
  assert.deepEqual(
    result.active.map((row) => row.status),
    ["queued", "running", "cancel_requested"],
  );
  assert.deepEqual(
    result.recent.map((row) => row.id),
    ["end-6", "end-5", "end-4", "end-3", "end-2"],
  );
  assert.deepEqual(
    overviewRuns({ runs: runs.slice(-2), total: 2 }).recent.map((row) => [row.status, row.time]),
    [
      ["cancelled", null],
      ["failed", null],
    ],
  );
});

test("a terminal run with no end time follows dated runs even when it started later", () => {
  const runs = [
    { ...makeRun("unknown", "cancelled", true), ended_at: null, started_at: "2026-11-15T12:00:00Z" },
    { ...makeRun("dated", "completed", true), ended_at: "2026-11-02T12:00:00Z" },
  ];
  const result = overviewRuns({ runs, total: 2 });
  assert.equal(result.partial, false);
  assert.deepEqual(
    result.recent.map((row) => row.id),
    ["dated", "unknown"],
  );
  assert.equal(result.recent[1].time, null);
});

test("verified empty, partial, and unreadable run lists remain distinguishable", () => {
  assert.equal(overviewRuns({ jobs: [], total: 0 }), null);
  assert.equal(overviewRuns(null), null);
  assert.deepEqual(overviewRuns({ runs: [], total: 0 }), { active: [], recent: [], partial: false });
  for (const envelope of [{ runs: [], total: 1 }, { runs: [] }]) assert.equal(overviewRuns(envelope).partial, true);
  for (const row of [
    null,
    makeRun("mismatch", "completed", false),
    makeRun("future", "future", false),
    makeRun("../bad", "running", false),
    makeRun("r-read", "read_error", true),
    { ...makeRun("r-flag", "running", false), read_error: true },
  ]) {
    const result = overviewRuns({ runs: [row, makeRun("good", "running", false)], total: 2 });
    assert.equal(result.partial, true);
    assert.deepEqual(
      result.active.map((row) => [row.id, row.job]),
      [["good", "job-A"]],
    );
    assert.deepEqual(result.recent, []);
  }
});

test("job names are optional enrichment and partial lists retain valid names", () => {
  assert.equal(overviewJobs(null).partial, true);
  const jobs = overviewJobs({
    jobs: [{
      job_id: "job-A", name: "Fixture", schema_version: "experiment-1", objective: "",
      target: { base_url: "https://example.test", allowed_hosts: ["example.test"] },
      budgets: {}, loop: {}, timeouts: {}, has_criteria: false,
      provider: { source: "env", file_name: null, exists: null },
      auth_header: null, file_download: null, private_tools: null,
    }, null],
    total: 2,
  });
  assert.equal(jobs.partial, true);
  assert.deepEqual([...jobs.names], [["job-A", "Fixture"]]);
});

test("only the two registered list endpoints are read, failed HTTP or JSON is unavailable", async (t) => {
  const request = t.mock.method(globalThis, "fetch", async () => Response.json({ runs: [], total: 0 }));
  const signal = new AbortController().signal;
  assert.deepEqual(await readOverview("runs", signal), { runs: [], total: 0 });
  request.mock.mockImplementationOnce(async () => new Response("{}", { status: 403 }));
  assert.equal(await readOverview("jobs", signal), null);
  request.mock.mockImplementationOnce(async () => new Response("invalid json"));
  assert.equal(await readOverview("runs", signal), null);
  assert.deepEqual(
    request.mock.calls.map((call) => call.arguments),
    ["runs", "jobs", "runs"].map((source) => [
      `/api/harness/${source}`,
      { method: "GET", cache: "no-store", credentials: "omit", signal },
    ]),
  );
});
