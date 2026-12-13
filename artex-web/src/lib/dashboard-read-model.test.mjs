import { registerTestResolution } from "./ts-resolution-hooks.mjs";
import assert from "node:assert/strict";
import test from "node:test";

// Match the app's bundler resolution for the read model's dependency.
const hooks = registerTestResolution({ "./harness-jobs": "./harness-jobs.ts" });
const { classifyRunStatus, readDashboardSource, summarizeDashboardSource } = await import("./dashboard-read-model.ts");
hooks.deregister();

const file = {
  name: "Fixture task",
  objective: "Fixture objective",
  target: "http://127.0.0.1",
  provider: { file: "fixture.json", model: "fixture" },
};
const job = {
  name: "Fixture task", schema_version: "experiment-1", objective: "Fixture objective",
  target: { base_url: "https://example.test", allowed_hosts: ["example.test"] },
  budgets: {}, loop: {}, timeouts: {}, has_criteria: false,
  provider: { source: "env", file_name: null, exists: null },
  auth_header: null, file_download: null, private_tools: null,
};
const provider = {
  provider_id: "fixture",
  schema_version: "provider-1",
  base_url: "http://127.0.0.1",
  model: "fixture",
  api_key_env: "FIXTURE_KEY",
};
const run = { job_id: "fixture", settlement_missing: false };

test("file catalog separates examples, unresolved providers on regular files, and file errors", () => {
  const result = summarizeDashboardSource("files", [
    { ...file, file: "fixture.json" },
    { ...file, file: "regular.example.name.json", provider: null },
    { ...file, file: "bank-web-mapping.example.json", provider: null },
    { file: "broken.example.json", error: true },
  ]);
  assert.deepEqual(result, {
    state: "partial",
    summary: { source: "files", regular: 2, examples: 1, unknownProvider: 1 },
    rowErrors: 1,
    totalMismatch: false,
  });
});

test("split-provider experiments with a resolved worker provider are not unknown", () => {
  const model = { file: "fixture.json", model: "fixture" };
  const result = summarizeDashboardSource("files", [
    {
      ...file,
      file: "a.json",
      provider: model,
      planner_provider: { ...model, model: "planner" },
      worker_provider: model,
    },
    { ...file, file: "b.json", provider: null, planner_provider: model, worker_provider: model },
    { ...file, file: "c.json", provider: null, planner_provider: null, worker_provider: null },
  ]);
  assert.deepEqual(result, {
    state: "ready",
    summary: { source: "files", regular: 3, examples: 0, unknownProvider: 1 },
    rowErrors: 0,
    totalMismatch: false,
  });
});

test("optional worker_profile_providers is validated and leaves unknownProvider unchanged", () => {
  const model = { file: "fixture.json", model: "fixture" };
  const result = summarizeDashboardSource("files", [
    { ...file, file: "a.json", worker_profile_providers: { sqli_proof: model, other: null } },
    { ...file, file: "b.json", provider: null, worker_profile_providers: { sqli_proof: model } },
    { ...file, file: "c.json", worker_profile_providers: [model] },
    { ...file, file: "d.json", worker_profile_providers: { x: { file: 1 } } },
  ]);
  assert.deepEqual(result, {
    state: "partial",
    summary: { source: "files", regular: 2, examples: 0, unknownProvider: 1 },
    rowErrors: 2,
    totalMismatch: false,
  });
});

test("example suffix matches case and removes exactly one file extension", () => {
  const result = summarizeDashboardSource("files", [
    { ...file, file: "fixture.example.json.json" },
    { ...file, file: "fixture.EXAMPLE.json" },
    { ...file, file: "fixture.example.json" },
  ]);
  assert.deepEqual(result, {
    state: "ready",
    summary: { source: "files", regular: 2, examples: 1, unknownProvider: 0 },
    rowErrors: 0,
    totalMismatch: false,
  });
});

test("jobs count only the received rows and use the whole job ID for suffix matching", () => {
  assert.deepEqual(
    summarizeDashboardSource("jobs", {
      jobs: [
        { ...job, job_id: "bank-web-mapping.example" },
        { ...job, job_id: "fixture.example.json" },
        { ...job, job_id: "fixture.EXAMPLE" },
        { ...job, job_id: "broken.example", timeouts: undefined },
      ],
      total: 4,
    }),
    {
      state: "partial",
      summary: { source: "jobs", regular: 2, examples: 1 },
      rowErrors: 1,
      totalMismatch: false,
    },
  );
});

test("provider counts describe the public configuration list", () => {
  assert.deepEqual(
    summarizeDashboardSource("providers", {
      providers: [{ ...provider, env_configured: false }, { provider_id: "../invalid" }],
      total: 2,
    }),
    {
      state: "partial",
      summary: { source: "providers", configured: 1 },
      rowErrors: 1,
      totalMismatch: false,
    },
  );
});

test("an interrupted run counts as terminal only with the terminal flag", () => {
  const result = summarizeDashboardSource("runs", {
    runs: [
      { ...run, run_id: "r-interrupted", status: "interrupted", is_terminal: true },
      { ...run, run_id: "r-interrupted-live", status: "interrupted", is_terminal: false },
    ],
    total: 2,
  });
  assert.equal(result.summary.terminal, 1);
  assert.equal(result.summary.active, 0);
  assert.equal(result.summary.unclassified, 1);
  assert.deepEqual(result.summary.runs, [
    { id: "r-interrupted", status: "interrupted" },
    { id: "r-interrupted-live", status: "unclassified" },
  ]);
});

test("runs classify the six supported statuses only when terminal flags agree", () => {
  assert.deepEqual(
    summarizeDashboardSource("runs", {
      runs: [
        { ...run, run_id: "r-queue", status: "queued", is_terminal: false },
        { ...run, run_id: "r-running", status: "running", is_terminal: false },
        { ...run, run_id: "r-cancel", status: "cancel_requested", is_terminal: false },
        { ...run, run_id: "r-complete", status: "completed", is_terminal: true },
        { ...run, run_id: "r-cancelled", status: "cancelled", is_terminal: true },
        { ...run, run_id: "r-failed", status: "failed", is_terminal: true },
        { ...run, run_id: "r-conflict", status: "running", is_terminal: true },
        { ...run, run_id: "r-conflict-2", status: "completed", is_terminal: false },
        { ...run, run_id: "r-new", status: "future_status", is_terminal: false },
        { ...run, run_id: "../invalid", status: "queued", is_terminal: false },
        { ...run, run_id: "r-malformed", status: "running", is_terminal: "false" },
        { ...run, run_id: "r-flag", status: "running", is_terminal: false, read_error: true },
        { run_id: "r-read", status: "read_error", read_error: false },
        { run_id: "../invalid", status: "read_error" },
      ],
      total: 14,
    }),
    {
      state: "partial",
      summary: {
        source: "runs",
        active: 3,
        terminal: 3,
        unclassified: 3,
        readErrors: 3,
        runs: [
          { id: "r-queue", status: "queued" },
          { id: "r-running", status: "running" },
          { id: "r-cancel", status: "cancel_requested" },
          { id: "r-complete", status: "completed" },
          { id: "r-cancelled", status: "cancelled" },
          { id: "r-failed", status: "failed" },
          { id: "r-conflict", status: "unclassified" },
          { id: "r-conflict-2", status: "unclassified" },
          { id: "r-new", status: "unclassified" },
          { id: "r-flag", status: "read_error" },
          { id: "r-read", status: "read_error" },
        ],
      },
      rowErrors: 2,
      totalMismatch: false,
    },
  );
});

test("only a valid empty list gives an empty result", () => {
  assert.equal(summarizeDashboardSource("files", []).state, "empty");
  for (const source of ["jobs", "providers", "runs"]) {
    const result = summarizeDashboardSource(source, { [source]: [], total: 0 });
    assert.equal(result.state, "empty");
    for (const total of [1, null, "0"]) {
      const mismatch = summarizeDashboardSource(source, { [source]: [], total });
      assert.equal(mismatch.state, "partial");
      assert.equal(mismatch.totalMismatch, true);
    }
    assert.equal(summarizeDashboardSource(source, { [source]: [null], total: 1 }).state, "partial");
    assert.deepEqual(summarizeDashboardSource(source, []), { state: "unavailable", reason: "response" });
    assert.deepEqual(summarizeDashboardSource(source, { total: 0 }), { state: "unavailable", reason: "response" });
  }
  assert.deepEqual(summarizeDashboardSource("files", { files: [] }), { state: "unavailable", reason: "response" });
});

test("GET failures preserve source and failure reason without producing counts", async (t) => {
  const cases = [
    ["files", "/api/task-catalog", new Response("", { status: 500 }), "response"],
    ["jobs", "/api/harness/jobs", new Response("", { status: 503 }), "connection"],
    ["providers", "/api/harness/providers", new Response("", { status: 502 }), "connection"],
    ["runs", "/api/harness/runs", new Response("", { status: 401 }), "authentication"],
    ["runs", "/api/harness/runs", new Response("", { status: 403 }), "authentication"],
    ["jobs", "/api/harness/jobs", new Response("", { status: 500 }), "response"],
    ["providers", "/api/harness/providers", new Response("invalid json"), "response"],
    ["runs", "/api/harness/runs", new TypeError("Connection failed"), "connection"],
    ["files", "/api/task-catalog", new TypeError("Connection failed"), "response"],
  ];
  const signal = new AbortController().signal;
  const mockFetch = t.mock.method(globalThis, "fetch");
  for (const [source, url, response, reason] of cases) {
    mockFetch.mock.mockImplementationOnce(async () => {
      if (response instanceof Error) throw response;
      return response;
    });
    assert.deepEqual(await readDashboardSource(source, signal), { state: "unavailable", reason });
    assert.deepEqual(mockFetch.mock.calls.at(-1).arguments, [
      url,
      {
        method: "GET",
        cache: "no-store",
        credentials: "omit",
        signal,
      },
    ]);
  }
});

test("paused and pause-requested runs count as active, never as terminal", () => {
  for (const status of ["pause_requested", "paused"]) {
    assert.equal(classifyRunStatus({ status, is_terminal: false }), status);
    assert.equal(classifyRunStatus({ status, is_terminal: true }), "unclassified");
  }
});
