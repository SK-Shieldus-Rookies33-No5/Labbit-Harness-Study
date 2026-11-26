import assert from "node:assert/strict";
import test from "node:test";

import { publishedConclusion, revisionNumbers } from "../lib/report-view.mjs";

const runId = "007";
const seed = {
  run_id: runId,
  schema_version: "base-harness-export-1",
  status: "completed",
  stop_reason: "planner_completed",
  objective_outcome: "achieved",
  settlement: {
    run: runId,
    id: "decision-fixture",
    status: "completed",
    stop_reason: "planner_completed",
    objective_outcome: "achieved",
    assessment: "complete",
  },
};

test("history keeps zero and declines duplicate, foreign or malformed registrations", () => {
  const row = (revision) => ({ run_id: runId, revision, registered: true, readable: null });
  const history = (revisions) => ({ run_id: runId, revisions });
  assert.deepEqual(revisionNumbers(history([row(0), row(1)]), runId), [1, 0]);
  assert.deepEqual(revisionNumbers(history([]), runId), []);
  for (const rows of [[row(0), row(0)], [row("0")], [row(10000)], [{ ...row(0), run_id: "7" }]]) {
    assert.equal(revisionNumbers(history(rows), runId), null);
  }
});

test("published conclusions check identity, schema and settlement before confirming a verdict", () => {
  assert.equal(publishedConclusion(seed, runId, 0)?.label, "목표 달성");
  const correction = { ...seed, revision: 1, settlement: { ...seed.settlement, parent: "prior" } };
  assert.equal(publishedConclusion(correction, runId, 1)?.label, "목표 달성");
  const later = { ...seed, revision: 1, schema_version: "base-harness-report-rev-1" };
  assert.equal(publishedConclusion(later, runId, 1)?.label, "목표 달성");
  for (const malformed of [
    { ...seed, run_id: "7" },
    { ...seed, revision: null },
    { ...seed, revision: 1 },
    { ...seed, schema_version: "base-harness-report-rev-1" },
    { ...seed, settlement: { ...seed.settlement, run: "7" } },
    { ...seed, settlement: { ...seed.settlement, assessment: "incomplete" } },
    { ...seed, objective_outcome: "incomplete" },
  ]) {
    assert.equal(publishedConclusion(malformed, runId, 0), null);
  }
  assert.equal(publishedConclusion({ ...seed, revision: 1 }, runId, 1), null);
});
