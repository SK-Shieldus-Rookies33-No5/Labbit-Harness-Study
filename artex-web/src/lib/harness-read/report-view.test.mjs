import { publishedConclusion, reportError, revisionNumbers } from "./report-view.mjs";
import assert from "node:assert/strict";
import test from "node:test";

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

test("latest-only history admits an empty list or a single registered SQLite head", () => {
  const row = (revision) => ({ run_id: runId, revision, registered: true });
  const head = (revisions) => ({ run_id: runId, latest_only: true, revisions });
  assert.deepEqual(revisionNumbers(head([]), runId), []);
  assert.deepEqual(revisionNumbers(head([row(0)]), runId), [0]);
  assert.deepEqual(revisionNumbers(head([row(1)]), runId), [1]);
  assert.equal(revisionNumbers(head([row(0), row(1)]), runId), null);
  assert.match(reportError({ status: 501, code: "revision_unavailable" }), /파일 기반/);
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

const approval = {
  run_id: runId,
  revision: 0,
  schema_version: "base-harness-approval-workflow-rev-1",
  settlement: {
    ...seed.settlement,
    version: "approval-workflow-v1",
    id: "a".repeat(64),
  },
};
const downgrade = {
  ...approval,
  revision: 1,
  settlement: {
    ...approval.settlement,
    id: "b".repeat(64),
    parent: approval.settlement.id,
    objective_outcome: "incomplete",
    assessment: "incomplete",
  },
};

test("approval publications display the selected settlement, including revision zero", () => {
  assert.deepEqual(publishedConclusion(approval, runId, 0), {
    label: "목표 달성",
    settlement: approval.settlement,
  });
  assert.deepEqual(publishedConclusion(downgrade, runId, 1), {
    label: "목표 미달",
    settlement: downgrade.settlement,
  });
  assert.equal(
    publishedConclusion(
      {
        ...downgrade,
        status: "completed",
        stop_reason: "planner_completed",
        objective_outcome: "incomplete",
      },
      runId,
      1,
    )?.label,
    "목표 미달",
  );
});

test("approval conclusions require explicit identity and consistent verdicts", () => {
  const { revision: _, ...withoutRevision } = approval;
  for (const malformed of [
    withoutRevision,
    { ...approval, revision: "0" },
    { ...approval, run_id: "7" },
    { ...approval, schema_version: "base-harness-approval-workflow-rev-2" },
    { ...approval, status: "failed" },
    { ...approval, stop_reason: "cancelled" },
    { ...approval, objective_outcome: "incomplete" },
    { ...approval, settlement: { ...approval.settlement, run: "7" } },
    { ...approval, settlement: { ...approval.settlement, id: "" } },
    { ...approval, settlement: { ...approval.settlement, version: "legacy" } },
    { ...approval, settlement: { ...approval.settlement, assessment: "incomplete" } },
    { ...approval, settlement: { ...approval.settlement, stop_reason: "planner_round_budget" } },
  ]) {
    assert.equal(publishedConclusion(malformed, runId, 0), null);
  }
  assert.equal(publishedConclusion(downgrade, runId, 0), null);
  assert.equal(publishedConclusion({ ...approval, revision: 1 }, runId, 1), null);
});
