import { currentOutcomeLabel, finalOutcomeLabel, lifecycleLabel } from "./run-view.mjs";
import assert from "node:assert/strict";
import test from "node:test";

// Contract: the jobs server reports a CLI run whose process ended before it settled as
// status "interrupted", is_terminal true, objective_outcome "interrupted" (ui_jobs.py).

test("an interrupted run is labelled 중단됨 and is terminal", () => {
  assert.equal(lifecycleLabel("interrupted"), "중단됨");
  const run = { status: "interrupted", is_terminal: true, objective_outcome: "interrupted" };
  assert.equal(currentOutcomeLabel(run), "중단됨");
  assert.equal(finalOutcomeLabel("interrupted", "interrupted"), "중단됨");
});

test("interrupted never borrows another verdict or shows one while not terminal", () => {
  // Paired: the same status without the terminal flag has no outcome yet.
  assert.equal(
    currentOutcomeLabel({ status: "interrupted", is_terminal: false, objective_outcome: "interrupted" }),
    null,
  );
  // An interrupted run cannot claim the objective was achieved.
  assert.equal(finalOutcomeLabel("interrupted", "achieved"), null);
  assert.equal(
    currentOutcomeLabel({ status: "interrupted", is_terminal: true, objective_outcome: "achieved" }),
    "판정 확인 불가",
  );
  // Existing labels are unchanged.
  assert.equal(lifecycleLabel("running"), "진행 중");
  assert.equal(lifecycleLabel("cancelled"), "취소됨");
  assert.equal(lifecycleLabel("future_status"), "알 수 없는 상태");
});
