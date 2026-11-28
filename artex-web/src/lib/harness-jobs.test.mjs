import {
  beginStart,
  canSubmitNewStart,
  classifyPublication,
  classifyRunOutcome,
  formatPermissionStatus,
  onLookupResponse,
  onStartHttpResponse,
  onStartTransportError,
  resetForExplicitNewRun,
} from "./harness-jobs.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("duplicate clicks and uncertain responses block new starts without auto-retry", () => {
  const idle = { phase: "idle" };
  assert.equal(canSubmitNewStart(idle), true);

  const submitting = beginStart(idle, "local-baseline", "req-00000001");
  assert.equal(submitting.phase, "submitting");
  assert.equal(canSubmitNewStart(submitting), false);
  // Duplicate click while submitting is ignored.
  assert.deepEqual(beginStart(submitting, "local-baseline", "req-00000002"), submitting);

  // Transport error moves to uncertain; never auto-retries; blocks new starts.
  const uncertain = onStartTransportError(submitting);
  assert.equal(uncertain.phase, "uncertain");
  assert.equal(canSubmitNewStart(uncertain), false);
  assert.deepEqual(resetForExplicitNewRun(uncertain), uncertain);

  // Lookup failure (502/503) is NOT proof of non-creation.
  assert.deepEqual(onLookupResponse(uncertain, 502, null), uncertain);
  assert.deepEqual(onLookupResponse(uncertain, 503, { error: { code: "busy" } }), uncertain);

  // Lookup finding the created run recovers the existing run_id.
  const recovered = onLookupResponse(uncertain, 200, {
    status: "created",
    run_id: "local-baseline-abc12345",
  });
  assert.equal(recovered.phase, "started");
  assert.equal(recovered.runId, "local-baseline-abc12345");
  assert.equal(recovered.replayed, true);

  // Explicit new run is allowed after resolution.
  const reset = resetForExplicitNewRun(recovered);
  assert.deepEqual(reset, idle);
});

test("confirmed non-creation from 403 or lookup 404 unlocks explicit new start", () => {
  const submitting = beginStart({ phase: "idle" }, "local-baseline", "req-00000003");
  const denied = onStartHttpResponse(submitting, 403, { error: { message: "denied" } });
  assert.equal(denied.phase, "confirmed_not_created");
  assert.equal(canSubmitNewStart(denied), true);

  const uncertain = onStartHttpResponse(beginStart({ phase: "idle" }, "local-baseline", "req-00000004"), 503, null);
  assert.equal(uncertain.phase, "uncertain");
  const stillPending = onLookupResponse(uncertain, 200, { status: "pending" });
  assert.equal(stillPending.phase, "uncertain");
  assert.equal(canSubmitNewStart(stillPending), false);

  const failedBeforeStart = onLookupResponse(stillPending, 200, {
    status: "failed_before_start",
    reason_code: "provider_config_error",
  });
  assert.equal(failedBeforeStart.phase, "confirmed_not_created");
  assert.equal(canSubmitNewStart(failedBeforeStart), true);

  const confirmed = onLookupResponse(uncertain, 404, { error: { code: "start_request_not_found" } });
  assert.equal(confirmed.phase, "confirmed_not_created");
  assert.equal(canSubmitNewStart(confirmed), true);
});

test("completed run without settlement is incomplete and submitted permission is never approved", () => {
  const incomplete = classifyRunOutcome({
    run_id: "local-baseline-1",
    job_id: "local-baseline",
    status: "completed",
    is_terminal: true,
    stop_reason: "planner_completed",
    objective_outcome: null,
    settlement_missing: true,
    objective: "obj",
    started_at: null,
    ended_at: null,
    last_event_seq: 1,
  });
  assert.equal(incomplete?.code, "incomplete");
  assert.match(incomplete?.label ?? "", /정산 없음/);

  const submitted = formatPermissionStatus({ status: "submitted" });
  assert.equal(submitted.approved, false);
  assert.match(submitted.label, /미승인/);

  const approved = formatPermissionStatus({ status: "approved" });
  assert.equal(approved.approved, true);
});

test("publication classifier separates unpublished, corrupt/mismatched read errors, and verified reports", () => {
  assert.equal(
    classifyPublication({ status: 200, data: { published: false, revisions: [] } }, null, null, "run-1", 0).state,
    "unpublished",
  );
  // 409 revision_identity_mismatch must be classified as read_error, never unpublished.
  assert.equal(
    classifyPublication(
      { status: 409, data: { error: { code: "revision_identity_mismatch" } } },
      null,
      null,
      "run-1",
      0,
    ).state,
    "read_error",
  );
  assert.equal(
    classifyPublication(
      { status: 200, data: { published: true, revisions: [{ revision: 0 }] } },
      {
        status: 200,
        data: {
          run_id: "other-run",
          revision: 0,
          settlement: { run: "other-run", id: "d1", objective_outcome: "achieved" },
        },
      },
      { status: 200, text: "# report" },
      "run-1",
      0,
    ).state,
    "read_error",
  );
  assert.equal(
    classifyPublication(
      { status: 200, data: { published: true, revisions: [{ revision: 1 }] } },
      {
        status: 200,
        data: { run_id: "run-1", revision: 0, settlement: { run: "run-1", id: "d1", objective_outcome: "achieved" } },
      },
      { status: 200, text: "# report" },
      "run-1",
      1,
    ).state,
    "read_error",
  );
  const ok = classifyPublication(
    { status: 200, data: { published: true, revisions: [{ revision: 1 }] } },
    {
      status: 200,
      data: { run_id: "run-1", revision: 1, settlement: { run: "run-1", id: "d1", objective_outcome: "achieved" } },
    },
    { status: 200, text: "# report" },
    "run-1",
    1,
  );
  assert.equal(ok.state, "published");
  if (ok.state === "published") {
    assert.equal(ok.revision, 1);
    assert.equal(ok.outcomeLabel, "목표 달성");
  }
});
