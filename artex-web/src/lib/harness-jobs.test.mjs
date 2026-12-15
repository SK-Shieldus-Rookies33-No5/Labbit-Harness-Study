import {
  beginStart,
  buildProviderApiFormatFields,
  hasValidProviderApiFields,
  activeRunForJob,
  isCliRun,
  isHarnessJobSummary,
  isHarnessRunSnapshot,
  isManagedRun,
  isReadOnlyLiveRun,
  isHarnessProviderSummary,
  parseProviderCatalog,
  buildFileDownloadField,
  buildJobScopeFields,
  buildOutputField,
  buildPrivateToolsField,
  containsMaskedMarker,
  CONTEXT_MODE_LABELS,
  CONTEXT_MODES,
  contextModeLabel,
  contextModeOf,
  parseInvalidJobs,
  routeIssueLines,
  buildStartBody,
  buildWorkerProfileProviderIds,
  canSubmitNewStart,
  classifyPublication,
  classifyRunOutcome,
  formatPermissionStatus,
  hasUndisplayedCoverage,
  onLookupResponse,
  onStartHttpResponse,
  onStartTransportError,
  parseAttachmentSummaries,
  parseChecklistPdfCatalog,
  postRunControl,
  profileOverrideRows,
  readAttachments,
  remainingRunSeconds,
  resetForExplicitNewRun,
  RUN_CONTROL_ERRORS,
  runControlFailureMessage,
  runControls,
  createRequestSequencer,
  verificationOptionLabels,
  coverageUnlockLabels,
  parseServerOptions,
  runOptionLabels,
  serverOptionLabels,
  startNoticeLines,
  startRefusalLines,
} from "./harness-jobs.ts";
import { registerTestResolution } from "./ts-resolution-hooks.mjs";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("remaining run time uses the configured limit and a verified start timestamp", () => {
  const job = { timeouts: { run_s: 120 } };
  const run = { status: "running", started_at: "2026-01-01T00:00:00Z", is_terminal: false };
  const now = Date.parse("2026-01-01T00:00:30Z");
  assert.equal(remainingRunSeconds(job, run, now), 90);
  assert.equal(remainingRunSeconds(job, run, now + 200_000), 0);
  assert.equal(remainingRunSeconds(job, { ...run, is_terminal: true }, now), null);
  assert.equal(remainingRunSeconds(job, { ...run, status: "cancel_requested" }, now), null);
  // A paused run's deadline is extended by the paused time; a wall-clock estimate would be wrong.
  assert.equal(remainingRunSeconds(job, { ...run, status: "paused" }, now), null);
  assert.equal(remainingRunSeconds(job, { ...run, started_at: null }, now), null);
  assert.equal(remainingRunSeconds({ timeouts: { run_s: null } }, run, now), null);
  assert.equal(remainingRunSeconds({}, run, now), null);
  assert.equal(remainingRunSeconds({}, undefined, now), null);
});

const runOptions = {
  ledger_projection: "sliding_window",
  ledger_fold_threshold_bytes: null,
  core_compat: false,
  planner_prompt_mode: "default",
  run_notes: false,
  pi_compaction: false,
  requirements: 0,
};
const coverageUnlock = { passive_http_verify: false, auth_token_tamper_verify: false, write_policy: null };

test("a malformed job is isolated before displaying the remaining time, tools and route issues", () => {
  const job = {
    job_id: "job-1",
    name: "Job",
    schema_version: "experiment-1",
    objective: "Test",
    target: { base_url: "https://example.test", allowed_hosts: ["example.test"] },
    budgets: { stop_on_worker_failure: false },
    loop: {},
    timeouts: { run_s: 120, request_s: null },
    has_criteria: false,
    provider: { source: "env", file_name: null, exists: null },
    auth_header: null,
    file_download: null,
    private_tools: { sqlmap_sqli_scan: { methods: ["GET"] } },
    edit_guards: {
      routes: [{ field: "provider_file", reason: "missing" }],
      output_custom: false,
      private_tools_custom: false,
    },
  };
  const invalid = [
    { timeouts: undefined },
    { timeouts: { run_s: "120" } },
    { target: [] },
    { target: { ...job.target, allowed_hosts: [null] } },
    { private_tools: "bad" },
    { edit_guards: { ...job.edit_guards, routes: [null] } },
    { edit_guards: { ...job.edit_guards, routes: [{ field: "constructor", reason: "external" }] } },
    { provider: {} },
    { worker_profiles: [false] },
    { planner_guidance: [null] },
    { worker_profile_providers: { p: null } },
    { loop: [] },
    { budgets: { max_steps: [] } },
    { coverage_checks: { bola: { methods: [null] } } },
    { auth_header: {} },
    { run_options: { ...runOptions, core_compat: "yes" } },
    { run_options: { ...runOptions, requirements: 1.5 } },
    { run_options: null },
    { coverage_unlock: { ...coverageUnlock, write_policy: { mode: "off" } } },
    { coverage_unlock: { passive_http_verify: true } },
    { start_refusals: [1] },
    { start_notices: "sandbox_proxy_unavailable" },
  ].map((fields, i) => ({ ...job, job_id: "invalid-" + i, ...fields }));
  const valid = [...invalid, job, { ...job, job_id: "job-2", timeouts: {} }].filter(isHarnessJobSummary);
  assert.deepEqual(
    valid.map((j) => j.job_id),
    ["job-1", "job-2"],
  );
  assert.deepEqual(verificationOptionLabels(valid[0]), ["sqlmap_sqli_scan (GET)"]);
  assert.deepEqual(routeIssueLines(valid[0]), ["공통 제공자 (provider_file): 파일 없음"]);
  const run = { status: "running", started_at: "2026-01-01T00:00:00Z" };
  assert.deepEqual(
    valid.map((j) => remainingRunSeconds(j, run, Date.parse(run.started_at))),
    [120, null],
  );
});


test("attachment reads preserve UTF-8 bytes, order, duplicate names and prior selections", async () => {
  const original = Buffer.from('\ufeff한글😀\r\n"\\\n');
  const selected = await readAttachments([], [
    new File([original], "same.txt", { type: "application/octet-stream" }),
    new File([""], "same.txt"),
  ]);
  assert.deepEqual(selected.map(({ name, size_bytes }) => [name, size_bytes]), [
    ["same.txt", original.length], ["same.txt", 0],
  ]);
  assert.deepEqual(Buffer.from(selected[0].text), original);
  assert.deepEqual(JSON.parse(buildStartBody("req-000000000000000000000000", selected)).attachments, [
    { name: "same.txt", text: original.toString() }, { name: "same.txt", text: "" },
  ]);
  await assert.rejects(readAttachments(selected, [new File([Buffer.from([0xff])], "bad.txt")]));
  await assert.rejects(readAttachments(selected, [new File(["\0"], "bad.txt")]));
  await assert.rejects(readAttachments(selected, [new File(["valid"], "a\u202eb")]));
  assert.equal(selected.length, 2);
});

test("file drafts enforce count and wire-byte limits before sending", async () => {
  const req = "req-000000000000000000000000";
  const fileLimit = 1024 * 1024;
  const requestLimit = 2 * 1024 * 1024;
  const text = '\ufeff한글😀\r\n"\\';
  const fullSizeFile = new File([text, "x".repeat(fileLimit - Buffer.byteLength(text))], "한글");
  const files = await readAttachments([], [fullSizeFile, new File([], "second.txt")]);
  assert.equal(files[0].size_bytes, fileLimit);
  const initial = Buffer.byteLength(buildStartBody(req, files));
  files[1].text = "x".repeat(requestLimit - initial);
  assert.equal(Buffer.byteLength(buildStartBody(req, files)), requestLimit);
  assert.throws(() => buildStartBody(req, files, "temporary-key"), RangeError);
  files[1].text += "x";
  assert.throws(() => buildStartBody(req, files), RangeError);
  const empty = new File([], "empty.txt");
  assert.equal((await readAttachments([], Array(20).fill(empty))).length, 20);
  await assert.rejects(readAttachments([], Array(21).fill(empty)), RangeError);
  let reads = 0;
  await assert.rejects(readAttachments([], [{
    name: "large.txt", size: fileLimit + 1, arrayBuffer: () => { reads++; },
  }]), RangeError);
  assert.equal(reads, 0);
});

test("run API key is optional, validated, and only included in the start request", () => {
  const req = "req-000000000000000000000000";
  const withoutKey = JSON.parse(buildStartBody(req, []));
  assert.deepEqual(withoutKey, { start_request_id: req });
  const withKey = JSON.parse(buildStartBody(req, [], "test-api-key"));
  assert.deepEqual(withKey, { start_request_id: req, api_key: "test-api-key" });
  for (const invalid of [" ", "line\nbreak", "한글", "x".repeat(4097)]) {
    assert.throws(() => buildStartBody(req, [], invalid), RangeError);
  }
});

test("a new start and an idempotent replay retain the same run identity", () => {
  const submitting = beginStart({ phase: "idle" }, "fixture", "req-00000001");
  for (const [status, replayed] of [[201, false], [200, true]]) {
    const started = onStartHttpResponse(submitting, status, { run_id: "run-1" });
    assert.deepEqual(started, { ...submitting, phase: "started", runId: "run-1", replayed });
  }
});

test("definitive transport rejections allow editing, uncertain responses keep the fence", () => {
  const submitting = beginStart({ phase: "idle" }, "fixture", "req-00000001");
  for (const status of [400, 413, 415]) {
    const state = onStartHttpResponse(submitting, status, null);
    assert.equal(state.phase, "confirmed_not_created");
    assert.equal(canSubmitNewStart(state), true);
  }
  for (const status of [409, 503]) {
    assert.equal(onStartHttpResponse(submitting, status, null).phase, "uncertain");
  }
  assert.deepEqual(parseAttachmentSummaries(undefined), []);
  assert.deepEqual(parseAttachmentSummaries([]), []);
  assert.equal(parseAttachmentSummaries(null), null);
});

test("PDF wire data stays canonical at 1 MiB and attachment detail uses ordered IDs", async () => {
  const req = "req-000000000000000000000000";
  const raw = Buffer.alloc(1024 * 1024, 0x82);
  raw.write("%PDF-1.4\n");
  raw.write("%%EOF", raw.length - 5);
  const first = new File([raw.subarray(0, 80)], "같은.pdf", { type: "application/pdf" });
  const full = new File([raw], first.name);
  const mixed = await readAttachments([], [new File(["\ufeff한글"], "bom.txt"), first, full]);
  const payload = JSON.parse(buildStartBody(req, mixed)).attachments;
  assert.deepEqual(payload[0], { name: "bom.txt", text: "\ufeff한글" });
  assert.deepEqual(payload[2], {
    name: first.name, media_type: "application/pdf", data_base64: raw.toString("base64"),
  });
  const detail = [
    { name: "bom.txt", size_bytes: 9 },
    { name: first.name, size_bytes: 80, id: "d02", media_type: "application/pdf" },
    { name: first.name, size_bytes: raw.length, id: "d03", media_type: "application/pdf" },
  ];
  assert.deepEqual(parseAttachmentSummaries(detail), detail);
  assert.equal(parseAttachmentSummaries([detail[0], detail[2], detail[1]]), null);
  await assert.rejects(readAttachments([], [new File(["text"], "extension-only.pdf")]), /PDF/);
  await assert.rejects(readAttachments([], [new File(["text"], "bad.txt", { type: "application/pdf" })]), /PDF/);
  let reads = 0;
  const tracked = () => ({
    name: full.name, size: full.size, slice: (...args) => full.slice(...args),
    arrayBuffer: () => { reads++; throw new Error("full read"); },
  });
  await assert.rejects(readAttachments([], [tracked(), tracked()]), RangeError);
  assert.equal(reads, 0);
});

test("only paired PDF admission status and code confirm failure", () => {
  const submitting = beginStart({ phase: "idle" }, "fixture", "req-00000001");
  const uncertain = onStartTransportError(submitting);
  for (const [code, status] of [
    ["pdf_unreadable", 400], ["pdf_encrypted", 400], ["pdf_limit_exceeded", 400],
    ["pdf_parser_unavailable", 503], ["pdf_parser_busy", 503], ["pdf_parser_timeout", 503],
  ]) {
    const matched = onStartHttpResponse(submitting, status, { error: { code } });
    const crossed = onStartHttpResponse(submitting, status === 400 ? 503 : 400, { error: { code } });
    assert.equal(matched.phase, "confirmed_not_created");
    assert.equal(crossed.phase, "uncertain");
    const lookedUp = onLookupResponse(uncertain, 200, { status: "failed_before_start", reason_code: code });
    assert.equal(lookedUp.phase, "confirmed_not_created");
    assert.equal(lookedUp.reason, matched.reason);
  }
  for (const status of [400, 503]) {
    const unknown = onStartHttpResponse(submitting, status, { error: { code: "pdf_unknown" } });
    assert.equal(unknown.phase, "uncertain");
    assert.equal(canSubmitNewStart(unknown), false);
  }
});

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
  const pending = onLookupResponse(uncertain, 200, { status: "pending" });
  assert.equal(beginStart(pending, "local-baseline", "req-00000002"), pending);
  const recovered = onLookupResponse(pending, 200, {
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

test("an interrupted CLI run is terminal, labelled 중단됨 and offers no control", () => {
  const base = {
    run_id: "cli-run-1",
    job_id: "cli-exp",
    stop_reason: "process_terminated",
    settlement_missing: false,
    objective: "obj",
    started_at: null,
    ended_at: null,
    last_event_seq: 1,
    source: "cli",
  };
  const interrupted = { ...base, status: "interrupted", is_terminal: true, objective_outcome: "interrupted" };
  assert.deepEqual(classifyRunOutcome(interrupted), { code: "interrupted", label: "중단됨" });
  assert.equal(isHarnessRunSnapshot(interrupted), true);
  assert.equal(isReadOnlyLiveRun(interrupted), false);
  assert.deepEqual(runControls(interrupted).available, false);
  // Paired: a live CLI run is still read-only live and has no outcome yet.
  const running = { ...base, status: "running", is_terminal: false, stop_reason: null, objective_outcome: null };
  assert.equal(classifyRunOutcome(running), null);
  assert.equal(isReadOnlyLiveRun(running), true);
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

test("publication requires a listed revision, typed settlement and nonblank Markdown", () => {
  const history = { run_id: "r", published: true, revisions: [{ revision: 2 }, { revision: 0 }] };
  const settlement = { run: "r", id: "s", objective_outcome: "achieved" };
  const report = { run_id: "r", settlement, revision: 2 };
  const read = (options = {}) =>
    classifyPublication(
      { status: 200, data: { ...history, ...options.history } },
      {
        status: options.jsonStatus ?? 200,
        data: { ...report, settlement: { ...settlement, ...options.settlement }, ...options.report },
      },
      { status: options.mdStatus ?? 200, text: options.text ?? "# body" },
      "r",
      options.revision ?? 2,
    );
  for (const [objective_outcome, label] of Object.entries({
    achieved: "목표 달성",
    incomplete: "목표 미달",
    failed: "실패",
    cancelled: "취소됨",
  })) {
    assert.equal(read({ settlement: { objective_outcome } }).outcomeLabel, label);
  }
  const { revision, ...legacy } = report;
  assert.equal(
    classifyPublication(
      { status: 200, data: history },
      { status: 200, data: legacy },
      { status: 200, text: "# legacy" },
      "r",
      0,
    ).state,
    "published",
  );
  for (const options of [
    ...[["achieved"], undefined, "unknown", "constructor"].map((objective_outcome) => ({
      settlement: { objective_outcome },
    })),
    { settlement: { id: "  " } },
    { settlement: { run: "other" } },
    { text: " \t\n" },
    { history: { run_id: "other" } },
    { history: { revisions: [{ run_id: "other", revision }] } },
    { history: { revisions: [{ revision, registered: false }] } },
    { history: { revisions: [{ revision: 1 }] } },
    { history: { latest_only: true, revisions: [{ revision: 3 }] } },
    { history: { revisions: [] } },
    { jsonStatus: 503 },
    { mdStatus: 503 },
  ]) {
    assert.deepEqual(read(options), { state: "read_error", label: "조회 오류" }, JSON.stringify(options));
  }
});

const providers = [{ provider_id: "p1" }, { provider_id: "p2" }];
const profiles = [{ id: "sqli_proof" }, { id: "general" }];
const find = (rows, id) => rows.find((row) => row.profileId === id);

test("rows are the sorted union of profiles and existing overrides", () => {
  const job = { worker_profile_provider_ids: { sqli_proof: "p1", old_profile: "p2" } };
  const rows = profileOverrideRows(job, profiles, providers);
  assert.deepEqual(rows.map((row) => row.profileId), ["general", "old_profile", "sqli_proof"]);
  assert.equal(find(rows, "sqli_proof").current, "p1");
  assert.equal(find(rows, "general").current, "");
  assert.equal(find(rows, "old_profile").deleted, true);
  assert.equal(find(rows, "sqli_proof").deleted, false);
});

test("a failed profile list shows only existing overrides and never marks them deleted", () => {
  const job = { worker_profile_provider_ids: { sqli_proof: "p1" } };
  const rows = profileOverrideRows(job, null, providers);
  assert.deepEqual(rows.map((row) => row.profileId), ["sqli_proof"]);
  assert.equal(rows[0].deleted, false);
  assert.equal(rows[0].profileListUnavailable, true);
  assert.deepEqual(profileOverrideRows(undefined, null, providers), []);
});

test("a current provider id missing from providers gets a synthesized option, including an empty list", () => {
  const job = { worker_profile_provider_ids: { sqli_proof: "gone" } };
  for (const list of [providers, []]) {
    const row = find(profileOverrideRows(job, profiles, list), "sqli_proof");
    assert.deepEqual(row.missingOption, { value: "gone", label: "gone (목록에 없음)" });
  }
  assert.equal(find(profileOverrideRows({ worker_profile_provider_ids: { sqli_proof: "p1" } }, profiles, providers), "sqli_proof").missingOption, null);
});

test("external paths are flagged and carry no declared value", () => {
  const job = {
    worker_profile_provider_ids: {},
    worker_profile_providers: { sqli_proof: { source: "path", file_name: "x.json", exists: true } },
  };
  const row = find(profileOverrideRows(job, profiles, providers), "sqli_proof");
  assert.equal(row.external, true);
  assert.equal(row.current, "");
  const declared = profileOverrideRows(
    { ...job, worker_profile_provider_ids: { sqli_proof: "p1" } },
    profiles,
    providers,
  );
  assert.equal(find(declared, "sqli_proof").external, false);
});

test("malformed optional fields are ignored", () => {
  for (const bad of [null, "x", [], 7, { "bad key!": "p1", sqli_proof: 3, general: "  " }]) {
    const rows = profileOverrideRows(
      { worker_profile_provider_ids: bad, worker_profile_providers: bad },
      profiles,
      providers,
    );
    assert.deepEqual(rows.map((row) => row.profileId), ["general", "sqli_proof"]);
    assert.ok(rows.every((row) => row.current === "" && !row.external));
  }
});

test("buildWorkerProfileProviderIds drops blanks and returns undefined when empty", () => {
  assert.deepEqual(buildWorkerProfileProviderIds([["a", "p1"], ["b", ""], ["c", "  "], ["d", " p2 "]]), {
    a: "p1",
    d: "p2",
  });
  assert.equal(buildWorkerProfileProviderIds([["a", ""]]), undefined);
  assert.equal(buildWorkerProfileProviderIds([]), undefined);
});

test("edit payload sends only the displayed coverage check plus the loaded revision", () => {
  const revision = "a".repeat(64);
  // A job that also declares sqli: the GET value is never echoed back.
  const job = {
    revision,
    coverage_checks: { bola: { methods: ["GET"] }, sqli: { targets: [{ path: "[path]" }] } },
  };
  const on = buildJobScopeFields({ isEdit: true, coverageBola: true, revision: job.revision });
  assert.deepEqual(on, { coverage_checks: { bola: { methods: ["GET"] } }, expected_revision: revision });
  assert.equal(Object.hasOwn(on.coverage_checks, "sqli"), false);
  const off = buildJobScopeFields({ isEdit: true, coverageBola: false, revision: job.revision });
  assert.deepEqual(off, { coverage_checks: { bola: null }, expected_revision: revision });
  assert.equal(JSON.stringify(off).includes("sqli"), false);
  assert.equal(JSON.stringify(off).includes("[path]"), false);
});

test("create payload is unchanged and carries no revision", () => {
  assert.deepEqual(buildJobScopeFields({ isEdit: false, coverageBola: true, revision: "b".repeat(64) }), {
    coverage_checks: { bola: { methods: ["GET"] } },
  });
  assert.deepEqual(buildJobScopeFields({ isEdit: false, coverageBola: false }), {});
  // An edit without a known revision (older server) sends no token rather than a wrong one.
  assert.deepEqual(buildJobScopeFields({ isEdit: true, coverageBola: false }), { coverage_checks: { bola: null } });
});

test("undisplayed coverage declarations are detected for the pre-save warning", () => {
  assert.equal(hasUndisplayedCoverage(undefined), false);
  assert.equal(hasUndisplayedCoverage({ coverage_checks: null }), false);
  assert.equal(hasUndisplayedCoverage({ coverage_checks: { bola: { methods: ["GET"] } } }), false);
  assert.equal(hasUndisplayedCoverage({ coverage_checks: { sqli: {} } }), true);
  assert.equal(hasUndisplayedCoverage({ coverage_checks: { bola: { methods: ["GET"] }, sqli: {} } }), true);
});

// reports/ui-config-compatibility-audit.md P1/P2: the edit payload never echoes a lossy projection.
const FD = { target_path: "/etc/hosts", max_depth: 3, expected_markers: ["localhost"] };

test("an untouched stored file_download is omitted so the server keeps the raw section", () => {
  const base = { isEdit: true, hadStored: true, enabled: true, replace: false, draft: { ...FD, target_path: "" } };
  assert.deepEqual(buildFileDownloadField(base), {});
  assert.deepEqual(buildFileDownloadField({ ...base, replace: true, draft: FD }), { file_download: FD });
  assert.deepEqual(buildFileDownloadField({ ...base, enabled: false }), { file_download: null });
  // No stored section: enabling sends the draft; leaving it off sends nothing.
  assert.deepEqual(buildFileDownloadField({ ...base, hadStored: false, draft: FD }), { file_download: FD });
  assert.deepEqual(buildFileDownloadField({ ...base, hadStored: false, enabled: false }), {});
});

test("create keeps its file_download semantics", () => {
  const base = { isEdit: false, hadStored: false, replace: false, draft: FD };
  assert.deepEqual(buildFileDownloadField({ ...base, enabled: true }), { file_download: FD });
  assert.deepEqual(buildFileDownloadField({ ...base, enabled: false }), {});
});

test("a value copied from the redacted summary is recognised before submit", () => {
  assert.equal(containsMaskedMarker({ target_path: "[path]", max_depth: 4 }), true);
  assert.equal(containsMaskedMarker({ expected_markers: ["x[ReDaCtEd]y"] }), true);
  assert.equal(containsMaskedMarker({ "[masked]": 1 }), true);
  assert.equal(containsMaskedMarker(FD), false);
  assert.equal(containsMaskedMarker(undefined), false);
});

test("a custom CLI output location is never rewritten by an edit", () => {
  assert.deepEqual(buildOutputField({ isEdit: true, outputCustom: true, value: "x" }), {});
  assert.deepEqual(buildOutputField({ isEdit: true, outputCustom: false, value: "named" }), { output_subdir: "named" });
  assert.deepEqual(buildOutputField({ isEdit: true, outputCustom: false, value: "" }), { output_subdir: null });
  assert.deepEqual(buildOutputField({ isEdit: false, outputCustom: false, value: "" }), {});
});

test("a custom private tool declaration is omitted; turning sqlmap off is an explicit removal", () => {
  const draft = { approval_url: "http://h/*", methods: ["GET"], max_requests: 40, timeout_s: 540, max_calls: 1 };
  assert.deepEqual(buildPrivateToolsField({ isEdit: true, custom: true, enabled: true, draft }), {});
  assert.deepEqual(buildPrivateToolsField({ isEdit: true, custom: true, enabled: false, draft }), {});
  assert.deepEqual(buildPrivateToolsField({ isEdit: true, custom: false, enabled: true, draft }), {
    private_tools: { sqlmap_sqli_scan: draft },
  });
  assert.deepEqual(buildPrivateToolsField({ isEdit: true, custom: false, enabled: false, draft }), { private_tools: null });
  assert.deepEqual(buildPrivateToolsField({ isEdit: false, custom: false, enabled: false, draft }), {});
});

test("route guards from the server block the sheet and name the field without a path", () => {
  assert.deepEqual(routeIssueLines(undefined), []);
  assert.deepEqual(routeIssueLines({ edit_guards: { routes: [], output_custom: false, private_tools_custom: false } }), []);
  const lines = routeIssueLines({
    edit_guards: {
      routes: [
        { field: "provider_file", reason: "external" },
        { field: "worker_profile_provider_files", profile_id: "bola_idor", reason: "missing" },
      ],
      output_custom: false,
      private_tools_custom: false,
    },
  });
  assert.equal(lines.length, 2);
  assert.match(lines[0], /provider_file/);
  assert.match(lines[1], /bola_idor/);
  const judge = routeIssueLines({
    edit_guards: {
      routes: [{ field: "judge_provider_file", reason: "missing" }],
      output_custom: false,
      private_tools_custom: false,
    },
  });
  assert.deepEqual(judge, ["Judge 제공자 (judge_provider_file): 파일 없음"]);
});

test("invalid definition diagnostics are parsed defensively", () => {
  assert.deepEqual(parseInvalidJobs(undefined), []);
  assert.deepEqual(
    parseInvalidJobs([{ job_id: "historic", error: "$.worker_profiles: must include file_download_proof" },
      { job_id: "../x", error: "bad" }, null, { job_id: "y" }]),
    [{ job_id: "historic", error: "$.worker_profiles: must include file_download_proof" }],
  );
});

test("verification option labels list only the switches a job turned on", () => {
  assert.deepEqual(verificationOptionLabels({ private_tools: null, verification_options: null }), []);
  assert.deepEqual(
    verificationOptionLabels({
      private_tools: { sqlmap_sqli_scan: { methods: ["GET", "POST"] }, pentest_oracle: { methods: ["POST"] } },
      verification_options: {
        bola_read_attestation: true,
        archive_coverage_report: false,
        frontier_coverage_gate: { max_stagnant_rounds: 3, top_k: 7 },
      },
      llm_admission: "review_only",
    }),
    [
      "sqlmap_sqli_scan (GET/POST)",
      "pentest_oracle (POST)",
      "BOLA 읽기 호스트 증명 (bola_read_attestation)",
      "프런티어 커버리지 게이트 (정체 3라운드, top_k 7)",
      "LLM 판정 수용: review_only",
    ],
  );
});

test("a published revision keeps its JSON for the unified report view", () => {
  const report = {
    run_id: "run-1",
    revision: 1,
    settlement: { run: "run-1", id: "s1", objective_outcome: "achieved" },
  };
  const view = classifyPublication(
    { status: 200, data: { published: true, revisions: [{ revision: 1 }] } },
    { status: 200, data: report },
    { status: 200, text: "# 보고서" },
    "run-1",
    1,
  );
  assert.equal(view.state, "published");
  assert.equal(view.report, report);
});


test("group rows come first and leaves routed by a declared group are not external", () => {
  const grouped = [
    { id: "sqli_proof", group: "machine_oracle" },
    { id: "file_download_proof", group: "machine_oracle" },
    { id: "general", group: "recon_auth" },
  ];
  const job = {
    worker_profile_provider_ids: { "group:machine_oracle": "p1", sqli_proof: "p2", "group:gone": "p1" },
    worker_profile_providers: {
      sqli_proof: { source: "config", file_name: "p2.json", exists: true },
      file_download_proof: { source: "config", file_name: "p1.json", exists: true },
    },
  };
  const rows = profileOverrideRows(job, grouped, providers);
  assert.deepEqual(rows.map((row) => row.profileId), [
    "group:gone",
    "group:machine_oracle",
    "group:recon_auth",
    "file_download_proof",
    "general",
    "sqli_proof",
  ]);
  assert.equal(find(rows, "group:machine_oracle").current, "p1");
  assert.equal(find(rows, "group:machine_oracle").isGroup, true);
  assert.equal(find(rows, "group:machine_oracle").deleted, false);
  assert.equal(find(rows, "group:gone").deleted, true);
  assert.equal(find(rows, "file_download_proof").external, false);
  assert.equal(find(rows, "file_download_proof").viaGroup, "machine_oracle");
  assert.equal(find(rows, "sqli_proof").viaGroup, null);
  assert.equal(find(rows, "general").viaGroup, null);
  // A declared group key survives a failed profile list and suppresses the external flag.
  const unavailable = profileOverrideRows(job, null, providers);
  assert.equal(find(unavailable, "group:machine_oracle").current, "p1");
  assert.equal(find(unavailable, "file_download_proof"), undefined);
  assert.equal(find(unavailable, "sqli_proof").external, false);
});

test("a catalog group with no member leaves is known, not deleted", () => {
  const job = { worker_profile_provider_ids: { "group:empty_group": "p1", "group:gone": "p2" } };
  const leaves = [{ id: "general", group: "recon_auth" }];
  const groups = [{ id: "recon_auth" }, { id: "empty_group" }];
  const rows = profileOverrideRows(job, leaves, providers, groups);
  assert.equal(find(rows, "group:empty_group").deleted, false);
  assert.equal(find(rows, "group:empty_group").current, "p1");
  assert.equal(find(rows, "group:gone").deleted, true);
  // An empty catalog group is offered as a row even when nothing declares it yet.
  assert.ok(find(profileOverrideRows(undefined, leaves, providers, groups), "group:empty_group"));
  // Without the catalog (older callers) the empty group cannot be told apart.
  assert.equal(find(profileOverrideRows(job, leaves, providers), "group:empty_group").deleted, true);
});

test("group:<id> worker_profiles survive an untouched sheet save and gate guidance on resolved leaves", async () => {
  const hooks = registerTestResolution({
    "./harness-jobs": "./harness-jobs.ts",
    "./scan-profiles": "./scan-profiles.ts",
  });
  const { buildJobSavePayload, initialSheetState, sqlmapIsDormant } = await import("./job-sheet.ts");
  const { workerScopeDisplay, xssCredentialsAvailable } = await import("./scan-profiles.ts");
  hooks.deregister();

  const declared = ["group:recon_auth", "group:machine_oracle", "group:authz_logic"];
  const resolved = ["general", "file_download_proof", "pentest_oracle", "sqli_proof", "bola_idor"];
  const job = {
    job_id: "bank-full", name: "bank-full", schema_version: "experiment-1",
    objective: "Audit {base_url}",
    target: { base_url: "https://bank.example/", allowed_hosts: ["bank.example"] },
    budgets: {}, loop: {}, timeouts: {}, has_criteria: false, auto_criteria: false,
    revision: "b".repeat(64), output_subdir: "bank-full",
    provider: { source: "json", file_name: "luna.json", exists: true },
    auth_header: null, file_download: null, private_tools: null,
    edit_guards: { routes: [], output_custom: false, private_tools_custom: false },
    worker_profiles: declared,
    worker_profiles_resolved: resolved,
    planner_guidance: ["bola", "sqli"],
  };
  const fields = { base_url: "https://bank.example/", allowed_hosts: "bank.example" };
  const result = buildJobSavePayload({
    job,
    state: initialSheetState(job),
    value: (name) => fields[name] ?? "",
    entries: Object.entries(fields),
    newJobId: () => "unused",
  });
  assert.equal(result.ok, true);
  // The explicit list is omitted, so the server keeps the stored group selectors verbatim ...
  assert.equal("worker_profiles" in result.payload, false);
  // ... and guidance is kept because the groups resolve to bola_idor and sqli_proof.
  assert.deepEqual(result.payload.planner_guidance, ["bola", "sqli"]);

  const display = workerScopeDisplay(declared, resolved);
  assert.equal(display.kind, "explicit");
  assert.deepEqual(display.items.map((item) => item.id), declared);
  assert.deepEqual(display.expandedTo, resolved);
  assert.equal(xssCredentialsAvailable(declared, resolved), false);
  assert.equal(xssCredentialsAvailable(["group:browser_verify"], ["xss_proof"]), true);
  // general comes from group:recon_auth, so a stored sqlmap declaration is not dormant.
  assert.equal(sqlmapIsDormant({ ...job, private_tools: { sqlmap_sqli_scan: {} } }), false);
});

test("run controls offer 일시정지 for active runs, 재개 for paused runs and nothing for finished runs", () => {
  const run = (status, extra = {}) => ({ status, is_terminal: false, ...extra });
  const pick = (r) => {
    const { canPause, canResume, canStop, paused } = runControls(r);
    return [canPause, canResume, canStop, paused];
  };
  assert.deepEqual(pick(run("running")), [true, false, true, false]);
  assert.deepEqual(pick(run("queued")), [true, false, true, false]);
  assert.deepEqual(pick(run("pause_requested")), [false, true, true, true]);
  assert.deepEqual(pick(run("paused")), [false, true, true, true]);
  assert.deepEqual(pick(run("cancel_requested")), [false, false, false, false]);
  for (const status of ["completed", "cancelled", "failed"]) {
    assert.deepEqual(pick(run(status, { is_terminal: true })), [false, false, false, false], status);
  }
  assert.deepEqual(pick(run("running", { read_error: true })), [false, false, false, false]);
  assert.deepEqual(pick(undefined), [false, false, false, false]);
  assert.deepEqual(Object.keys(RUN_CONTROL_ERRORS).sort(), ["cancel", "pause", "resume"]);
});

test("a CLI or unknown-source run offers no lifecycle control in any active status", () => {
  const flags = (r) => {
    const { available, canPause, canResume, canStop } = runControls(r);
    return [available, canPause, canResume, canStop];
  };
  const active = ["running", "queued", "paused", "pause_requested", "cancel_requested"];
  for (const status of active) {
    const managed = { status, is_terminal: false };
    // Paired allow case: the same status without a source stays eligible.
    assert.equal(runControls(managed).available, true, status);
    assert.equal(isReadOnlyLiveRun(managed), false, status);
    for (const source of ["cli", "imported", ""]) {
      const run = { ...managed, source };
      assert.deepEqual(flags(run), [false, false, false, false], `${source}:${status}`);
      // `paused` describes the status, not a permission: it matches the managed run's value.
      assert.equal(runControls(run).paused, runControls(managed).paused, `${source}:${status}`);
      assert.equal(isReadOnlyLiveRun(run), true, `${source}:${status}`);
    }
  }
  assert.equal(runControls({ status: "paused", is_terminal: false, source: "cli" }).paused, true);
  assert.equal(runControls({ status: "running", is_terminal: false, source: "cli" }).paused, false);
  // Eligibility is not "some action is enabled": a managed cancel_requested run is available.
  assert.deepEqual(flags({ status: "cancel_requested", is_terminal: false }), [true, false, false, false]);
  assert.deepEqual(flags({ status: "running", is_terminal: false }), [true, true, false, true]);
  for (const gone of [
    { status: "completed", is_terminal: true },
    { status: "running", is_terminal: false, read_error: true },
    undefined,
    null,
  ]) {
    assert.equal(runControls(gone).available, false);
    assert.equal(isReadOnlyLiveRun(gone && { ...gone, source: "cli" }), false);
  }

  assert.equal(isCliRun({ source: "cli" }), true);
  for (const run of [{}, { source: "imported" }, { source: "CLI" }, undefined, null]) {
    assert.equal(isCliRun(run), false);
  }
  assert.equal(isManagedRun({}), true);
  assert.equal(isManagedRun({ source: undefined }), true);
  for (const run of [{ source: "cli" }, { source: "imported" }, { source: "" }, { source: null }, undefined, null]) {
    assert.equal(isManagedRun(run), false);
  }
});

test("run snapshot guard accepts an absent or string source and rejects any other source", () => {
  const snapshot = { run_id: "run-1", job_id: "job-1", status: "running", is_terminal: false, settlement_missing: false };
  assert.equal(isHarnessRunSnapshot(snapshot), true);
  assert.equal(isHarnessRunSnapshot({ ...snapshot, source: "cli" }), true);
  assert.equal(isHarnessRunSnapshot({ ...snapshot, source: "imported" }), true);
  for (const source of [null, 123, {}, [], true]) {
    assert.equal(isHarnessRunSnapshot({ ...snapshot, source }), false, JSON.stringify(source));
  }
});

test("a job's active run is its managed live run, never a CLI run with the same job id", () => {
  const run = (run_id, extra = {}) => ({ run_id, job_id: "cli-exp", status: "running", is_terminal: false, ...extra });
  const cli = run("cli-run", { source: "cli" });
  const unknown = run("imported-run", { source: "imported" });
  const ui = run("ui-run");
  assert.equal(activeRunForJob([cli, unknown, ui], "cli-exp"), ui);
  assert.equal(activeRunForJob([cli, unknown], "cli-exp"), undefined);
  assert.equal(activeRunForJob([cli, ui], "other-job"), undefined);
  // Finished and unreadable managed runs are skipped for the next live one.
  const live = run("ui-live", { status: "paused" });
  assert.equal(
    activeRunForJob([run("ui-done", { is_terminal: true }), run("ui-broken", { read_error: true }), live], "cli-exp"),
    live,
  );
});

test("the countdown after a resume adds back the time the run spent paused", () => {
  const job = { timeouts: { run_s: 120 } };
  const run = { status: "running", started_at: "2026-01-01T00:00:00Z", is_terminal: false };
  const now = Date.parse("2026-01-01T00:03:00Z"); // 180s wall clock, 100s of it paused
  assert.equal(remainingRunSeconds(job, run, now), 0);
  assert.equal(remainingRunSeconds(job, { ...run, paused_seconds: 100 }, now), 40);
  // Still counting while the pause is only requested (the engine has not parked yet).
  assert.equal(remainingRunSeconds(job, { ...run, status: "pause_requested", paused_seconds: 100 }, now), 40);
  assert.equal(remainingRunSeconds(job, { ...run, status: "paused", paused_seconds: 100 }, now), null);
  for (const bad of [-5, Number.NaN, "100", null]) {
    assert.equal(remainingRunSeconds(job, { ...run, paused_seconds: bad }, now), 0, String(bad));
  }
});

test("an older jobs-list refresh that resolves late is recognised as stale", async () => {
  const loads = createRequestSequencer();
  const applied = [];
  const refresh = async (label, delayMs) => {
    const isLatest = loads.begin();
    await new Promise((resolve) => setTimeout(resolve, delayMs));
    if (isLatest()) applied.push(label);
  };
  // The older poll (with pre-pause controls) answers after the newer post-pause refresh.
  await Promise.all([refresh("stale running", 30), refresh("fresh paused", 5)]);
  assert.deepEqual(applied, ["fresh paused"]);
  const only = loads.begin();
  assert.equal(only(), true);
});

test("provider API format fields: anthropic keeps version and TTL, empty means server default", () => {
  assert.deepEqual(
    buildProviderApiFormatFields({ apiFormat: "anthropic", anthropicVersion: " 2024-01-01 ", promptCacheTtl: "1h" }),
    { api_format: "anthropic", anthropic_version: "2024-01-01", prompt_cache_ttl: "1h" },
  );
  assert.deepEqual(
    buildProviderApiFormatFields({ apiFormat: "anthropic", anthropicVersion: "", promptCacheTtl: "" }),
    { api_format: "anthropic", anthropic_version: null, prompt_cache_ttl: null },
  );
});

test("provider API format fields: openai_responses always clears Anthropic-only fields", () => {
  for (const apiFormat of ["openai_responses", ""]) {
    assert.deepEqual(
      buildProviderApiFormatFields({ apiFormat, anthropicVersion: "2024-01-01", promptCacheTtl: "1h" }),
      { api_format: "openai_responses", anthropic_version: null, prompt_cache_ttl: null },
    );
  }
});

test("provider API format fields: invalid input is rejected before saving", () => {
  for (const input of [
    { apiFormat: "anthropic_messages", anthropicVersion: "", promptCacheTtl: "" },
    { apiFormat: "anthropic", anthropicVersion: "latest", promptCacheTtl: "" },
    { apiFormat: "anthropic", anthropicVersion: "", promptCacheTtl: "2h" },
  ]) {
    assert.throws(() => buildProviderApiFormatFields(input));
  }
});

test("provider summary API fields: valid shapes pass, wrong values fail", () => {
  assert.equal(hasValidProviderApiFields({}), true);
  assert.equal(
    hasValidProviderApiFields({ api_format: "anthropic", anthropic_version: "2023-06-01", prompt_cache_ttl: "1h" }),
    true,
  );
  assert.equal(hasValidProviderApiFields({ api_format: "openai_responses", anthropic_version: null, prompt_cache_ttl: null }), true);
  assert.equal(hasValidProviderApiFields({ api_format: "chat" }), false);
  assert.equal(hasValidProviderApiFields({ prompt_cache_ttl: "2h" }), false);
  assert.equal(hasValidProviderApiFields({ anthropic_version: 20230601 }), false);
});

test("provider summary guard validates and preserves API-format fields", () => {
  const base = {
    provider_id: "claude",
    schema_version: "provider-1",
    base_url: "https://api.anthropic.com/v1",
    model: "claude-sonnet-4-6",
    api_key_env: "ANTHROPIC_API_KEY",
    env_configured: true,
  };
  const anthropic = { ...base, api_format: "anthropic", anthropic_version: "2024-01-01", prompt_cache_ttl: "1h" };
  assert.equal(isHarnessProviderSummary(base), true);
  assert.equal(isHarnessProviderSummary(anthropic), true);
  for (const bad of [{ api_format: "chat" }, { prompt_cache_ttl: "2h" }, { anthropic_version: 1 }]) {
    assert.equal(isHarnessProviderSummary({ ...base, ...bad }), false);
  }
  const { providers } = parseProviderCatalog(true, {
    providers: [anthropic, { ...base, provider_id: "x", api_format: "chat" }],
  });
  assert.equal(providers.length, 1);
  assert.deepEqual(
    [providers[0].api_format, providers[0].anthropic_version, providers[0].prompt_cache_ttl],
    ["anthropic", "2024-01-01", "1h"],
  );
});

/** `CONTEXT_MODES` of `base_harness/types.py`, the values the server accepts and stores. */
function backendContextModes() {
  const source = readFileSync(new URL("../../../src/base_harness/types.py", import.meta.url), "utf-8");
  const constants = Object.fromEntries(
    [...source.matchAll(/^(CONTEXT_MODE_[A-Z_]+) = "([a-z_]+)"$/gm)].map((match) => [match[1], match[2]]),
  );
  const tuple = /^CONTEXT_MODES: tuple\[str, \.\.\.\] = \(([\s\S]*?)\)$/m.exec(source);
  assert.ok(tuple, "CONTEXT_MODES not found in types.py");
  return [...tuple[1].matchAll(/CONTEXT_MODE_[A-Z_]+/g)].map((match) => constants[match[0]]);
}

test("context_mode: absent is legacy, known values map to Korean labels, unknown is never guessed", () => {
  // A stored mode the editor does not know opens as legacy and is overwritten on save.
  assert.deepEqual([...CONTEXT_MODES], backendContextModes());
  assert.deepEqual([...CONTEXT_MODES], ["legacy", "intent_lineage", "pi_compaction"]);
  assert.equal(contextModeOf({ budgets: { context_mode: "pi_compaction" } }), "pi_compaction");
  assert.equal(contextModeLabel({ budgets: { context_mode: "pi_compaction" } }), "Pi 압축 비교군 (pi_compaction)");
  assert.equal(contextModeOf({ budgets: { max_rounds: 3 } }), "legacy");
  assert.equal(contextModeOf(undefined), "legacy");
  assert.equal(contextModeOf({ budgets: { context_mode: "legacy" } }), "legacy");
  assert.equal(contextModeOf({ budgets: { context_mode: "intent_lineage" } }), "intent_lineage");
  for (const bad of ["LEGACY", "", 1, true, null]) {
    assert.equal(contextModeOf({ budgets: { context_mode: bad } }), null);
  }
  assert.equal(CONTEXT_MODE_LABELS.legacy, "레거시 (legacy)");
  assert.equal(CONTEXT_MODE_LABELS.intent_lineage, "인텐트 리니지 (intent_lineage)");
  assert.equal(contextModeLabel({ budgets: {} }), "레거시 (legacy)");
  assert.equal(contextModeLabel({ budgets: { context_mode: "intent_lineage" } }), "인텐트 리니지 (intent_lineage)");
  assert.equal(contextModeLabel({ budgets: { context_mode: "other" } }), "알 수 없음 (other)");
});

test("run control failures map known codes to Korean and fall back to the server message", () => {
  const body = (code, message) => ({ error: { code, message } });
  assert.equal(
    runControlFailureMessage("pause", 409, body("invalid_run_state", "raw")),
    `${RUN_CONTROL_ERRORS.pause} (현재 실행 상태에서는 이 요청을 처리할 수 없습니다, HTTP 409 invalid_run_state)`,
  );
  assert.equal(
    runControlFailureMessage("resume", 404, body("run_not_found")),
    `${RUN_CONTROL_ERRORS.resume} (실행을 찾을 수 없습니다, HTTP 404 run_not_found)`,
  );
  assert.equal(
    runControlFailureMessage("pause", 409, body("cli_run_read_only", "raw")),
    `${RUN_CONTROL_ERRORS.pause} (CLI 실행은 읽기 전용입니다, HTTP 409 cli_run_read_only)`,
  );
  // Unknown code: the server's own message (cut to 200 chars) is shown with the code.
  assert.equal(
    runControlFailureMessage("cancel", 500, body("boom", "x".repeat(250))),
    `${RUN_CONTROL_ERRORS.cancel} (${"x".repeat(200)}, HTTP 500 boom)`,
  );
  // No structured error: only the status; 401/403 explain authentication; network errors (0).
  assert.equal(runControlFailureMessage("pause", 502, null), `${RUN_CONTROL_ERRORS.pause} (HTTP 502)`);
  assert.equal(
    runControlFailureMessage("pause", 403, { error: "nope" }),
    `${RUN_CONTROL_ERRORS.pause} (권한이 없거나 인증이 만료되었습니다, HTTP 403)`,
  );
  assert.equal(
    runControlFailureMessage("resume", 0, null),
    `${RUN_CONTROL_ERRORS.resume} (하네스 작업 서버에 연결할 수 없습니다)`,
  );
});

test("run control failure codes never resolve inherited object keys", () => {
  for (const code of ["constructor", "toString", "__proto__", "hasOwnProperty", "valueOf"]) {
    const withMessage = runControlFailureMessage("pause", 409, { error: { code, message: "server said" } });
    assert.equal(withMessage, `${RUN_CONTROL_ERRORS.pause} (server said, HTTP 409 ${code})`);
    const bare = runControlFailureMessage("pause", 409, { error: { code } });
    assert.equal(bare, `${RUN_CONTROL_ERRORS.pause} (HTTP 409 ${code})`);
    assert.ok(!bare.includes("native code") && !bare.includes("function"), bare);
  }
});

test("postRunControl returns the server snapshot, structured HTTP errors and network errors", async (t) => {
  const original = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = original;
  });
  const requests = [];
  const respond = (status, body) => async (url, init) => {
    requests.push({ url, init });
    return new Response(body === undefined ? "not json" : JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  };
  const snapshot = {
    run_id: "run-1",
    job_id: "job-1",
    status: "pause_requested",
    is_terminal: false,
    settlement_missing: false,
  };

  globalThis.fetch = respond(202, snapshot);
  assert.deepEqual(await postRunControl("run-1", "pause"), { ok: true, run: snapshot });
  assert.equal(requests[0].url, "/api/harness/runs/run-1/pause");
  assert.equal(requests[0].init.method, "POST");
  assert.equal(requests[0].init.credentials, "omit");

  // 2xx whose body is not a snapshot of this run: still ok, but no snapshot to apply.
  globalThis.fetch = respond(200, { ...snapshot, run_id: "other-run" });
  assert.deepEqual(await postRunControl("run-1", "resume"), { ok: true, run: null });
  globalThis.fetch = respond(200, undefined);
  assert.deepEqual(await postRunControl("run-1", "resume"), { ok: true, run: null });

  globalThis.fetch = respond(409, { error: { code: "invalid_run_state", message: "raw" } });
  assert.deepEqual(await postRunControl("run-1", "resume"), {
    ok: false,
    message: `${RUN_CONTROL_ERRORS.resume} (현재 실행 상태에서는 이 요청을 처리할 수 없습니다, HTTP 409 invalid_run_state)`,
  });
  globalThis.fetch = respond(409, { error: { code: "constructor" } });
  assert.deepEqual(await postRunControl("run-1", "cancel"), {
    ok: false,
    message: `${RUN_CONTROL_ERRORS.cancel} (HTTP 409 constructor)`,
  });

  globalThis.fetch = async () => {
    throw new TypeError("fetch failed");
  };
  assert.deepEqual(await postRunControl("run-1", "pause"), {
    ok: false,
    message: `${RUN_CONTROL_ERRORS.pause} (하네스 작업 서버에 연결할 수 없습니다)`,
  });
});

test("run options: defaults show nothing, declared opt-ins show their values", () => {
  const summary = {
    job_id: "j",
    name: "J",
    schema_version: "experiment-1",
    objective: "o",
    target: { base_url: "https://example.test", allowed_hosts: ["example.test"] },
    budgets: {},
    loop: {},
    timeouts: {},
    has_criteria: false,
    provider: { source: "env", file_name: null, exists: null },
    auth_header: null,
    file_download: null,
    private_tools: null,
  };
  // An older server omits every new block; a current one sends them all.
  assert.equal(isHarnessJobSummary(summary), true);
  assert.equal(
    isHarnessJobSummary({
      ...summary,
      run_options: runOptions,
      coverage_unlock: coverageUnlock,
      start_refusals: ["write_policy_unsupported"],
      start_notices: [],
    }),
    true,
  );
  assert.deepEqual(runOptionLabels({}), []);
  assert.deepEqual(runOptionLabels({ run_options: runOptions }), []);
  assert.deepEqual(
    runOptionLabels({
      run_options: {
        ledger_projection: "stable_prefix",
        ledger_fold_threshold_bytes: 4096,
        core_compat: true,
        planner_prompt_mode: "compact_schema",
        run_notes: true,
        pi_compaction: true,
        requirements: 2,
      },
    }),
    [
      "원장 투영: stable_prefix (접기 4096바이트)",
      "코어 호환 (core_compat)",
      "플래너 프롬프트: compact_schema",
      "워커 공유 노트 (run_notes)",
      "Pi 압축 설정 (pi_compaction)",
      "실행 요구사항 2개 (requirements)",
    ],
  );
});

test("coverage unlock labels name only enabled declarations", () => {
  assert.deepEqual(coverageUnlockLabels({}), []);
  assert.deepEqual(coverageUnlockLabels({ coverage_unlock: coverageUnlock }), []);
  assert.deepEqual(
    coverageUnlockLabels({
      coverage_unlock: {
        passive_http_verify: true,
        auth_token_tamper_verify: true,
        write_policy: { mode: "test_account", lab_confirmed: true, allow_rules: 2, value_transfer_rules: 0, max_writes_total: 40 },
      },
    }),
    [
      "수동 HTTP 검증 (passive_http_verify)",
      "인증 토큰 변조 검증 (auth_token_tamper_verify)",
      "쓰기 정책: test_account · 랩 확인 (허용 규칙 2개, 총 40회)",
    ],
  );
});

test("start refusals and notices map server codes and keep unknown codes visible", () => {
  assert.deepEqual(startRefusalLines({}), []);
  assert.deepEqual(startRefusalLines({ start_refusals: [] }), []);
  assert.deepEqual(startRefusalLines({ start_refusals: ["write_policy_unsupported", "future_code"] }), [
    "write_policy 를 선언한 작업은 run-plan 으로만 시작합니다.",
    "작업 서버에서 시작할 수 없습니다 (future_code).",
  ]);
  assert.deepEqual(startNoticeLines({}), []);
  const [notice] = startNoticeLines({ start_notices: ["sandbox_proxy_unavailable"] });
  assert.match(notice, /proxy_required/);
  assert.match(notice, /--auto-approve-in-scope/);
});

test("server options parse strictly and an older server shows nothing", () => {
  assert.equal(parseServerOptions(undefined), null);
  assert.equal(parseServerOptions({ permission_approval: "none", judge_on_cancel: "no", recording_proxy: false }), null);
  assert.deepEqual(serverOptionLabels(null), []);
  const options = parseServerOptions({ permission_approval: "auto_in_scope", judge_on_cancel: true, recording_proxy: false, extra: 1 });
  assert.deepEqual(options, { permission_approval: "auto_in_scope", judge_on_cancel: true, recording_proxy: false });
  assert.deepEqual(serverOptionLabels(options), [
    "권한 승인: 범위 내 자동 승인 (--auto-approve-in-scope)",
    "취소 시 Judge 실행 (--judge-on-cancel)",
    "녹화 프록시 없음 (샌드박스 네트워크·범위 내 POST 는 run-plan 전용)",
  ]);
  const withXss = parseServerOptions({
    permission_approval: "none",
    judge_on_cancel: false,
    recording_proxy: false,
    xss_browser_enabled: false,
  });
  assert.deepEqual(withXss, {
    permission_approval: "none",
    judge_on_cancel: false,
    recording_proxy: false,
    xss_browser_enabled: false,
  });
  assert.equal(serverOptionLabels(withXss).at(-1), "XSS 브라우저 관찰 비활성 (HARNESS_UI_XSS_BROWSER_ENABLED=0)");
  assert.equal(
    parseServerOptions({ permission_approval: "none", judge_on_cancel: false, recording_proxy: false, xss_browser_enabled: "no" }),
    null,
  );
});

test("buildStartBody carries optional judge_on_cancel and xss_browser_enabled flags", () => {
  const plain = JSON.parse(buildStartBody("req-0001", []));
  assert.deepEqual(plain, { start_request_id: "req-0001" });
  const withOpts = JSON.parse(
    buildStartBody("req-0002", [], undefined, { judgeOnCancel: true, xssBrowserEnabled: false }),
  );
  assert.deepEqual(withOpts, {
    start_request_id: "req-0002",
    judge_on_cancel: true,
    xss_browser_enabled: false,
  });
});

test("checklist PDF catalog parser and job summary validator accept checklist_pdf and contract_checks", () => {
  assert.deepEqual(
    parseChecklistPdfCatalog({
      files: [
        { path: "../docs/criteria.pdf", file_name: "criteria.pdf" },
        { path: 123, file_name: "bad.pdf" },
      ],
    }),
    [{ path: "../docs/criteria.pdf", file_name: "criteria.pdf" }],
  );
  const baseSummary = {
    job_id: "job-1",
    name: "Job",
    schema_version: "experiment-1",
    objective: "Test",
    target: { base_url: "https://example.test", allowed_hosts: ["example.test"] },
    budgets: { stop_on_worker_failure: false },
    loop: {},
    timeouts: { run_s: 120, request_s: null },
    has_criteria: false,
    provider: { source: "env", file_name: null, exists: null },
    auth_header: null,
    file_download: null,
    private_tools: null,
  };
  assert.equal(
    isHarnessJobSummary({
      ...baseSummary,
      checklist_pdf: { read_only: false, path: "../docs/criteria.pdf", file_name: "criteria.pdf", target_kind: "web" },
      contract_checks: { read_only: false, catalog_id: "c1", catalog_sha256: "a".repeat(64), planner_claim: "advisory", items: 2 },
    }),
    true,
  );
  assert.equal(
    isHarnessJobSummary({
      ...baseSummary,
      checklist_pdf: { file_name: "criteria.pdf", target_kind: "invalid" },
    }),
    false,
  );
});
