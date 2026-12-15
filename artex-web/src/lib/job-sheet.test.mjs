import { registerTestResolution } from "./ts-resolution-hooks.mjs";
import assert from "node:assert/strict";
import test from "node:test";

// Match the app's bundler resolution for the sheet model's sibling imports.
const hooks = registerTestResolution({
  "./harness-jobs": "./harness-jobs.ts",
  "./scan-profiles": "./scan-profiles.ts",
});
const {
  buildJobSavePayload,
  initialProviderSelections,
  initialSheetState,
  nextProviderCatalog,
  providerSelectOptions,
  renderedSelectValue,
  sheetFieldDefaults,
} = await import("./job-sheet.ts");
const { parseProviderCatalog } = await import("./harness-jobs.ts");
const { workerScopeDisplay } = await import("./scan-profiles.ts");
hooks.deregister();

const PROVIDERS = [{ provider_id: "luna", model: "gpt-6-luna" }, { provider_id: "basalt", model: "qwen" }];
const SQLMAP = { approval_url: "https://bank.example/*", methods: ["GET"], max_requests: 40, timeout_s: 540, max_calls: 1 };

function job(extra = {}) {
  return {
    job_id: "bank",
    name: "bank",
    schema_version: "experiment-1",
    objective: "Audit {base_url}",
    target: { base_url: "https://bank.example/", allowed_hosts: ["bank.example"] },
    budgets: { max_rounds: 3 },
    loop: { max_steps: 9 },
    timeouts: { run_s: 600, planner_round_s: null, request_s: 90 },
    has_criteria: false,
    auto_criteria: false,
    revision: "a".repeat(64),
    output_subdir: "bank",
    provider: { source: "json", file_name: "luna.json", exists: true },
    auth_header: null,
    file_download: null,
    private_tools: null,
    edit_guards: { routes: [], output_custom: false, private_tools_custom: false },
    ...extra,
  };
}

/**
 * Submit the sheet unchanged: every rendered field carries the value the browser shows for its
 * defaultValue; a native select falls back to its first option when no option matches.
 */
function submitUntouched(summary, { providers = PROVIDERS, workerProfiles = null, state } = {}) {
  const defaults = sheetFieldDefaults(summary, workerProfiles, providers);
  const fields = { ...defaults };
  for (const [name, current] of [
    ["provider_id", summary?.provider_id],
    ["planner_provider_id", summary?.planner_provider_id],
    ["worker_provider_id", summary?.worker_provider_id],
    ["judge_provider_id", summary?.judge_provider_id],
  ]) {
    fields[name] = renderedSelectValue(providerSelectOptions(current, providers, ""), defaults[name]);
  }
  return buildJobSavePayload({
    job: summary,
    state: state ?? initialSheetState(summary),
    value: (name) => fields[name] ?? "",
    entries: Object.entries(fields),
    newJobId: () => "generated-id",
  });
}

test("a failed provider catalog keeps every declared route in the submitted edit", () => {
  // Jobs answered 200, providers did not.
  const catalog = parseProviderCatalog(false, null);
  assert.deepEqual(catalog, { providers: [], unavailable: true });
  assert.equal(parseProviderCatalog(true, { providers: "nope" }).unavailable, true);
  assert.equal(parseProviderCatalog(true, { providers: [] }).unavailable, false);
  const summary = job({
    provider_id: "luna",
    planner_provider_id: "basalt",
    worker_provider_id: "luna",
    worker_profile_provider_ids: { bola_idor: "basalt" },
    worker_profile_providers: { bola_idor: { source: "json", file_name: "basalt.json", exists: true } },
  });
  const result = submitUntouched(summary, { providers: catalog.providers });
  assert.equal(result.ok, true);
  assert.equal(result.payload.provider_id, "luna");
  assert.equal(result.payload.planner_provider_id, "basalt");
  assert.equal(result.payload.worker_provider_id, "luna");
  assert.deepEqual(result.payload.worker_profile_provider_ids, { bola_idor: "basalt" });
});

test("a declared provider missing from the rendered catalog stays the selected option", () => {
  const options = providerSelectOptions("luna", [], "기본");
  assert.deepEqual(options.map((o) => o.value), ["", "luna"]);
  assert.equal(renderedSelectValue(options, "luna"), "luna");
  // Without the synthetic option a native select would silently fall back to "".
  assert.equal(renderedSelectValue([{ value: "", label: "기본" }], "luna"), "");
  assert.deepEqual(providerSelectOptions("luna", PROVIDERS, "기본").map((o) => o.value), ["", "luna", "basalt"]);
});

test("an untouched edit submits the stored values and the revision, and no lossy sections", () => {
  const summary = job({
    provider_id: "luna",
    worker_profiles: ["general", "file_download_proof"],
    planner_guidance: ["file_download"],
    file_download: { target_path: "[path]", max_depth: 4, expected_markers: ["root:"] },
  });
  const result = submitUntouched(summary);
  assert.equal(result.ok, true);
  const body = result.payload;
  assert.equal(body.provider_id, "luna");
  assert.equal(body.expected_revision, "a".repeat(64));
  assert.deepEqual(body.coverage_checks, { bola: null });
  assert.deepEqual(body.target, { base_url: "https://bank.example/", allowed_hosts: ["bank.example"] });
  assert.equal(body.budgets.max_rounds, 3);
  assert.equal(body.loop.max_steps, 9);
  assert.equal(body.timeouts.planner_round_s, null);
  assert.equal(body.output_subdir, "bank");
  assert.deepEqual(body.planner_guidance, ["file_download"]);
  assert.equal("worker_profiles" in body, false);
  assert.equal("file_download" in body, false);
  assert.equal(JSON.stringify(body).includes("[path]"), false);
});

test("a dormant default sqlmap declaration survives an unrelated edit; removal needs an explicit change", () => {
  // Scan-only scope without sqli_proof: the loader keeps the declaration unused.
  const summary = job({ worker_profiles: ["xss_proof"], private_tools: { sqlmap_sqli_scan: SQLMAP } });
  const untouched = submitUntouched(summary);
  assert.equal(untouched.ok, true);
  assert.equal("private_tools" in untouched.payload, false);
  const removed = submitUntouched(summary, {
    state: { ...initialSheetState(summary), useSqlmap: false, sqlmapTouched: true },
  });
  assert.equal(removed.payload.private_tools, null);
  const active = submitUntouched(job({ worker_profiles: ["sqli_proof"], private_tools: { sqlmap_sqli_scan: SQLMAP } }));
  assert.equal("private_tools" in active.payload, false);
});

test("create submits the checkbox scope and a generated id", () => {
  assert.equal(submitUntouched(undefined, { providers: [] }).ok, false); // base_url is required
  const created = buildJobSavePayload({
    job: undefined,
    state: initialSheetState(undefined),
    value: (name) => ({ base_url: "https://bank.example/#/" })[name] ?? "",
    entries: [],
    newJobId: () => "generated-id",
  });
  assert.equal(created.ok, true);
  assert.equal(created.jobId, "generated-id");
  assert.equal(created.payload.job_id, "generated-id");
  assert.deepEqual(created.payload.worker_profiles, ["xss_proof", "sqli_proof", "bola_idor", "file_download_proof"]);
  assert.equal("expected_revision" in created.payload, false);
});

test("XSS browser create requires an exact GET list and repeat-safe confirmation", () => {
  const fields = {
    base_url: "https://bank.example/",
    xss_browser_targets: "https://bank.example/\nhttps://bank.example/api/notices",
    xss_browser_static_paths: "/assets/app.js",
    xss_browser_query_paths: "/api/notices/search keyword,page",
    xss_browser_external_origins: "https://fonts.example",
  };
  const state = { ...initialSheetState(undefined), useXssBrowser: true, confirmRepeatSafeGet: true };
  const make = (override = {}) => buildJobSavePayload({
    job: undefined,
    state: { ...state, ...override },
    value: (name) => fields[name] ?? "",
    entries: Object.entries(fields),
    newJobId: () => "xss-scan",
  });
  const result = make();
  assert.equal(result.ok, true);
  assert.deepEqual(result.payload.xss_browser, {
    enabled: true,
    repeat_safe_get_confirmed: true,
    target_urls: ["https://bank.example/", "https://bank.example/api/notices"],
    static_paths: ["/assets/app.js"],
    repeat_safe_query_paths: [{ path: "/api/notices/search", parameter_names: ["keyword", "page"] }],
    external_static_origins: ["https://fonts.example"],
  });
  assert.match(make({ confirmRepeatSafeGet: false }).error, /GET 재요청/);
});

test("XSS browser edit preserves untouched advanced options and sends explicit removal", () => {
  const stored = {
    enabled: true,
    repeat_safe_get_confirmed: true,
    target_urls: ["https://bank.example/"],
    static_paths: ["/assets/app.js"],
    repeat_safe_query_paths: [],
    external_static_origins: [],
    local_signer_status: true,
  };
  const summary = job({ worker_profiles: ["xss_proof"], xss_browser: stored });
  const unchanged = submitUntouched(summary);
  assert.equal(unchanged.ok, true);
  assert.equal("xss_browser" in unchanged.payload, false);

  const defaults = sheetFieldDefaults(summary, null);
  const updated = buildJobSavePayload({
    job: summary,
    state: initialSheetState(summary),
    value: (name) => name === "xss_browser_targets"
      ? "https://bank.example/\nhttps://bank.example/api/notices"
      : defaults[name] ?? "",
    entries: Object.entries(defaults),
    newJobId: () => "unused",
  });
  assert.equal(updated.ok, true);
  assert.deepEqual(updated.payload.xss_browser.target_urls, ["https://bank.example/", "https://bank.example/api/notices"]);
  assert.equal(updated.payload.xss_browser.local_signer_status, true);

  const removed = submitUntouched(summary, {
    state: { ...initialSheetState(summary), useXssBrowser: false, xssBrowserTouched: true },
  });
  assert.equal(removed.ok, true);
  assert.equal(removed.payload.xss_browser, null);

  const scopedSummary = job({
    worker_profiles: ["xss_proof", "sqli_proof"], xss_browser: stored,
  });
  const deselected = submitUntouched(scopedSummary, {
    state: {
      ...initialSheetState(scopedSummary),
      scanProfiles: ["sqli_proof"],
      scanProfilesTouched: true,
    },
  });
  assert.equal(deselected.ok, true);
  assert.deepEqual(deselected.payload.worker_profiles, ["sqli_proof"]);
  assert.equal(deselected.payload.xss_browser, null);
});

test("XSS browser stays bound to xss_proof and rejects malformed query rules", () => {
  const summary = job({ worker_profiles: ["sqli_proof"] });
  const defaults = sheetFieldDefaults(summary, null);
  const fields = { ...defaults, xss_browser_targets: "https://bank.example/" };
  const build = (overrides) => buildJobSavePayload({
    job: summary,
    state: { ...initialSheetState(summary), useXssBrowser: true, confirmRepeatSafeGet: true, xssBrowserTouched: true },
    value: (name) => ({ ...fields, ...overrides })[name] ?? "",
    entries: Object.entries(fields),
    newJobId: () => "unused",
  });
  assert.match(build({}).error, /XSS 점검 유형/);
  const xssSummary = job({ worker_profiles: ["xss_proof"] });
  const xssDefaults = sheetFieldDefaults(xssSummary, null);
  const malformed = buildJobSavePayload({
    job: xssSummary,
    state: { ...initialSheetState(xssSummary), useXssBrowser: true, confirmRepeatSafeGet: true },
    value: (name) => ({
      ...xssDefaults,
      xss_browser_targets: "https://bank.example/",
      xss_browser_query_paths: "/api/search",
    })[name] ?? "",
    entries: [],
    newJobId: () => "unused",
  });
  assert.match(malformed.error, /쿼리 GET 경로/);
});

test("a route-guarded job cannot be submitted from the sheet", () => {
  const result = submitUntouched(job({
    edit_guards: { routes: [{ field: "provider_file", reason: "external" }], output_custom: false, private_tools_custom: false },
  }));
  assert.equal(result.ok, false);
});

test("Tasks detail and sheet show the declared scope (omitted, general, mixed, document)", () => {
  assert.deepEqual(workerScopeDisplay(undefined), {
    kind: "unrestricted",
    badge: "유형 제한 없음",
    note: "worker_profiles를 생략한 설정 — 비교군 전용 프로필(sandbox_only)을 제외한 모든 워커 프로필이 실행될 수 있습니다.",
    items: [],
  });
  for (const ids of [["general"], ["general", "bola_idor"], ["general", "document_summary"]]) {
    const display = workerScopeDisplay(ids);
    assert.equal(display.kind, "explicit");
    assert.equal(display.badge, "명시 프로필 목록");
    assert.deepEqual(display.items.map((item) => item.label), ids);
  }
  assert.deepEqual(workerScopeDisplay(["bola_idor", "xss_proof"]).items.map((item) => item.label), ["XSS", "BOLA / IDOR"]);
});

test("explicit scope lists are never sent from the sheet, so the save cannot broaden them", () => {
  for (const ids of [["general"], ["general", "bola_idor"], ["general", "document_summary"]]) {
    const result = submitUntouched(job({ worker_profiles: ids }));
    assert.equal(result.ok, true);
    assert.equal("worker_profiles" in result.payload, false);
  }
  assert.equal("worker_profiles" in submitUntouched(job()).payload, false);
});

test("a per-profile selection survives a catalog refresh from populated to unavailable and is submitted", () => {
  // The declared per-profile provider IS in the catalog when the sheet opens.
  const summary = job({
    provider_id: "luna",
    worker_profile_provider_ids: { bola_idor: "luna" },
    worker_profile_providers: { bola_idor: { source: "json", file_name: "luna.json", exists: true } },
  });
  const profiles = [{ id: "bola_idor" }, { id: "general" }];
  const selections = initialProviderSelections(summary, profiles, PROVIDERS);
  assert.deepEqual(selections, {
    provider_id: "luna", planner_provider_id: "", worker_provider_id: "", judge_provider_id: "",
    "wpp:bola_idor": "luna", "wpp:general": "",
  });

  // A failed refresh keeps the loaded catalog ...
  const failed = parseProviderCatalog(false, null);
  assert.deepEqual(nextProviderCatalog(PROVIDERS, failed), PROVIDERS);
  assert.deepEqual(nextProviderCatalog(PROVIDERS, parseProviderCatalog(true, { providers: [] })), []);

  // ... and even with the catalog emptied, the controlled selects keep their values: the option
  // list is rebuilt around the current value, so the rendered value cannot fall back to "".
  const emptied = [];
  const fields = { ...sheetFieldDefaults(summary, profiles, emptied) };
  for (const [name, value] of Object.entries(selections)) {
    const options = providerSelectOptions(value, emptied, "기본");
    fields[name] = renderedSelectValue(options, value);
  }
  assert.equal(fields["wpp:bola_idor"], "luna");
  const result = buildJobSavePayload({
    job: summary,
    state: initialSheetState(summary),
    value: (name) => fields[name] ?? "",
    entries: Object.entries(fields),
    newJobId: () => "unused",
  });
  assert.equal(result.ok, true);
  assert.deepEqual(result.payload.worker_profile_provider_ids, { bola_idor: "luna" });
  assert.equal(result.payload.provider_id, "luna");
});

// ------------------------------------------------------------------ judge provider (opt-in)

function submitWith(summary, overrides, { providers = PROVIDERS } = {}) {
  const fields = { ...sheetFieldDefaults(summary, null, providers), ...overrides };
  return buildJobSavePayload({
    job: summary,
    state: initialSheetState(summary),
    value: (name) => fields[name] ?? "",
    entries: Object.entries(fields),
    newJobId: () => "generated-id",
  });
}

test("judge provider defaults to empty and is never derived from the other provider fields", () => {
  const plain = job({ provider_id: "luna", planner_provider_id: "basalt", worker_provider_id: "luna" });
  assert.equal(sheetFieldDefaults(plain, null, PROVIDERS).judge_provider_id, "");
  assert.equal(initialProviderSelections(plain, null, PROVIDERS).judge_provider_id, "");
  assert.equal(sheetFieldDefaults(undefined, null, PROVIDERS).judge_provider_id, "");
  const judged = job({ provider_id: "luna", judge_provider_id: "basalt" });
  assert.equal(sheetFieldDefaults(judged, null, PROVIDERS).judge_provider_id, "basalt");
  assert.equal(initialProviderSelections(judged, null, PROVIDERS).judge_provider_id, "basalt");
});

test("create sends judge_provider_id only when chosen; omitted stays opt-in", () => {
  const created = submitWith(undefined, {
    base_url: "https://bank.example/", provider_id: "luna", judge_provider_id: "basalt",
  });
  assert.equal(created.ok, true);
  assert.equal(created.payload.judge_provider_id, "basalt");
  const plain = submitWith(undefined, { base_url: "https://bank.example/", provider_id: "luna" });
  assert.equal(plain.ok, true);
  assert.equal("judge_provider_id" in plain.payload, false);
  assert.equal(plain.payload.provider_id, "luna");
});

test("edit keeps, replaces or explicitly clears the declared judge provider", () => {
  const summary = job({ provider_id: "luna", judge_provider_id: "basalt" });
  const untouched = submitUntouched(summary);
  assert.equal(untouched.ok, true);
  assert.equal(untouched.payload.judge_provider_id, "basalt");
  const replaced = submitWith(summary, { judge_provider_id: "luna" });
  assert.equal(replaced.payload.judge_provider_id, "luna");
  // "사용 안 함" on an edit is an explicit removal, not an omission the server would keep.
  const cleared = submitWith(summary, { judge_provider_id: "" });
  assert.equal(cleared.ok, true);
  assert.equal(cleared.payload.judge_provider_id, null);
  assert.equal(cleared.payload.provider_id, "luna");
});

test("a declared judge provider survives a failed catalog refresh and is submitted", () => {
  const summary = job({ provider_id: "luna", judge_provider_id: "basalt" });
  const selections = initialProviderSelections(summary, null, PROVIDERS);
  const catalog = nextProviderCatalog([], parseProviderCatalog(false, null));
  assert.deepEqual(catalog, []);
  const options = providerSelectOptions(selections.judge_provider_id, catalog, "사용 안 함");
  assert.deepEqual(options.map((o) => o.value), ["", "basalt"]);
  const shown = renderedSelectValue(options, selections.judge_provider_id);
  assert.equal(shown, "basalt");
  const result = submitWith(summary, { judge_provider_id: shown }, { providers: catalog });
  assert.equal(result.ok, true);
  assert.equal(result.payload.judge_provider_id, "basalt");
});

test("a judge_provider_file route guard blocks the edit before any payload is built", () => {
  const summary = job({
    provider_id: "luna",
    judge_provider_id: null,
    edit_guards: {
      routes: [{ field: "judge_provider_file", reason: "external" }],
      output_custom: false,
      private_tools_custom: false,
    },
  });
  const result = submitUntouched(summary);
  assert.equal(result.ok, false);
  assert.match(result.error, /.+/);
  assert.equal("payload" in result, false);
});

test("context_mode: create defaults to legacy and always sends the selected mode", () => {
  const state = initialSheetState(undefined);
  assert.equal(state.contextMode, "legacy");
  const build = (s) => buildJobSavePayload({
    job: undefined,
    state: s,
    value: (name) => ({ base_url: "https://bank.example/" })[name] ?? "",
    entries: [],
    newJobId: () => "generated-id",
  });
  const legacy = build(state);
  assert.equal(legacy.ok, true);
  assert.equal(legacy.payload.budgets.context_mode, "legacy");
  const lineage = build({ ...state, contextMode: "intent_lineage" });
  assert.equal(lineage.ok, true);
  assert.equal(lineage.payload.budgets.context_mode, "intent_lineage");
  // The other budget fields are unchanged by the mode.
  assert.equal(lineage.payload.budgets.stop_on_worker_failure, false);
  assert.equal(lineage.payload.budgets.max_rounds, legacy.payload.budgets.max_rounds);
});

test("context_mode: an edit round-trips the loaded mode and can switch it back to legacy", () => {
  // The server omits the default, so a job without the key opens (and saves) as legacy.
  const plain = submitUntouched(job());
  assert.equal(initialSheetState(job()).contextMode, "legacy");
  assert.equal(plain.ok, true);
  assert.equal(plain.payload.budgets.context_mode, "legacy");

  const summary = job({ budgets: { max_rounds: 3, context_mode: "intent_lineage" } });
  assert.equal(initialSheetState(summary).contextMode, "intent_lineage");
  const untouched = submitUntouched(summary);
  assert.equal(untouched.ok, true);
  assert.equal(untouched.payload.budgets.context_mode, "intent_lineage");
  assert.equal(untouched.payload.budgets.max_rounds, 3);
  // The budget number field never carries the mode as a b_* form value.
  assert.equal("b_context_mode" in sheetFieldDefaults(summary, null), false);

  const switched = submitUntouched(summary, {
    state: { ...initialSheetState(summary), contextMode: "legacy" },
  });
  assert.equal(switched.ok, true);
  assert.equal(switched.payload.budgets.context_mode, "legacy");
});

test("core_compat: omitted when untouched on edit, sent on toggle and create", () => {
  const createOn = buildJobSavePayload({
    job: undefined,
    state: { ...initialSheetState(undefined), coreCompat: true },
    value: (name) => ({ base_url: "https://bank.example/" })[name] ?? "",
    entries: [],
    newJobId: () => "generated-id",
  });
  assert.equal(createOn.ok, true);
  assert.equal(createOn.payload.core_compat, true);

  const summary = job({
    run_options: {
      ledger_projection: "sliding_window",
      ledger_fold_threshold_bytes: null,
      core_compat: true,
      planner_prompt_mode: "default",
      run_notes: false,
      pi_compaction: false,
      requirements: 0,
    },
  });
  const untouched = submitUntouched(summary);
  assert.equal(untouched.ok, true);
  assert.equal("core_compat" in untouched.payload, false);

  const turnedOff = submitUntouched(summary, {
    state: { ...initialSheetState(summary), coreCompat: false, coreCompatTouched: true },
  });
  assert.equal(turnedOff.ok, true);
  assert.equal(turnedOff.payload.core_compat, false);
});

test("write_policy: preserves stored policy on untouched edit, replaces via JSON, clears via null", () => {
  const summary = job({
    coverage_unlock: {
      passive_http_verify: false,
      auth_token_tamper_verify: false,
      write_policy: { mode: "test_account", lab_confirmed: true, allow_rules: 1, value_transfer_rules: 0, max_writes_total: 10 },
    },
  });
  const untouched = submitUntouched(summary);
  assert.equal(untouched.ok, true);
  assert.equal("write_policy" in untouched.payload, false);

  const cleared = submitUntouched(summary, {
    state: { ...initialSheetState(summary), useWritePolicy: false },
  });
  assert.equal(cleared.ok, true);
  assert.equal(cleared.payload.write_policy, null);

  const defaults = sheetFieldDefaults(summary, null);
  const replaced = buildJobSavePayload({
    job: summary,
    state: { ...initialSheetState(summary), useWritePolicy: true, replaceWritePolicy: true },
    value: (name) => name === "write_policy_json" ? '{"mode":"off"}' : defaults[name] ?? "",
    entries: Object.entries(defaults),
    newJobId: () => "unused",
  });
  assert.equal(replaced.ok, true);
  assert.deepEqual(replaced.payload.write_policy, { mode: "off" });

  const masked = buildJobSavePayload({
    job: summary,
    state: { ...initialSheetState(summary), useWritePolicy: true, replaceWritePolicy: true },
    value: (name) => name === "write_policy_json" ? '{"mode":"test_account","accounts":["[masked]"]}' : defaults[name] ?? "",
    entries: Object.entries(defaults),
    newJobId: () => "unused",
  });
  assert.equal(masked.ok, false);
});

test("checklist_pdf: preserves stored value on untouched edit, validates relative paths, supports target_kind", () => {
  const summary = job({
    checklist_pdf: { read_only: false, path: "../docs/criteria.pdf", file_name: "criteria.pdf", target_kind: "web" },
  });
  const untouched = submitUntouched(summary);
  assert.equal(untouched.ok, true);
  assert.equal("checklist_pdf" in untouched.payload, false);

  const defaults = sheetFieldDefaults(summary, null);
  const updated = buildJobSavePayload({
    job: summary,
    state: { ...initialSheetState(summary), checklistTargetKind: "app", checklistPdfTouched: true },
    value: (name) => name === "checklist_pdf_path" ? "../docs/mobile.pdf" : defaults[name] ?? "",
    entries: Object.entries(defaults),
    newJobId: () => "unused",
  });
  assert.equal(updated.ok, true);
  assert.deepEqual(updated.payload.checklist_pdf, { path: "../docs/mobile.pdf", target_kind: "app" });

  const absErr = buildJobSavePayload({
    job: summary,
    state: { ...initialSheetState(summary), checklistPdfTouched: true },
    value: (name) => name === "checklist_pdf_path" ? "/etc/criteria.pdf" : defaults[name] ?? "",
    entries: Object.entries(defaults),
    newJobId: () => "unused",
  });
  assert.equal(absErr.ok, false);

  const cleared = submitUntouched(summary, {
    state: { ...initialSheetState(summary), useChecklistPdf: false, checklistPdfTouched: true },
  });
  assert.equal(cleared.ok, true);
  assert.equal(cleared.payload.checklist_pdf, null);
});

test("contract_checks: preserves stored catalog on untouched edit, replaces via JSON, clears via null", () => {
  const summary = job({
    contract_checks: { read_only: false, catalog_id: "c1", catalog_sha256: "b".repeat(64), planner_claim: "advisory", items: 3 },
  });
  const untouched = submitUntouched(summary);
  assert.equal(untouched.ok, true);
  assert.equal("contract_checks" in untouched.payload, false);

  const cleared = submitUntouched(summary, {
    state: { ...initialSheetState(summary), useContractChecks: false },
  });
  assert.equal(cleared.ok, true);
  assert.equal(cleared.payload.contract_checks, null);

  const defaults = sheetFieldDefaults(summary, null);
  const replaced = buildJobSavePayload({
    job: summary,
    state: { ...initialSheetState(summary), useContractChecks: true, replaceContractChecks: true },
    value: (name) => name === "contract_checks_json" ? '{"version":2,"catalog_id":"c2","items":[]}' : defaults[name] ?? "",
    entries: Object.entries(defaults),
    newJobId: () => "unused",
  });
  assert.equal(replaced.ok, true);
  assert.deepEqual(replaced.payload.contract_checks, { version: 2, catalog_id: "c2", items: [] });
});

test("xss_browser: supports scope_mode origin and local_signer_status", () => {
  const created = buildJobSavePayload({
    job: undefined,
    state: {
      ...initialSheetState(undefined),
      useXssBrowser: true,
      confirmRepeatSafeGet: true,
      xssScopeMode: "origin",
      xssLocalSignerStatus: true,
    },
    value: (name) => ({
      base_url: "https://bank.example/",
      xss_browser_targets: "https://bank.example/",
    })[name] ?? "",
    entries: [],
    newJobId: () => "xss-origin",
  });
  assert.equal(created.ok, true);
  assert.equal(created.payload.xss_browser.scope_mode, "origin");
  assert.equal(created.payload.xss_browser.local_signer_status, true);
});
