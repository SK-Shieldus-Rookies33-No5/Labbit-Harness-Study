// Pure model of the experiment config sheet: the field defaults it renders, the provider select
// options, and the save payload it submits. The sheet component only wires DOM state to these
// functions, so tests exercise the same submit path as the browser.
import {
  buildFileDownloadField,
  buildJobScopeFields,
  buildOutputField,
  buildPrivateToolsField,
  buildWorkerProfileProviderIds,
  type ChecklistTargetKind,
  type ContextMode,
  containsMaskedMarker,
  contextModeOf,
  type HarnessJobSummary,
  type HarnessProviderSummary,
  hasUndisplayedCoverage,
  profileOverrideRows,
  routeIssueLines,
} from "./harness-jobs";
import {
  allowedHostFromUrl,
  buildWorkerScopeFields,
  defaultScanObjective,
  effectiveWorkerProfiles,
  initialScanCheckboxes,
  keptPlannerGuidance,
  normalizeTargetUrl,
  resolvedWorkerProfiles,
  type ScanProfileId,
  workerScopeOf,
} from "./scan-profiles";
import type { WorkerGroup, WorkerProfile } from "./worker-profiles";

export const PROFILE_FIELD_PREFIX = "wpp:";

export const BUDGET_FIELDS: readonly (readonly [string, number])[] = [
  ["max_rounds", 4],
  ["max_intents_per_round", 2],
  ["max_total_intents", 5],
  ["max_total_steps", 25],
  ["max_total_tool_calls", 30],
  ["min_intent_steps", 0],
  ["min_intent_tool_calls", 0],
  ["max_concurrency", 1],
  ["max_no_progress_rounds", 2],
  ["max_planner_steps_per_round", 1],
  ["max_planner_tool_calls_per_round", 0],
  ["max_permission_revisions", 0],
];

export const LOOP_FIELDS: readonly (readonly [string, number])[] = [
  ["max_steps", 6],
  ["max_tool_calls", 10],
  ["repeat_call_limit", 3],
  ["max_truncated_retries", 2],
  ["stop_after_findings", 0],
];

export const TIMEOUT_FIELDS: readonly (readonly [string, number | ""])[] = [
  ["run_s", 600],
  ["planner_round_s", 120],
  ["request_s", 90],
  ["finalize_reserve_s", 90],
  ["tool_s", 15],
  ["run_wait_s", ""],
];

/** Timeouts whose empty field means "no limit" (sent as null). */
export const NULLABLE_TIMEOUTS: readonly string[] = ["run_s", "planner_round_s", "request_s"];

const SQLMAP_FIELDS = ["sm_approval_url", "sm_max_requests", "sm_timeout_s", "sm_max_calls"] as const;

export const GUARD_CONFLICT_MESSAGES: Record<string, string> = {
  job_route_unrepresentable:
    "이 설정의 모델 경로가 제공자 목록으로 표현되지 않아 화면에서 저장할 수 없습니다. 실험 파일을 직접 수정해 주세요.",
  job_scope_unrepresentable:
    "명시된 워커 프로필 목록은 이 화면에서 바꿀 수 없습니다. 실험 파일을 직접 수정해 주세요.",
  job_output_unrepresentable:
    "사용자 지정 CLI 결과 경로는 이 화면에서 바꿀 수 없습니다. 실험 파일을 직접 수정해 주세요.",
  job_private_tools_unrepresentable:
    "사용자 지정 private_tools 선언은 이 화면에서 바꿀 수 없습니다. 실험 파일을 직접 수정해 주세요.",
  job_checklist_unrepresentable:
    "저장된 점검 기준표 PDF 경로가 누락·심볼릭 링크·범위 밖 경로입니다. 점검 기준표를 새로 지정하거나 해제한 뒤 저장해 주세요.",
};

export interface SheetState {
  scanProfiles: ScanProfileId[];
  scanProfilesTouched: boolean;
  useAuthHeader: boolean;
  useFileDownload: boolean;
  replaceFileDownload: boolean;
  useXssBrowser: boolean;
  confirmRepeatSafeGet: boolean;
  xssScopeMode: "exact" | "origin";
  xssLocalSignerStatus: boolean;
  /** The operator changed the XSS browser toggle or repeat-safe confirmation. */
  xssBrowserTouched: boolean;
  useSqlmap: boolean;
  /** The operator changed the SQLMap toggle or its methods. */
  sqlmapTouched: boolean;
  sqlmapGet: boolean;
  sqlmapPost: boolean;
  stopOnWorkerFailure: boolean;
  /** `budgets.context_mode`; always sent so selecting legacy clears a stored opt-in. */
  contextMode: ContextMode;
  coreCompat: boolean;
  coreCompatTouched: boolean;
  useWritePolicy: boolean;
  replaceWritePolicy: boolean;
  useChecklistPdf: boolean;
  checklistTargetKind: ChecklistTargetKind;
  checklistPdfTouched: boolean;
  useContractChecks: boolean;
  replaceContractChecks: boolean;
  autoCriteria: boolean;
  coverageBola: boolean;
  loadedRevision: string | undefined;
}

type SqlmapSummary = {
  approval_url?: string;
  methods?: string[];
  max_requests?: number;
  timeout_s?: number;
  max_calls?: number;
};

function storedSqlmap(job: HarnessJobSummary | undefined): SqlmapSummary | undefined {
  return job?.private_tools?.sqlmap_sqli_scan as SqlmapSummary | undefined;
}

/** State the sheet opens with (and resets to whenever it is reopened). */
export function initialSheetState(job: HarnessJobSummary | undefined): SheetState {
  const sqlmap = storedSqlmap(job);
  return {
    scanProfiles: initialScanCheckboxes(workerScopeOf(job?.worker_profiles)),
    scanProfilesTouched: false,
    useAuthHeader: Boolean(job?.auth_header),
    useFileDownload: Boolean(job?.file_download),
    replaceFileDownload: false,
    useXssBrowser: Boolean(job?.xss_browser),
    confirmRepeatSafeGet: Boolean(job?.xss_browser?.repeat_safe_get_confirmed),
    xssScopeMode: job?.xss_browser?.scope_mode === "origin" ? "origin" : "exact",
    xssLocalSignerStatus: Boolean(job?.xss_browser?.local_signer_status),
    xssBrowserTouched: false,
    useSqlmap: Boolean(sqlmap),
    sqlmapTouched: false,
    sqlmapGet: sqlmap?.methods ? sqlmap.methods.includes("GET") : true,
    sqlmapPost: sqlmap?.methods ? sqlmap.methods.includes("POST") : false,
    stopOnWorkerFailure: Boolean(job?.budgets?.stop_on_worker_failure),
    contextMode: contextModeOf(job) ?? "legacy",
    coreCompat: Boolean(job?.run_options?.core_compat),
    coreCompatTouched: false,
    useWritePolicy: Boolean(job?.coverage_unlock?.write_policy),
    replaceWritePolicy: false,
    useChecklistPdf: Boolean(job?.checklist_pdf),
    checklistTargetKind: job?.checklist_pdf?.target_kind ?? "web",
    checklistPdfTouched: false,
    useContractChecks: Boolean(job?.contract_checks),
    replaceContractChecks: false,
    autoCriteria: Boolean(job?.auto_criteria),
    coverageBola: Boolean(job?.coverage_checks?.bola),
    loadedRevision: job?.revision,
  };
}

export interface ProviderOption {
  value: string;
  label: string;
}

/**
 * Options of a provider select. A declared ID missing from the rendered catalog (for example
 * because the provider list failed to load) stays selectable, so the declared route is kept
 * until the operator explicitly changes it.
 */
export function providerSelectOptions(
  current: string | null | undefined,
  providers: Pick<HarnessProviderSummary, "provider_id" | "model">[],
  emptyLabel: string,
): ProviderOption[] {
  const options: ProviderOption[] = [{ value: "", label: emptyLabel }];
  if (current && !providers.some((p) => p.provider_id === current)) {
    options.push({ value: current, label: `${current} (목록에 없음 · 선언 유지)` });
  }
  for (const p of providers) options.push({ value: p.provider_id, label: `${p.provider_id} (${p.model})` });
  return options;
}

/** Names of every provider select the sheet renders (shared, role and per-profile rows). */
export function providerSelectNames(defaults: Record<string, string>): string[] {
  return Object.keys(defaults).filter((name) =>
    name === "provider_id" || name === "planner_provider_id" || name === "worker_provider_id" ||
    name === "judge_provider_id" ||
    name.startsWith(PROFILE_FIELD_PREFIX));
}

/**
 * Controlled provider select values, captured when the sheet opens. They are independent of
 * later catalog churn: a refresh that empties or replaces the provider list cannot reset them.
 */
export function initialProviderSelections(
  job: HarnessJobSummary | undefined,
  workerProfiles: Pick<WorkerProfile, "id">[] | null,
  providers: Pick<HarnessProviderSummary, "provider_id">[] = [],
  workerGroups: readonly Pick<WorkerGroup, "id">[] | null = null,
): Record<string, string> {
  const defaults = sheetFieldDefaults(job, workerProfiles, providers, workerGroups);
  return Object.fromEntries(providerSelectNames(defaults).map((name) => [name, defaults[name]]));
}

/** A failed catalog refresh keeps the catalog already loaded instead of replacing it with []. */
export function nextProviderCatalog<T>(previous: T[], next: { providers: T[]; unavailable: boolean }): T[] {
  return next.unavailable ? previous : next.providers;
}

/** The value a native select shows for `defaultValue`: the first option when none matches. */
export function renderedSelectValue(options: readonly ProviderOption[], defaultValue: string): string {
  return options.some((option) => option.value === defaultValue) ? defaultValue : (options[0]?.value ?? "");
}

function fieldValue(value: unknown, fallback: number | string): string {
  return String(value ?? fallback);
}

/** Default value of every named form field the sheet renders (input name -> value). */
export function sheetFieldDefaults(
  job: HarnessJobSummary | undefined,
  workerProfiles: Pick<WorkerProfile, "id">[] | null,
  providers: Pick<HarnessProviderSummary, "provider_id">[] = [],
  workerGroups: readonly Pick<WorkerGroup, "id">[] | null = null,
): Record<string, string> {
  const fd = job?.file_download as { max_depth?: number; expected_markers?: string[] } | null | undefined;
  const sm = storedSqlmap(job);
  const out: Record<string, string> = {
    name: job?.name ?? "",
    provider_id: job?.provider_id ?? "",
    planner_provider_id: job?.planner_provider_id ?? "",
    worker_provider_id: job?.worker_provider_id ?? "",
    judge_provider_id: job?.judge_provider_id ?? "",
    output_subdir: job?.output_subdir ?? "",
    objective: job?.objective ?? "",
    base_url: job?.target.base_url ?? "",
    allowed_hosts: job?.target.allowed_hosts.join("\n") ?? "",
    auth_name: job?.auth_header?.name ?? "Authorization",
    auth_value_env: job?.auth_header?.value_env ?? "LAB_AUTH_HEADER",
    // A stored path is never prefilled: the summary only carries a placeholder.
    fd_target_path: job?.file_download ? "" : "/etc/passwd",
    fd_max_depth: fieldValue(fd?.max_depth, 4),
    fd_markers: Array.isArray(fd?.expected_markers) ? fd.expected_markers.join("\n") : "",
    xss_browser_targets: job?.xss_browser?.target_urls.join("\n") ?? "",
    xss_browser_static_paths: job?.xss_browser?.static_paths.join("\n") ?? "",
    xss_browser_query_paths: job?.xss_browser?.repeat_safe_query_paths.map((rule) =>
      `${rule.path} ${rule.parameter_names.join(",")}`).join("\n") ?? "",
    xss_browser_external_origins: job?.xss_browser?.external_static_origins.join("\n") ?? "",
    sm_approval_url: sm?.approval_url ?? "http://127.0.0.1:8080/*",
    sm_max_requests: fieldValue(sm?.max_requests, 40),
    sm_timeout_s: fieldValue(sm?.timeout_s, 540),
    sm_max_calls: fieldValue(sm?.max_calls, 1),
    criteria: job?.criteria ? JSON.stringify(job.criteria, null, 2) : "",
    write_policy_json: "",
    checklist_pdf_path: job?.checklist_pdf?.path ?? "",
    contract_checks_json: "",
  };
  for (const [key, def] of BUDGET_FIELDS) out[`b_${key}`] = fieldValue(job?.budgets?.[key], def);
  for (const [key, def] of LOOP_FIELDS) out[`l_${key}`] = fieldValue(job?.loop?.[key], def);
  for (const [key, def] of TIMEOUT_FIELDS) {
    out[`t_${key}`] = NULLABLE_TIMEOUTS.includes(key) && job?.timeouts?.[key] === null
      ? ""
      : fieldValue(job?.timeouts?.[key], def);
  }
  for (const row of profileOverrideRows(job, workerProfiles, providers, workerGroups)) {
    out[`${PROFILE_FIELD_PREFIX}${row.profileId}`] = row.current;
  }
  return out;
}

export type SavePayloadResult =
  | { ok: true; jobId: string; payload: Record<string, unknown> }
  | { ok: false; error: string };

/**
 * The request body the sheet submits. `value(name)` reads a rendered form field ("" when the
 * field is not rendered); `entries` are all submitted form entries (for the per-profile rows).
 */
export function buildJobSavePayload(args: {
  job: HarnessJobSummary | undefined;
  state: SheetState;
  value: (name: string) => string;
  entries: Iterable<readonly [string, string]>;
  newJobId: () => string;
}): SavePayloadResult {
  const { job, state } = args;
  const isEdit = Boolean(job);
  const str = (key: string) => args.value(key).trim();
  const intOpt = (key: string) => (str(key) === "" ? undefined : Number.parseInt(str(key), 10));
  const floatOpt = (key: string) => (str(key) === "" ? undefined : Number(str(key)));
  const scope = workerScopeOf(job?.worker_profiles);

  if (isEdit && routeIssueLines(job).length > 0) {
    return { ok: false, error: GUARD_CONFLICT_MESSAGES.job_route_unrepresentable };
  }
  const scopeReadOnly = isEdit && scope.kind === "explicit";
  const unrestrictedUntouched = isEdit && scope.kind === "unrestricted" && !state.scanProfilesTouched;
  if (!scopeReadOnly && state.scanProfiles.length === 0 && !unrestrictedUntouched) {
    return { ok: false, error: "점검할 취약점 유형을 하나 이상 선택해 주세요." };
  }
  const targetUrl = normalizeTargetUrl(str("base_url"));
  const targetHost = targetUrl && allowedHostFromUrl(targetUrl);
  if (!targetUrl || !targetHost) {
    return { ok: false, error: "대상 URL은 http:// 또는 https:// 주소여야 하며, 계정 정보와 ?검색 조건은 포함할 수 없습니다." };
  }
  const allowedHosts = str("allowed_hosts").split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
  if (!allowedHosts.includes(targetHost)) allowedHosts.unshift(targetHost);

  const budgets: Record<string, unknown> = {
    stop_on_worker_failure: state.stopOnWorkerFailure,
    context_mode: state.contextMode,
  };
  for (const [key] of BUDGET_FIELDS) {
    const v = intOpt(`b_${key}`);
    if (v !== undefined && !Number.isNaN(v)) budgets[key] = v;
  }
  const loop: Record<string, unknown> = {};
  for (const [key] of LOOP_FIELDS) {
    const v = intOpt(`l_${key}`);
    if (v !== undefined && !Number.isNaN(v)) loop[key] = v;
  }
  const timeouts: Record<string, unknown> = {};
  for (const [key] of TIMEOUT_FIELDS) {
    if (NULLABLE_TIMEOUTS.includes(key)) {
      timeouts[key] = str(`t_${key}`) === "" ? null : Number(str(`t_${key}`));
    } else {
      const v = floatOpt(`t_${key}`);
      if (v !== undefined && !Number.isNaN(v)) timeouts[key] = v;
    }
  }

  let criteria: Record<string, unknown> | undefined;
  if (!state.autoCriteria && str("criteria")) {
    try {
      criteria = JSON.parse(str("criteria")) as Record<string, unknown>;
    } catch {
      return { ok: false, error: "완료 판정 기준은 올바른 JSON 객체여야 합니다." };
    }
  }

  const jobId = job ? job.job_id : str("job_id") || args.newJobId();
  const payload: Record<string, unknown> = {
    schema_version: "experiment-1",
    name: str("name") || jobId,
    objective: str("objective") || defaultScanObjective(state.scanProfiles),
    target: { base_url: targetUrl, allowed_hosts: allowedHosts },
    budgets,
    loop,
    timeouts,
  };
  // An edit omits an explicit list the checkboxes cannot represent and an untouched omitted scope.
  const scopeFields = buildWorkerScopeFields({
    isEdit,
    stored: job?.worker_profiles,
    selected: state.scanProfiles,
    touched: state.scanProfilesTouched,
  });
  Object.assign(payload, scopeFields);
  const effective = effectiveWorkerProfiles(
    scopeFields, isEdit, job?.worker_profiles, job?.worker_profiles_resolved,
  );
  const keptGuidance = keptPlannerGuidance(job?.planner_guidance, effective);
  if (keptGuidance) payload.planner_guidance = keptGuidance;
  if (!isEdit) payload.job_id = jobId;
  for (const field of ["provider_id", "planner_provider_id", "worker_provider_id"]) {
    if (str(field)) payload[field] = str(field);
  }
  // Judge is opt-in: an edit always states the selection so "사용 안 함" clears a stored route
  // (null); a create only sends a chosen provider. Never derived from the other provider fields.
  if (str("judge_provider_id")) payload.judge_provider_id = str("judge_provider_id");
  else if (isEdit) payload.judge_provider_id = null;
  const profileProviderIds = buildWorkerProfileProviderIds(
    [...args.entries]
      .filter(([key]) => key.startsWith(PROFILE_FIELD_PREFIX))
      .map(([key, v]) => [key.slice(PROFILE_FIELD_PREFIX.length), String(v)] as const),
  );
  if (profileProviderIds) payload.worker_profile_provider_ids = profileProviderIds;
  const outputCustom = isEdit && Boolean(job?.edit_guards?.output_custom);
  Object.assign(payload, buildOutputField({ isEdit, outputCustom, value: str("output_subdir") }));
  payload.auto_criteria = state.autoCriteria;
  if (!state.autoCriteria && criteria && Object.keys(criteria).length > 0) payload.criteria = criteria;

  // private_tools: a custom declaration is never sent; a stored default one is kept untouched
  // (it may be dormant under a scan-only scope) unless the operator changes the SQLMap section.
  const privateToolsCustom = isEdit && Boolean(job?.edit_guards?.private_tools_custom);
  const hadSqlmap = isEdit && Boolean(storedSqlmap(job));
  const defaults = sheetFieldDefaults(job, null);
  const sqlmapEdited = state.sqlmapTouched ||
    SQLMAP_FIELDS.some((key) => str(key) !== "" && str(key) !== defaults[key]);
  const keepStoredSqlmap = privateToolsCustom || (hadSqlmap && !sqlmapEdited);
  const scanOnly = Boolean(effective) && !effective?.includes("general");
  const sqliAllowed = !effective || effective.includes("sqli_proof") || (hadSqlmap && scanOnly);
  const sqlmapAfterSave = keepStoredSqlmap ? hadSqlmap || privateToolsCustom : state.useSqlmap && sqliAllowed;
  if (isEdit && hasUndisplayedCoverage(job) && (state.autoCriteria || sqlmapAfterSave)) {
    return {
      ok: false,
      error: "이 작업에는 이 화면에 표시되지 않는 커버리지 선언(SQLi)이 있어, auto_criteria 또는 sqlmap_sqli_scan을 켜면 저장이 거부됩니다.",
    };
  }
  if (state.coverageBola) {
    if (effective && !effective.includes("bola_idor")) {
      return { ok: false, error: "BOLA 읽기 커버리지를 사용하려면 취약점 점검 유형에서 BOLA/IDOR를 선택해 주세요." };
    }
    if (state.autoCriteria || sqlmapAfterSave) {
      return { ok: false, error: "coverage_checks는 auto_criteria, sqlmap_sqli_scan과 함께 설정할 수 없습니다." };
    }
  }
  // An edit sends only the displayed check (bola) and the revision it was opened at.
  Object.assign(payload, buildJobScopeFields({
    isEdit,
    coverageBola: state.coverageBola,
    revision: state.loadedRevision,
  }));

  if (state.useAuthHeader) {
    payload.auth_header = { name: str("auth_name"), value_env: str("auth_value_env") };
  }
  const fileDownloadField = buildFileDownloadField({
    isEdit,
    hadStored: isEdit && Boolean(job?.file_download),
    enabled: state.useFileDownload,
    replace: state.replaceFileDownload,
    draft: {
      target_path: str("fd_target_path"),
      max_depth: intOpt("fd_max_depth") ?? 4,
      expected_markers: str("fd_markers").split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
    },
  });
  if (containsMaskedMarker(fileDownloadField.file_download)) {
    return { ok: false, error: "파일 다운로드 검증 대상에 가려진 표시값([path] 등)은 쓸 수 없습니다. 실제 값을 입력해 주세요." };
  }
  Object.assign(payload, fileDownloadField);
  const xssFieldNames = [
    "xss_browser_targets", "xss_browser_static_paths", "xss_browser_query_paths",
    "xss_browser_external_origins",
  ] as const;
  const xssDefaults = sheetFieldDefaults(job, null);
  const xssEdited = state.xssBrowserTouched || xssFieldNames.some((key) =>
    str(key).replace(/\r\n/g, "\n") !== xssDefaults[key]);
  const hadXssBrowser = isEdit && Boolean(job?.xss_browser);
  const xssAllowed = !effective || effective.includes("xss_proof");
  // Removing xss_proof must remove its stored browser declaration in the same edit.
  if (hadXssBrowser && !xssAllowed) {
    payload.xss_browser = null;
  } else if (hadXssBrowser && !xssEdited) {
    // Omission retains the raw stored section, including options this sheet does not render.
  } else if (!state.useXssBrowser) {
    if (hadXssBrowser) payload.xss_browser = null;
  } else {
    if (!xssAllowed) {
      return { ok: false, error: "브라우저 XSS 관찰을 사용하려면 XSS 점검 유형을 선택해 주세요." };
    }
    if (!state.confirmRepeatSafeGet) {
      return { ok: false, error: "브라우저 관찰 대상의 GET 재요청이 안전한지 확인해 주세요." };
    }
    const targetUrls = str("xss_browser_targets").split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
    if (targetUrls.length === 0) {
      return { ok: false, error: "브라우저 관찰에 사용할 정확한 대상 URL을 하나 이상 입력해 주세요." };
    }
    const queryRules: { path: string; parameter_names: string[] }[] = [];
    for (const line of str("xss_browser_query_paths").split(/\r?\n/).map((s) => s.trim()).filter(Boolean)) {
      const [path, names, extra] = line.split(/\s+/);
      if (!path || !names || extra) {
        return { ok: false, error: "쿼리 GET 경로는 '/api/search keyword,page' 형식으로 한 줄씩 입력해 주세요." };
      }
      queryRules.push({ path, parameter_names: names.split(",").map((name) => name.trim()) });
    }
    // An edit can carry valid newer options that this sheet has not yet exposed.
    const stored = job?.xss_browser as unknown as Record<string, unknown> | undefined;
    const nextBrowser: Record<string, unknown> = {
      ...(stored ?? {}),
      enabled: true,
      repeat_safe_get_confirmed: true,
      target_urls: targetUrls,
      static_paths: str("xss_browser_static_paths").split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
      repeat_safe_query_paths: queryRules,
      external_static_origins: str("xss_browser_external_origins")
        .split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
    };
    if (state.xssScopeMode === "origin") nextBrowser.scope_mode = "origin";
    else delete nextBrowser.scope_mode;
    if (state.xssLocalSignerStatus) nextBrowser.local_signer_status = true;
    else delete nextBrowser.local_signer_status;
    payload.xss_browser = nextBrowser;
  }
  if (isEdit ? state.coreCompatTouched : state.coreCompat) {
    payload.core_compat = state.coreCompat;
  }
  const hadWritePolicy = isEdit && Boolean(job?.coverage_unlock?.write_policy);
  if (!state.useWritePolicy) {
    if (hadWritePolicy) payload.write_policy = null;
  } else if (!hadWritePolicy || state.replaceWritePolicy) {
    const rawPolicy = str("write_policy_json");
    if (!rawPolicy) {
      return { ok: false, error: "쓰기 정책(write_policy) JSON 객체를 입력해 주세요." };
    }
    let parsedPolicy: unknown;
    try {
      parsedPolicy = JSON.parse(rawPolicy);
    } catch {
      return { ok: false, error: "쓰기 정책(write_policy)은 올바른 JSON 객체여야 합니다." };
    }
    if (!parsedPolicy || typeof parsedPolicy !== "object" || Array.isArray(parsedPolicy)) {
      return { ok: false, error: "쓰기 정책(write_policy)은 JSON 객체여야 합니다." };
    }
    if (containsMaskedMarker(parsedPolicy)) {
      return { ok: false, error: "쓰기 정책에 가려진 표시값([path] 등)은 쓸 수 없습니다." };
    }
    payload.write_policy = parsedPolicy;
  }
  const hadChecklistPdf = isEdit && Boolean(job?.checklist_pdf);
  const checklistEdited = state.checklistPdfTouched || str("checklist_pdf_path") !== defaults.checklist_pdf_path;
  if (!state.useChecklistPdf) {
    if (hadChecklistPdf) payload.checklist_pdf = null;
  } else if (!hadChecklistPdf || checklistEdited) {
    const pdfPath = str("checklist_pdf_path");
    if (!pdfPath) {
      return { ok: false, error: "점검 기준표 PDF 상대 경로를 입력하거나 선택해 주세요." };
    }
    if (pdfPath.startsWith("/") || pdfPath.startsWith("~") || !pdfPath.toLowerCase().endsWith(".pdf")) {
      return { ok: false, error: "점검 기준표 PDF는 실험 폴더 기준 상대 경로(.pdf)여야 합니다." };
    }
    if (containsMaskedMarker(pdfPath)) {
      return { ok: false, error: "점검 기준표 PDF 경로에 가려진 표시값([path] 등)은 쓸 수 없습니다." };
    }
    payload.checklist_pdf = state.checklistTargetKind === "web"
      ? pdfPath
      : { path: pdfPath, target_kind: state.checklistTargetKind };
  }
  const hadContractChecks = isEdit && Boolean(job?.contract_checks);
  if (!state.useContractChecks) {
    if (hadContractChecks) payload.contract_checks = null;
  } else if (!hadContractChecks || state.replaceContractChecks) {
    const rawContract = str("contract_checks_json");
    if (!rawContract) {
      return { ok: false, error: "계약 점검(contract_checks) 카탈로그 JSON 객체를 입력해 주세요." };
    }
    let parsedContract: unknown;
    try {
      parsedContract = JSON.parse(rawContract);
    } catch {
      return { ok: false, error: "계약 점검(contract_checks)은 올바른 JSON 객체여야 합니다." };
    }
    if (!parsedContract || typeof parsedContract !== "object" || Array.isArray(parsedContract)) {
      return { ok: false, error: "계약 점검(contract_checks)은 JSON 객체여야 합니다." };
    }
    if (containsMaskedMarker(parsedContract)) {
      return { ok: false, error: "계약 점검에 가려진 표시값([path] 등)은 쓸 수 없습니다." };
    }
    payload.contract_checks = parsedContract;
  }
  Object.assign(payload, buildPrivateToolsField({
    isEdit,
    custom: keepStoredSqlmap,
    enabled: state.useSqlmap && sqliAllowed,
    draft: {
      approval_url: str("sm_approval_url"),
      methods: [state.sqlmapGet ? "GET" : "", state.sqlmapPost ? "POST" : ""].filter(Boolean),
      max_requests: intOpt("sm_max_requests") ?? 40,
      timeout_s: floatOpt("sm_timeout_s") ?? 540,
      max_calls: intOpt("sm_max_calls") ?? 1,
    },
  }));
  return { ok: true, jobId, payload };
}

/** A stored default SQLMap declaration that the current scope will not run (kept on save). */
export function sqlmapIsDormant(job: HarnessJobSummary | undefined): boolean {
  const profiles = resolvedWorkerProfiles(job?.worker_profiles, job?.worker_profiles_resolved);
  return Boolean(job && storedSqlmap(job) && profiles && !profiles.includes("general") &&
    !profiles.includes("sqli_proof"));
}
