import type { WorkerGroup, WorkerProfile } from "./worker-profiles";

export type SafeId = string;

const MAX_START_BYTES = 2 * 1024 * 1024;
const MAX_API_KEY_BYTES = 4096;
const MAX_ATTACHMENT_BYTES = 1024 * 1024;
const START_SIZE_ERROR = "시작 요청 본문은 최대 2 MiB입니다.";
const MAX_ATTACHMENTS = 20;
const byteLength = (text: string) => new TextEncoder().encode(text).byteLength;
const PDF_MEDIA_TYPE = "application/pdf";
const PDF_HEADER = /%PDF-(?:1\.[0-7]|2\.0)(?![0-9])/;

export interface HarnessAttachmentSummary {
  name: string;
  size_bytes: number;
  id?: string;
  media_type?: typeof PDF_MEDIA_TYPE;
}

type AttachmentInput =
  | { name: string; text: string }
  | { name: string; media_type: typeof PDF_MEDIA_TYPE; data_base64: string };
export type HarnessAttachment = AttachmentInput & { size_bytes: number };

export function parseAttachmentSummaries(value: unknown): HarnessAttachmentSummary[] | null {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_ATTACHMENTS) return null;
  return value.every((item, index) =>
    item && typeof item === "object" && typeof item.name === "string" &&
    Number.isInteger(item.size_bytes) && item.size_bytes >= 0 && item.size_bytes <= MAX_ATTACHMENT_BYTES &&
    (item.media_type === PDF_MEDIA_TYPE ? item.id === documentIdAt(index) :
      item.id === undefined && item.media_type === undefined)
  ) ? value : null;
}

export function documentIdAt(index: number): string {
  return `d${String(index + 1).padStart(2, "0")}`;
}

function wireAttachment(file: HarnessAttachment): AttachmentInput {
  return "text" in file
    ? { name: file.name, text: file.text }
    : { name: file.name, media_type: file.media_type, data_base64: file.data_base64 };
}

export interface StartRunOptions {
  judgeOnCancel?: boolean;
  xssBrowserEnabled?: boolean;
}

export function buildStartBody(
  requestId: string,
  files: HarnessAttachment[],
  apiKey?: string,
  options?: StartRunOptions,
): string {
  if (apiKey !== undefined && (
    !apiKey.trim() || !/^[\x20-\x7e]+$/.test(apiKey) || byteLength(apiKey) > MAX_API_KEY_BYTES
  )) throw new RangeError("LLM API 키는 공백만 입력할 수 없으며 영문·숫자·기호로 최대 4096바이트입니다.");
  const attachments = files.map(wireAttachment);
  const body = JSON.stringify({
    start_request_id: requestId,
    ...(attachments.length ? { attachments } : {}),
    ...(apiKey ? { api_key: apiKey } : {}),
    ...(options?.judgeOnCancel !== undefined ? { judge_on_cancel: options.judgeOnCancel } : {}),
    ...(options?.xssBrowserEnabled !== undefined ? { xss_browser_enabled: options.xssBrowserEnabled } : {}),
  });
  if (byteLength(body) > MAX_START_BYTES) throw new RangeError(START_SIZE_ERROR);
  return body;
}

function encodePdf(bytes: Uint8Array): string {
  const chunks: string[] = [];
  const size = 24 * 1024;
  for (let offset = 0; offset < bytes.length; offset += size) {
    chunks.push(btoa(String.fromCharCode(...bytes.subarray(offset, offset + size))));
  }
  return chunks.join("");
}

export async function readAttachments(
  selected: HarnessAttachment[],
  files: File[],
): Promise<HarnessAttachment[]> {
  if (selected.length + files.length > MAX_ATTACHMENTS) {
    throw new RangeError("파일은 최대 20개까지 첨부할 수 있습니다.");
  }
  if (files.some((file) => file.size > MAX_ATTACHMENT_BYTES)) {
    throw new RangeError("첨부 파일은 개당 최대 1 MiB입니다.");
  }
  const total = selected.reduce((size, file) => size + file.size_bytes, 0)
    + files.reduce((size, file) => size + file.size, 0);
  if (total > MAX_START_BYTES) throw new RangeError(START_SIZE_ERROR);

  const candidates = await Promise.all(files.map(async (file) => {
    if (
      !file.name.trim() || file.name === "." || file.name === ".." || byteLength(file.name) > 255 ||
      /[\\/\p{Cc}\p{Cf}\p{Cs}]/u.test(file.name) || /^[A-Za-z]:/.test(file.name)
    ) {
      throw new Error("첨부 파일 이름을 확인해 주세요.");
    }
    const header = new TextDecoder("latin1").decode(await file.slice(0, 1025).arrayBuffer());
    const signature = PDF_HEADER.exec(header);
    const isPdf = signature !== null && signature.index + signature[0].length <= 1024;
    if (!isPdf && (file.type === PDF_MEDIA_TYPE || /\.pdf$/i.test(file.name))) {
      throw new Error("PDF 파일의 형식을 확인해 주세요.");
    }
    return isPdf;
  }));
  const draftId = "req-000000000000000000000000";
  const empty = files.map(({ name, size }, index): HarnessAttachment => candidates[index] ?
    { name, size_bytes: size, media_type: PDF_MEDIA_TYPE, data_base64: "" } :
    { name, size_bytes: size, text: "" });
  const estimate = byteLength(buildStartBody(draftId, [...selected, ...empty])) +
    files.reduce((sum, file, index) => sum + (candidates[index] ? 4 * Math.ceil(file.size / 3) : file.size), 0);
  if (estimate > MAX_START_BYTES) throw new RangeError(START_SIZE_ERROR);

  const next = [...selected];
  for (const [index, file] of files.entries()) {
    const { name, size } = file;
    const bytes = await file.arrayBuffer();
    if (candidates[index]) {
      next.push({ name, size_bytes: size, media_type: PDF_MEDIA_TYPE, data_base64: encodePdf(new Uint8Array(bytes)) });
      continue;
    }
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
      throw new Error("첨부 파일을 UTF-8 텍스트로 읽을 수 없습니다.");
    }
    if (text.includes("\0")) throw new Error("첨부 파일은 UTF-8 텍스트여야 합니다.");
    next.push({ name, size_bytes: size, text });
  }
  // The request ID produced by createStartRequestId has a fixed wire length.
  buildStartBody(draftId, next);
  return next;
}

export interface HarnessProviderSummary {
  provider_id: string;
  schema_version: "provider-1";
  base_url: string;
  model: string;
  api_key_env: string;
  env_configured: boolean;
  runtime_key_configured?: boolean;
  timeout_s?: number | null;
  temperature?: number | null;
  max_output_tokens?: number | null;
  reasoning_effort?: string | null;
  max_retries?: number | null;
  /** Request format; absent or null means "openai_responses". */
  api_format?: HarnessProviderApiFormat | null;
  /** anthropic-version header; set only with api_format "anthropic" (null: 2023-06-01). */
  anthropic_version?: string | null;
  /** Prompt cache TTL; set only with api_format "anthropic" (null: 5m). */
  prompt_cache_ttl?: HarnessPromptCacheTtl | null;
}

export const PROVIDER_API_FORMATS = ["openai_responses", "anthropic"] as const;
export type HarnessProviderApiFormat = (typeof PROVIDER_API_FORMATS)[number];
export const PROMPT_CACHE_TTLS = ["5m", "1h"] as const;
export type HarnessPromptCacheTtl = (typeof PROMPT_CACHE_TTLS)[number];
const ANTHROPIC_VERSION_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

/** True when the optional API-format fields of a provider summary have valid shapes. */
export function hasValidProviderApiFields(value: Record<string, unknown>): boolean {
  const { api_format, anthropic_version, prompt_cache_ttl } = value;
  return (
    (api_format == null || (PROVIDER_API_FORMATS as readonly unknown[]).includes(api_format)) &&
    (anthropic_version == null || typeof anthropic_version === "string") &&
    (prompt_cache_ttl == null || (PROMPT_CACHE_TTLS as readonly unknown[]).includes(prompt_cache_ttl))
  );
}

/**
 * Save-body fields for the provider API format. Every field is always sent so an edit never
 * falls back to the server's preserved value: Anthropic-only fields are null (cleared) for
 * "openai_responses", and an empty input means the server default. Throws on invalid input.
 */
export function buildProviderApiFormatFields(input: {
  apiFormat: string;
  anthropicVersion: string;
  promptCacheTtl: string;
}): { api_format: HarnessProviderApiFormat; anthropic_version: string | null; prompt_cache_ttl: HarnessPromptCacheTtl | null } {
  const apiFormat = input.apiFormat.trim() || "openai_responses";
  if (!(PROVIDER_API_FORMATS as readonly string[]).includes(apiFormat)) {
    throw new Error("API 형식은 openai_responses 또는 anthropic 중 하나여야 합니다.");
  }
  if (apiFormat !== "anthropic") {
    return { api_format: "openai_responses", anthropic_version: null, prompt_cache_ttl: null };
  }
  const version = input.anthropicVersion.trim();
  if (version && !ANTHROPIC_VERSION_RE.test(version)) {
    throw new Error("anthropic_version은 YYYY-MM-DD 형식으로 입력하세요.");
  }
  const ttl = input.promptCacheTtl.trim();
  if (ttl && !(PROMPT_CACHE_TTLS as readonly string[]).includes(ttl)) {
    throw new Error("prompt_cache_ttl은 5m 또는 1h 중 하나여야 합니다.");
  }
  return {
    api_format: "anthropic",
    anthropic_version: version || null,
    prompt_cache_ttl: (ttl || null) as HarnessPromptCacheTtl | null,
  };
}

export interface HarnessJobProviderSummary {
  source: string;
  file_name: string | null;
  exists: boolean | null;
}

export interface HarnessCoverageChecks {
  bola?: { methods: string[] };
  sqli?: Record<string, unknown>;
}

/** 커버리지 선언 중 편집 시트가 표시하는 점검(`bola`)을 뺀 나머지가 있는지. */
export interface HarnessVerificationOptions {
  bola_read_attestation?: boolean;
  archive_coverage_report?: boolean;
  frontier_coverage_gate?: { max_stagnant_rounds: number; top_k: number } | null;
}

function declaredMethods(value: unknown): string {
  const methods = (value as { methods?: unknown } | null)?.methods;
  return Array.isArray(methods) && methods.length > 0 && methods.every((m) => typeof m === "string")
    ? methods.join("/")
    : "GET";
}

/**
 * 작업이 켠 호스트 검증 옵션의 표시 문구. 판정 등급(specialist_verifier·host_contract)에 영향을 주는
 * 선언만 나열하고, 꺼진 옵션은 표시하지 않는다.
 */
export function verificationOptionLabels(
  job: Pick<HarnessJobSummary, "private_tools" | "verification_options" | "llm_admission">,
): string[] {
  const labels: string[] = [];
  const tools = job.private_tools ?? {};
  if ("sqlmap_sqli_scan" in tools) labels.push(`sqlmap_sqli_scan (${declaredMethods(tools.sqlmap_sqli_scan)})`);
  if ("pentest_oracle" in tools) labels.push(`pentest_oracle (${declaredMethods(tools.pentest_oracle)})`);
  const options = job.verification_options;
  if (options?.bola_read_attestation === true) labels.push("BOLA 읽기 호스트 증명 (bola_read_attestation)");
  if (options?.archive_coverage_report === true) labels.push("보관본 커버리지 보고 (archive_coverage_report)");
  const gate = options?.frontier_coverage_gate;
  if (gate) {
    labels.push(`프런티어 커버리지 게이트 (정체 ${gate.max_stagnant_rounds}라운드, top_k ${gate.top_k})`);
  }
  if (typeof job.llm_admission === "string" && job.llm_admission) labels.push(`LLM 판정 수용: ${job.llm_admission}`);
  return labels;
}

/**
 * `budgets.context_mode` values (backend `types.CONTEXT_MODES`: RFC v6 section 8 and the Iter53
 * pi_compaction A/B baseline); the server refuses any other value. A mode missing here would
 * open as "legacy" in the editor and silently switch the stored job back on save.
 */
export const CONTEXT_MODES = ["legacy", "intent_lineage", "pi_compaction"] as const;
export type ContextMode = (typeof CONTEXT_MODES)[number];

export const CONTEXT_MODE_LABELS: Record<ContextMode, string> = {
  legacy: "레거시 (legacy)",
  intent_lineage: "인텐트 리니지 (intent_lineage)",
  pi_compaction: "Pi 압축 비교군 (pi_compaction)",
};

/**
 * 실험 파일 전용 플래너·실행 옵션(Iter49-54). 서버가 실제 적용값을 항상 보낸다. 읽기 전용 표시이며
 * 편집 저장 때 보내지 않는다(서버가 저장본 값을 유지한다).
 */
export interface HarnessRunOptions {
  /** `sliding_window`(기본) | `stable_prefix`. */
  ledger_projection: string;
  ledger_fold_threshold_bytes: number | null;
  core_compat: boolean;
  /** `default`(기본) | `compact_schema`. */
  planner_prompt_mode: string;
  run_notes: boolean;
  /** `pi_compaction` 설정 블록이 선언되었는지(값은 파일에만 있다). */
  pi_compaction: boolean;
  /** `requirements`(U1..Un) 개수. */
  requirements: number;
}

/** Coverage Unlock 선언 요약. 계정·경로는 서버가 보내지 않는다. */
export interface HarnessCoverageUnlock {
  passive_http_verify: boolean;
  auth_token_tamper_verify: boolean;
  write_policy: {
    mode: string;
    lab_confirmed: boolean;
    allow_rules: number;
    value_transfer_rules: number;
    max_writes_total: number;
  } | null;
}

/** 작업 서버 프로세스의 시작 플래그(작업 설정이 아니다). `/jobs` 목록 응답의 `server_options`. */
export interface HarnessServerOptions {
  /** 각 실행의 effective 기록에 남는 값: `auto_in_scope` | `interactive` | `none`. */
  permission_approval: string;
  /** `--judge-on-cancel`: 취소된 실행도 증거가 있으면 Judge 를 실행한다. */
  judge_on_cancel: boolean;
  /** 작업 서버는 녹화 프록시를 띄우지 않는다(항상 false). */
  recording_proxy: boolean;
  /** 작업 서버의 XSS 브라우저 관찰기 활성 여부 (`HARNESS_UI_XSS_BROWSER_ENABLED`). */
  xss_browser_enabled?: boolean;
}

export const CHECKLIST_TARGET_KINDS = ["web", "app", "all"] as const;
export type ChecklistTargetKind = (typeof CHECKLIST_TARGET_KINDS)[number];

export interface ChecklistPdfOption {
  path: string;
  file_name: string;
}

export interface HarnessChecklistPdfSummary {
  read_only?: boolean;
  path?: string;
  file_name: string;
  target_kind: ChecklistTargetKind;
}

export interface HarnessContractChecksSummary {
  read_only?: boolean;
  catalog_id: string;
  catalog_sha256: string;
  planner_claim: string;
  items: number;
}

export function isChecklistTargetKind(value: unknown): value is ChecklistTargetKind {
  return typeof value === "string" && (CHECKLIST_TARGET_KINDS as readonly string[]).includes(value);
}

/** `/checklist-pdfs` 응답 파서. 허용된 상대 경로 항목만 반환한다. */
export function parseChecklistPdfCatalog(value: unknown): ChecklistPdfOption[] {
  const obj = plainRecord(value);
  if (!obj || !Array.isArray(obj.files)) return [];
  const out: ChecklistPdfOption[] = [];
  for (const entry of obj.files) {
    const rec = plainRecord(entry);
    if (rec && typeof rec.path === "string" && typeof rec.file_name === "string" && rec.path.trim()) {
      out.push({ path: rec.path, file_name: rec.file_name });
    }
  }
  return out;
}

const LEDGER_PROJECTION_DEFAULT = "sliding_window";
const PLANNER_PROMPT_MODE_DEFAULT = "default";

/** 기본값이 아닌 실행 옵션만 표시 문구로. 기본값만 쓰는 작업은 빈 배열. */
export function runOptionLabels(job: Pick<HarnessJobSummary, "run_options">): string[] {
  const options = job.run_options;
  if (!options) return [];
  const labels: string[] = [];
  if (options.ledger_projection !== LEDGER_PROJECTION_DEFAULT) {
    const threshold = options.ledger_fold_threshold_bytes;
    labels.push(
      `원장 투영: ${options.ledger_projection}${threshold != null ? ` (접기 ${threshold}바이트)` : ""}`,
    );
  }
  if (options.core_compat) labels.push("코어 호환 (core_compat)");
  if (options.planner_prompt_mode !== PLANNER_PROMPT_MODE_DEFAULT) {
    labels.push(`플래너 프롬프트: ${options.planner_prompt_mode}`);
  }
  if (options.run_notes) labels.push("워커 공유 노트 (run_notes)");
  if (options.pi_compaction) labels.push("Pi 압축 설정 (pi_compaction)");
  if (options.requirements > 0) labels.push(`실행 요구사항 ${options.requirements}개 (requirements)`);
  return labels;
}

/** 켜진 Coverage Unlock 선언의 표시 문구. */
export function coverageUnlockLabels(job: Pick<HarnessJobSummary, "coverage_unlock">): string[] {
  const unlock = job.coverage_unlock;
  if (!unlock) return [];
  const labels: string[] = [];
  if (unlock.passive_http_verify) labels.push("수동 HTTP 검증 (passive_http_verify)");
  if (unlock.auth_token_tamper_verify) labels.push("인증 토큰 변조 검증 (auth_token_tamper_verify)");
  const policy = unlock.write_policy;
  if (policy) {
    labels.push(
      `쓰기 정책: ${policy.mode}${policy.lab_confirmed ? " · 랩 확인" : ""} (허용 규칙 ${policy.allow_rules}개, 총 ${policy.max_writes_total}회)`,
    );
  }
  return labels;
}

const START_REFUSAL_TEXT: Record<string, string> = {
  contract_checks_unsupported: "contract_checks 를 선언한 작업은 run-plan 으로만 시작합니다.",
  checklist_pdf_unsupported: "checklist_pdf 를 선언한 작업은 run-plan 으로만 시작합니다.",
  write_policy_unsupported: "write_policy 를 선언한 작업은 run-plan 으로만 시작합니다.",
};
const START_NOTICE_TEXT: Record<string, string> = {
  sandbox_proxy_unavailable:
    "샌드박스 우선 프로필(sandbox_only·sandbox_recon)을 선택했지만 작업 서버는 녹화 프록시를 띄우지 않습니다. " +
    "code_sandbox 네트워크 호출은 proxy_required 로 거부되고, 범위 내 POST 허용은 run-plan --auto-approve-in-scope 실행에서만 적용됩니다.",
};

/** 작업 서버가 이 작업의 시작을 거부할 사유(서버 예측). 비어 있으면 시작할 수 있다. */
export function startRefusalLines(job: Pick<HarnessJobSummary, "start_refusals">): string[] {
  return (job.start_refusals ?? []).map((code) => START_REFUSAL_TEXT[code] ?? `작업 서버에서 시작할 수 없습니다 (${code}).`);
}

/** 시작은 되지만 run-plan 보다 기능이 줄어드는 경우의 안내. */
export function startNoticeLines(job: Pick<HarnessJobSummary, "start_notices">): string[] {
  return (job.start_notices ?? []).map((code) => START_NOTICE_TEXT[code] ?? code);
}

const PERMISSION_APPROVAL_LABEL: Record<string, string> = {
  auto_in_scope: "범위 내 자동 승인 (--auto-approve-in-scope)",
  interactive: "대화형 승인",
  none: "승인 없음",
};

/** `/jobs` 응답의 `server_options`; 형태가 맞지 않거나 없으면(구 서버) null. */
export function parseServerOptions(value: unknown): HarnessServerOptions | null {
  const options = plainRecord(value);
  if (
    !options ||
    typeof options.permission_approval !== "string" ||
    typeof options.judge_on_cancel !== "boolean" ||
    typeof options.recording_proxy !== "boolean" ||
    (options.xss_browser_enabled !== undefined && typeof options.xss_browser_enabled !== "boolean")
  )
    return null;
  return {
    permission_approval: options.permission_approval,
    judge_on_cancel: options.judge_on_cancel,
    recording_proxy: options.recording_proxy,
    ...(options.xss_browser_enabled !== undefined ? { xss_browser_enabled: options.xss_browser_enabled } : {}),
  };
}

/** 작업 서버의 시작 플래그 표시 문구. */
export function serverOptionLabels(options: HarnessServerOptions | null): string[] {
  if (!options) return [];
  const labels = [
    `권한 승인: ${PERMISSION_APPROVAL_LABEL[options.permission_approval] ?? options.permission_approval}`,
    options.judge_on_cancel ? "취소 시 Judge 실행 (--judge-on-cancel)" : "취소 시 Judge 미실행",
    options.recording_proxy ? "녹화 프록시 사용" : "녹화 프록시 없음 (샌드박스 네트워크·범위 내 POST 는 run-plan 전용)",
  ];
  if (options.xss_browser_enabled !== undefined) {
    labels.push(
      options.xss_browser_enabled
        ? "XSS 브라우저 관찰 가능"
        : "XSS 브라우저 관찰 비활성 (HARNESS_UI_XSS_BROWSER_ENABLED=0)",
    );
  }
  return labels;
}

export function isContextMode(value: unknown): value is ContextMode {
  return typeof value === "string" && (CONTEXT_MODES as readonly string[]).includes(value);
}

/**
 * 작업의 컨텍스트 모드. 서버는 기본값(legacy)을 요약에서 생략하므로 키가 없으면 legacy 다.
 * 알 수 없는 값은 추측하지 않고 null 로 돌려준다(표시 쪽에서 원문을 보여 준다).
 */
export function contextModeOf(job: Pick<HarnessJobSummary, "budgets"> | undefined): ContextMode | null {
  const value = job?.budgets?.context_mode;
  if (value === undefined) return "legacy";
  return isContextMode(value) ? value : null;
}

/** 작업 상세에 표시할 컨텍스트 모드 문구. */
export function contextModeLabel(job: Pick<HarnessJobSummary, "budgets">): string {
  const mode = contextModeOf(job);
  return mode ? CONTEXT_MODE_LABELS[mode] : `알 수 없음 (${String(job.budgets?.context_mode)})`;
}

export function hasUndisplayedCoverage(job: { coverage_checks?: HarnessCoverageChecks | null } | undefined): boolean {
  const checks = job?.coverage_checks;
  return Boolean(checks) && Object.keys(checks as object).some((key) => key !== "bola");
}

/**
 * 저장 payload 의 범위 관련 필드. 편집은 자기가 표시하는 점검만 보낸다(체크: `{bola:{methods:["GET"]}}`,
 * 해제: `{bola:null}`). 다른 점검은 서버가 저장된 원본에서 유지한다. 편집은 연 시점의 revision 을
 * `expected_revision` 으로 항상 보낸다. 생성은 체크했을 때만 `coverage_checks` 를 보낸다.
 */
export function buildJobScopeFields(args: {
  isEdit: boolean;
  coverageBola: boolean;
  revision?: string | null;
}): { coverage_checks?: { bola: { methods: string[] } | null }; expected_revision?: string } {
  const fields: { coverage_checks?: { bola: { methods: string[] } | null }; expected_revision?: string } = {};
  if (args.coverageBola) fields.coverage_checks = { bola: { methods: ["GET"] } };
  else if (args.isEdit) fields.coverage_checks = { bola: null };
  if (args.isEdit && args.revision) fields.expected_revision = args.revision;
  return fields;
}

export interface HarnessJobSummary {
  job_id: string;
  name: string;
  schema_version: "experiment-1";
  /** As declared; may hold `group:<id>` selectors, kept verbatim by an untouched save. */
  worker_profiles?: string[];
  /** Leaf profile IDs a declaration with `group:<id>` selectors expands to (read-only). */
  worker_profiles_resolved?: string[];
  planner_guidance?: string[];
  objective: string;
  target: {
    base_url: string;
    allowed_hosts: string[];
  };
  /** Numeric limits, `stop_on_worker_failure`, and `context_mode` (omitted by the server when legacy). */
  budgets: Record<string, number | boolean | string>;
  loop: Record<string, number>;
  timeouts: Record<string, number | null>;
  has_criteria: boolean;
  criteria?: Record<string, unknown> | null;
  auto_criteria?: boolean;
  /**
   * 선언한 커버리지 점검. 응답 값은 경로 등이 가려진 표시용이다. 편집 저장 때 이 값을 되돌려 보내지
   * 않는다(`buildJobScopeFields`). `sqli` 는 이 화면에서 편집하지 않는다.
   */
  coverage_checks?: HarnessCoverageChecks | null;
  /** 점검 기준표 PDF 요약 (상대 경로·파일명·대상 유형). */
  checklist_pdf?: HarnessChecklistPdfSummary | null;
  /** 호스트 계약 점검 카탈로그 요약 (ID·SHA-256·항목 수). */
  contract_checks?: HarnessContractChecksSummary | null;
  /** 저장된 원본 파일 바이트의 SHA-256. 편집 저장 때 `expected_revision` 으로 보낸다. */
  revision?: string;
  output_subdir?: string | null;
  provider_id?: string | null;
  planner_provider_id?: string | null;
  worker_provider_id?: string | null;
  /** Opt-in Layer 3 judge provider id. null/absent: judge disabled (no fallback to other providers). */
  judge_provider_id?: string | null;
  provider: HarnessJobProviderSummary;
  planner_provider?: HarnessJobProviderSummary;
  worker_provider?: HarnessJobProviderSummary;
  /** source "disabled" with file_name null when no judge provider is configured. */
  judge_provider?: HarnessJobProviderSummary;
  /** 선언된 프로필별 제공자 id (profile_id -> provider_id). */
  worker_profile_provider_ids?: Record<string, string>;
  /** 해석된 프로필별 제공자 (외부 경로 포함). */
  worker_profile_providers?: Record<string, HarnessJobProviderSummary>;
  auth_header: { name: string; value_env: string } | null;
  /** 표시용 투영. 경로는 `[path]` 등으로 가려져 있어 편집 값으로 되돌려 보내지 않는다. */
  file_download: Record<string, unknown> | null;
  xss_browser?: {
    enabled: true;
    repeat_safe_get_confirmed: true;
    target_urls: string[];
    static_paths: string[];
    repeat_safe_query_paths: { path: string; parameter_names: string[] }[];
    external_static_origins: string[];
    local_signer_status?: boolean;
    scope_mode?: "exact" | "origin";
  } | null;
  private_tools: Record<string, unknown> | null;
  /** 실험 파일의 opt-in 검증 스위치. 읽기 전용 표시이며 편집 저장 때 보내지 않는다. */
  verification_options?: HarnessVerificationOptions | null;
  /** 호스트 검증기가 확인하지 않은 모델 판정의 수용 방식(admit/review_only). */
  llm_admission?: string;
  /** 실험 파일 전용 플래너·실행 옵션(읽기 전용). 구 서버는 생략한다. */
  run_options?: HarnessRunOptions;
  /** Coverage Unlock 선언 요약(읽기 전용). 구 서버는 생략한다. */
  coverage_unlock?: HarnessCoverageUnlock;
  /** 작업 서버 시작이 거부될 사유 코드(예: `write_policy_unsupported`). */
  start_refusals?: string[];
  /** 시작은 되지만 기능이 줄어드는 사유 코드(예: `sandbox_proxy_unavailable`). */
  start_notices?: string[];
  /** 저장본과 현재 제공자 카탈로그에서 서버가 계산한 편집 가능 여부. */
  edit_guards?: HarnessJobEditGuards;
}

export interface HarnessRouteIssue {
  field:
    | "provider_file"
    | "planner_provider_file"
    | "worker_provider_file"
    | "judge_provider_file"
    | "worker_profile_provider_files";
  profile_id?: string;
  reason: "external" | "missing" | "unavailable";
}

export interface HarnessJobEditGuards {
  /** 카탈로그 ID로 표현할 수 없는 모델 경로. 하나라도 있으면 화면에서 저장할 수 없다. */
  routes: HarnessRouteIssue[];
  /** `output.dir`이 `runs/experiments/<이름>` 형태가 아니다. */
  output_custom: boolean;
  /** `private_tools`가 기본 sqlmap 위치·필드로 재구성할 수 없는 선언이다. */
  private_tools_custom: boolean;
  /** 저장된 `checklist_pdf`가 누락·심볼릭 링크·범위 밖 경로인 경우. */
  checklist?: { reason: string };
}

const ROUTE_FIELD_LABEL: Record<HarnessRouteIssue["field"], string> = {
  provider_file: "공통 제공자 (provider_file)",
  planner_provider_file: "플래너 제공자 (planner_provider_file)",
  worker_provider_file: "워커 제공자 (worker_provider_file)",
  judge_provider_file: "Judge 제공자 (judge_provider_file)",
  worker_profile_provider_files: "프로필별 제공자",
};
const ROUTE_REASON_LABEL: Record<HarnessRouteIssue["reason"], string> = {
  external: "제공자 폴더 밖의 경로",
  missing: "파일 없음",
  unavailable: "제공자 목록에서 검증되지 않음",
};

/** 저장을 막는 모델 경로 문제를 사람이 읽는 줄로. 빈 배열이면 저장할 수 있다. */
export function routeIssueLines(job: Pick<HarnessJobSummary, "edit_guards"> | undefined): string[] {
  const routes = job?.edit_guards?.routes;
  if (!Array.isArray(routes)) return [];
  return routes.map((issue) => {
    const field = ROUTE_FIELD_LABEL[issue.field] ?? issue.field;
    const where = issue.profile_id ? `${field} · ${issue.profile_id}` : field;
    return `${where}: ${ROUTE_REASON_LABEL[issue.reason] ?? issue.reason}`;
  });
}

const MASKED_MARKER_RE = /\[(?:path|masked|redacted)\]/i;

/** 응답에서 복사한 가림 표시가 값에 들어 있는지 (서버도 같은 규칙으로 거부한다). */
export function containsMaskedMarker(value: unknown): boolean {
  if (typeof value === "string") return MASKED_MARKER_RE.test(value);
  if (Array.isArray(value)) return value.some(containsMaskedMarker);
  if (value && typeof value === "object") {
    return Object.entries(value).some(([key, item]) => containsMaskedMarker(key) || containsMaskedMarker(item));
  }
  return false;
}

export interface FileDownloadDraft {
  target_path: string;
  max_depth: number;
  expected_markers: string[];
}

/**
 * `file_download` 저장 필드. 생성은 켰을 때만 보낸다. 편집은 저장본이 있고 사용자가 명시적으로
 * 교체하지 않았으면 생략하고(서버가 원본 유지), 끄면 `null`(명시적 삭제)을 보낸다.
 */
export function buildFileDownloadField(args: {
  isEdit: boolean;
  hadStored: boolean;
  enabled: boolean;
  replace: boolean;
  draft: FileDownloadDraft;
}): { file_download?: FileDownloadDraft | null } {
  if (!args.enabled) return args.isEdit && args.hadStored ? { file_download: null } : {};
  if (args.isEdit && args.hadStored && !args.replace) return {};
  return { file_download: args.draft };
}

/** CLI `output.dir` 저장 필드. 사용자 지정 경로인 저장본은 편집에서 보내지 않는다(서버가 유지). */
export function buildOutputField(args: {
  isEdit: boolean;
  outputCustom: boolean;
  value: string;
}): { output_subdir?: string | null } {
  if (args.isEdit && args.outputCustom) return {};
  if (args.value) return { output_subdir: args.value };
  return args.isEdit ? { output_subdir: null } : {};
}

export interface SqlmapDraft {
  approval_url: string;
  methods: string[];
  max_requests: number;
  timeout_s: number;
  max_calls: number;
}

/** `private_tools` 저장 필드. 사용자 지정 선언은 편집에서 보내지 않는다. 끄면 편집은 `null`. */
export function buildPrivateToolsField(args: {
  isEdit: boolean;
  custom: boolean;
  enabled: boolean;
  draft: SqlmapDraft;
}): { private_tools?: { sqlmap_sqli_scan: SqlmapDraft } | null } {
  if (args.isEdit && args.custom) return {};
  if (args.enabled) return { private_tools: { sqlmap_sqli_scan: args.draft } };
  return args.isEdit ? { private_tools: null } : {};
}

export interface HarnessInvalidJob {
  job_id: string;
  error: string;
  field?: string | null;
  reason?: string;
}

/**
 * Provider catalog from the list response. `unavailable` means the catalog could not be read;
 * the editor then keeps every declared provider selection instead of rendering it as empty.
 */
export function parseProviderCatalog(
  ok: boolean,
  json: unknown,
): { providers: HarnessProviderSummary[]; unavailable: boolean } {
  const list = ok && json && typeof json === "object" ? (json as { providers?: unknown }).providers : undefined;
  if (!Array.isArray(list)) return { providers: [], unavailable: true };
  return { providers: list.filter(isHarnessProviderSummary), unavailable: false };
}

/** 목록 응답의 `invalid_jobs` (실행할 수 없는 설정 파일의 정제된 진단). */
export function parseInvalidJobs(value: unknown): HarnessInvalidJob[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is HarnessInvalidJob =>
    Boolean(item) && typeof item === "object" && isSafeId((item as HarnessInvalidJob).job_id) &&
    typeof (item as HarnessInvalidJob).error === "string");
}

export interface HarnessRunSnapshot {
  run_id: string;
  job_id: string;
  status: string;
  is_terminal: boolean;
  read_error?: boolean;
  stop_reason: string | null;
  objective_outcome: string | null;
  settlement_missing: boolean;
  objective: string;
  started_at: string | null;
  ended_at: string | null;
  last_event_seq: number;
  /** Cumulative seconds the run spent parked by a pause; the engine extends its deadline by it. */
  paused_seconds?: number;
  /**
   * Where the run comes from. Absent (`undefined`): started and managed by this UI server.
   * `"cli"`: a CLI run the server only reads. Any other present value is unknown and is treated
   * as not managed (fail-safe), so it gets the same read-only treatment. See `isManagedRun`.
   */
  source?: string;
}

type RunSource = Pick<HarnessRunSnapshot, "source">;

/** A run started from the CLI. Use only for CLI-specific labels; eligibility is `isManagedRun`. */
export function isCliRun(run?: RunSource | null): boolean {
  return run?.source === "cli";
}

/**
 * True only for a run this UI server manages (no `source`). Every mutating or run-scoped
 * interactive feature (lifecycle controls, XSS 발화, PDF analysis) is gated on this, so an
 * unknown source fails safe to read-only.
 */
export function isManagedRun(run?: RunSource | null): boolean {
  return run != null && run.source === undefined;
}

/**
 * Orders overlapping refreshes: `begin()` returns a check that stays true only while no later
 * refresh has begun, so a slow stale response cannot overwrite newer state.
 */
export function createRequestSequencer(): { begin: () => () => boolean } {
  let latest = 0;
  return {
    begin() {
      const seq = ++latest;
      return () => seq === latest;
    },
  };
}

export type RunControlAction = "pause" | "resume" | "cancel";

type RunLiveness = Pick<HarnessRunSnapshot, "status" | "is_terminal" | "read_error" | "source">;

/**
 * Which lifecycle controls (일시정지 / 재개 / 중지) a run offers right now.
 *
 * `available` is eligibility (a managed run that is still live), not "some action is enabled":
 * a `cancel_requested` run is available with every action off. The `can*` flags are all false
 * for a run this server does not manage. `paused` describes the run's status only (which of
 * 일시정지 / 재개 applies), so it stays true for a paused CLI run.
 */
export function runControls(run: RunLiveness | null | undefined) {
  const available = run != null && isManagedRun(run) && !run.is_terminal && !run.read_error;
  const status = run?.status;
  const paused = status === "paused" || status === "pause_requested";
  return {
    available,
    canPause: available && (status === "running" || status === "queued"),
    canResume: available && paused,
    canStop: available && status !== "cancel_requested",
    paused,
  };
}

/** A live run this server does not manage (CLI or unknown source): shown, never controlled. */
export function isReadOnlyLiveRun(run: RunLiveness | null | undefined): boolean {
  return run != null && !isManagedRun(run) && !run.is_terminal && !run.read_error;
}

/**
 * The run whose countdown and controls a job row shows: its first managed, live run. A CLI run
 * can carry a colliding job id (`cli-<exp>`) and must never be taken for the job's own run.
 */
export function activeRunForJob<T extends RunLiveness & Pick<HarnessRunSnapshot, "job_id">>(
  runs: readonly T[],
  jobId: string,
): T | undefined {
  return runs.find((run) => run.job_id === jobId && runControls(run).available);
}

export const RUN_CONTROL_ERRORS: Record<RunControlAction, string> = {
  pause: "일시정지 요청을 확인하지 못했습니다. 실행 상태를 다시 조회하세요.",
  resume: "재개 요청을 확인하지 못했습니다. 실행 상태를 다시 조회하세요.",
  cancel: "중지 요청을 확인하지 못했습니다. 실행 상태를 다시 조회하세요.",
};

/** Korean reason for the error codes the run control routes return (ui_jobs / server.mjs). */
// A Map, not an object literal: the code comes from the server, and an own-property lookup on a
// plain object would also hit inherited keys ("constructor", "toString", "__proto__").
const RUN_CONTROL_REASONS: ReadonlyMap<string, string> = new Map([
  ["invalid_run_state", "현재 실행 상태에서는 이 요청을 처리할 수 없습니다"],
  ["run_not_active", "실행이 이미 끝났거나 이 서버가 관리하는 실행이 아닙니다"],
  ["not_found", "실행을 찾을 수 없습니다"],
  ["run_not_found", "실행을 찾을 수 없습니다"],
  ["cli_run_read_only", "CLI 실행은 읽기 전용입니다"],
  ["upstream_unavailable", "하네스 작업 서버에 연결할 수 없습니다"],
]);

/**
 * Outcome of one run control request. `run` is the snapshot the server answered with (null when
 * the 2xx body was not a valid snapshot of this run), so the caller can show the new status
 * (예: `pause_requested` → 재개 버튼) before the next refresh.
 */
export type RunControlResult =
  | { ok: true; run: HarnessRunSnapshot | null }
  | { ok: false; message: string };

/**
 * The message shown when a run control request fails: the action's generic text, then the
 * server's reason (error code mapped to Korean, otherwise its message) and the HTTP status.
 */
export function runControlFailureMessage(action: RunControlAction, status: number, body: unknown): string {
  const error =
    body && typeof body === "object" && (body as { error?: unknown }).error &&
    typeof (body as { error: unknown }).error === "object"
      ? ((body as { error: Record<string, unknown> }).error)
      : null;
  const code = typeof error?.code === "string" ? error.code : "";
  const serverMessage = typeof error?.message === "string" ? error.message.slice(0, 200) : "";
  let reason = RUN_CONTROL_REASONS.get(code) ?? serverMessage;
  if (!reason && (status === 401 || status === 403)) reason = "권한이 없거나 인증이 만료되었습니다";
  if (status === 0) reason = "하네스 작업 서버에 연결할 수 없습니다";
  const detail = [reason, status > 0 ? `HTTP ${status}${code ? ` ${code}` : ""}` : ""].filter(Boolean).join(", ");
  return detail ? `${RUN_CONTROL_ERRORS[action]} (${detail})` : RUN_CONTROL_ERRORS[action];
}

/** POST /api/harness/runs/{runId}/{action}; ok only on a 2xx response. */
export async function postRunControl(runId: string, action: RunControlAction): Promise<RunControlResult> {
  let response: Response;
  try {
    response = await fetch(`/api/harness/runs/${encodeURIComponent(runId)}/${action}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "omit",
      body: "{}",
    });
  } catch {
    return { ok: false, message: runControlFailureMessage(action, 0, null) };
  }
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) return { ok: false, message: runControlFailureMessage(action, response.status, body) };
  const run = isHarnessRunSnapshot(body) && body.run_id === runId ? body : null;
  return { ok: true, run };
}

export function remainingRunSeconds(job: HarnessJobSummary, run: HarnessRunSnapshot | undefined, now: number): number | null {
  const limit = job.timeouts?.run_s;
  // While parked the clock is stopped; the time is credited back once the run resumes.
  if (!run || run.is_terminal || run.read_error || run.status === "cancel_requested" || run.status === "paused" ||
    typeof limit !== "number" || !Number.isFinite(limit) || limit <= 0 || !run.started_at) return null;
  const started = Date.parse(run.started_at);
  if (!Number.isFinite(started)) return null;
  // The engine extends its deadline by every completed pause, so the countdown adds it back.
  const paused =
    typeof run.paused_seconds === "number" && Number.isFinite(run.paused_seconds) && run.paused_seconds > 0
      ? run.paused_seconds
      : 0;
  return Math.max(0, Math.ceil(limit + paused - (now - started) / 1000));
}

export interface PermissionRecord {
  status: string;
  approved: boolean;
  round: number | null;
  denial_seq: number | null;
  request_index: number | null;
  reason_code: string | null;
  intent_ids: string[];
  original: Record<string, unknown> | null;
  candidate: Record<string, unknown> | null;
  comparison: Record<string, unknown> | null;
}

export interface RevisionEntry {
  run_id: string;
  revision: number;
  registered: boolean;
  created_at: string;
  note: string;
}

export type StartFlowState =
  | { phase: "idle" }
  | { phase: "submitting"; jobId: string; startRequestId: string }
  | { phase: "uncertain"; jobId: string; startRequestId: string; message: string }
  | { phase: "confirmed_not_created"; jobId: string; startRequestId: string; reason: string }
  | { phase: "started"; jobId: string; startRequestId: string; runId: string; replayed: boolean };

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const START_REQ_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{7,63}$/;

export function isSafeId(value: unknown): value is string {
  return typeof value === "string" && !value.includes("..") && SAFE_ID_RE.test(value);
}

export function isStartRequestId(value: unknown): value is string {
  return typeof value === "string" && !value.includes("..") && START_REQ_RE.test(value);
}

export function createStartRequestId(): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `req-${hex}`;
}

export function isHarnessProviderSummary(value: unknown): value is HarnessProviderSummary {
  if (!value || typeof value !== "object") return false;
  const item = value as Record<string, unknown>;
  return (
    isSafeId(item.provider_id) &&
    item.schema_version === "provider-1" &&
    typeof item.base_url === "string" &&
    typeof item.model === "string" &&
    typeof item.api_key_env === "string" &&
    hasValidProviderApiFields(item)
  );
}

function stringList(value: unknown): boolean {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}

function recordOf(value: unknown, valid: (entry: unknown) => boolean): boolean {
  const record = plainRecord(value);
  return !!record && Object.values(record).every(valid);
}

function jobProvider(value: unknown): boolean {
  const provider = plainRecord(value);
  return (
    !!provider &&
    typeof provider.source === "string" &&
    (provider.file_name === null || typeof provider.file_name === "string") &&
    (provider.exists === null || typeof provider.exists === "boolean")
  );
}

function validEditGuards(value: unknown): boolean {
  const guards = plainRecord(value);
  return (
    !!guards &&
    typeof guards.output_custom === "boolean" &&
    typeof guards.private_tools_custom === "boolean" &&
    Array.isArray(guards.routes) &&
    guards.routes.every((entry) => {
      const route = plainRecord(entry);
      return (
        !!route &&
        typeof route.field === "string" &&
        Object.hasOwn(ROUTE_FIELD_LABEL, route.field) &&
        typeof route.reason === "string" &&
        Object.hasOwn(ROUTE_REASON_LABEL, route.reason) &&
        (route.profile_id === undefined || typeof route.profile_id === "string")
      );
    })
  );
}

function validBrowser(value: unknown): boolean {
  const browser = plainRecord(value);
  return (
    !!browser &&
    browser.enabled === true &&
    browser.repeat_safe_get_confirmed === true &&
    stringList(browser.target_urls) &&
    stringList(browser.static_paths) &&
    stringList(browser.external_static_origins) &&
    Array.isArray(browser.repeat_safe_query_paths) &&
    browser.repeat_safe_query_paths.every((entry) => {
      const query = plainRecord(entry);
      return !!query && typeof query.path === "string" && stringList(query.parameter_names);
    })
  );
}

function validVerificationOptions(value: unknown): boolean {
  const options = plainRecord(value);
  if (!options) return false;
  const gate = plainRecord(options.frontier_coverage_gate);
  return (
    [options.bola_read_attestation, options.archive_coverage_report].every(
      (flag) => flag === undefined || typeof flag === "boolean",
    ) &&
    (options.frontier_coverage_gate == null ||
      (Number.isFinite(gate?.max_stagnant_rounds) && Number.isFinite(gate?.top_k)))
  );
}

function validRunOptions(value: unknown): boolean {
  const options = plainRecord(value);
  return (
    !!options &&
    typeof options.ledger_projection === "string" &&
    (options.ledger_fold_threshold_bytes === null || Number.isInteger(options.ledger_fold_threshold_bytes)) &&
    typeof options.planner_prompt_mode === "string" &&
    [options.core_compat, options.run_notes, options.pi_compaction].every((flag) => typeof flag === "boolean") &&
    Number.isInteger(options.requirements)
  );
}

function validChecklistPdf(value: unknown): boolean {
  const entry = plainRecord(value);
  return (
    !!entry &&
    typeof entry.file_name === "string" &&
    isChecklistTargetKind(entry.target_kind) &&
    (entry.path === undefined || typeof entry.path === "string") &&
    (entry.read_only === undefined || typeof entry.read_only === "boolean")
  );
}

function validContractChecks(value: unknown): boolean {
  const entry = plainRecord(value);
  return (
    !!entry &&
    typeof entry.catalog_id === "string" &&
    typeof entry.catalog_sha256 === "string" &&
    typeof entry.planner_claim === "string" &&
    Number.isInteger(entry.items) &&
    (entry.read_only === undefined || typeof entry.read_only === "boolean")
  );
}

function validCoverageUnlock(value: unknown): boolean {
  const unlock = plainRecord(value);
  if (!unlock) return false;
  const policy = plainRecord(unlock.write_policy);
  return (
    typeof unlock.passive_http_verify === "boolean" &&
    typeof unlock.auth_token_tamper_verify === "boolean" &&
    (unlock.write_policy === null ||
      (!!policy &&
        typeof policy.mode === "string" &&
        typeof policy.lab_confirmed === "boolean" &&
        [policy.allow_rules, policy.value_transfer_rules, policy.max_writes_total].every(Number.isInteger)))
  );
}

export function isHarnessJobSummary(value: unknown): value is HarnessJobSummary {
  const item = plainRecord(value);
  if (!item) return false;
  const target = plainRecord(item.target);
  const auth = plainRecord(item.auth_header);
  const coverage = plainRecord(item.coverage_checks);
  return (
    isSafeId(item.job_id) &&
    typeof item.name === "string" &&
    item.schema_version === "experiment-1" &&
    typeof item.objective === "string" &&
    typeof target?.base_url === "string" &&
    stringList(target.allowed_hosts) &&
    recordOf(item.budgets, (v) => Number.isFinite(v) || typeof v === "boolean" || typeof v === "string") &&
    recordOf(item.loop, Number.isFinite) &&
    recordOf(item.timeouts, (v) => v === null || Number.isFinite(v)) &&
    typeof item.has_criteria === "boolean" &&
    (item.criteria == null || !!plainRecord(item.criteria)) &&
    (item.auto_criteria === undefined || typeof item.auto_criteria === "boolean") &&
    (item.coverage_checks == null ||
      (!!coverage &&
        (coverage.bola === undefined || stringList(plainRecord(coverage.bola)?.methods)) &&
        (coverage.sqli === undefined || !!plainRecord(coverage.sqli)))) &&
    (item.auth_header === null || (typeof auth?.name === "string" && typeof auth.value_env === "string")) &&
    (item.file_download === null || !!plainRecord(item.file_download)) &&
    (item.private_tools === null || !!plainRecord(item.private_tools)) &&
    (item.edit_guards === undefined || validEditGuards(item.edit_guards)) &&
    (item.xss_browser == null || validBrowser(item.xss_browser)) &&
    (item.checklist_pdf == null || validChecklistPdf(item.checklist_pdf)) &&
    (item.contract_checks == null || validContractChecks(item.contract_checks)) &&
    (item.verification_options == null || validVerificationOptions(item.verification_options)) &&
    (item.run_options === undefined || validRunOptions(item.run_options)) &&
    (item.coverage_unlock === undefined || validCoverageUnlock(item.coverage_unlock)) &&
    [
      item.worker_profiles,
      item.worker_profiles_resolved,
      item.planner_guidance,
      item.start_refusals,
      item.start_notices,
    ].every(
      (v) => v === undefined || stringList(v),
    ) &&
    [item.revision, item.llm_admission].every((v) => v === undefined || typeof v === "string") &&
    [
      item.output_subdir,
      item.provider_id,
      item.planner_provider_id,
      item.worker_provider_id,
      item.judge_provider_id,
    ].every((v) => v == null || typeof v === "string") &&
    jobProvider(item.provider) &&
    [item.planner_provider, item.worker_provider, item.judge_provider].every(
      (v) => v === undefined || jobProvider(v),
    ) &&
    (item.worker_profile_providers === undefined || recordOf(item.worker_profile_providers, jobProvider)) &&
    (item.worker_profile_provider_ids === undefined ||
      recordOf(item.worker_profile_provider_ids, (v) => typeof v === "string"))
  );
}

const PROFILE_KEY_RE = /^[A-Za-z0-9_-]{1,64}$/;
/** `group:<id>` routes every selected leaf of a task-nature group (an explicit leaf key wins). */
export const GROUP_KEY_PREFIX = "group:";
const DECLARED_KEY_RE = /^(group:)?[A-Za-z0-9_-]{1,64}$/;

function plainRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function declaredProfileProviderIds(job: HarnessJobSummary): Map<string, string> {
  const out = new Map<string, string>();
  const raw = plainRecord(job.worker_profile_provider_ids);
  for (const [key, value] of Object.entries(raw ?? {})) {
    if (DECLARED_KEY_RE.test(key) && typeof value === "string" && value.trim()) out.set(key, value);
  }
  return out;
}

function resolvedProfileProviderIds(job: HarnessJobSummary): string[] {
  const raw = plainRecord(job.worker_profile_providers);
  return Object.entries(raw ?? {})
    .filter(([key, value]) => PROFILE_KEY_RE.test(key) && plainRecord(value) !== null)
    .map(([key]) => key);
}

export interface ProfileOverrideRow {
  profileId: string;
  /** 현재 선언된 provider id ("" = 기본 워커 제공자 사용). */
  current: string;
  /** 프로필 목록에 없는 오버라이드 (해제 필요). */
  deleted: boolean;
  /** 외부 경로로만 지정된 오버라이드 — 저장하면 제거됨. */
  external: boolean;
  /** 프로필 목록을 불러오지 못해 삭제 여부를 알 수 없음. */
  profileListUnavailable: boolean;
  /** providers 목록에 없는 현재 값을 유지하기 위한 합성 옵션. */
  missingOption: { value: string; label: string } | null;
  /** `group:<id>` 행: 그룹에 속한 선택된 모든 프로필의 기본 제공자. */
  isGroup: boolean;
  /** 자기 선언 없이 그룹 기본값(`group:<id>`)을 따르는 프로필 행의 그룹 id. */
  viaGroup: string | null;
}

export function profileOverrideRows(
  job: Pick<HarnessJobSummary, "worker_profile_provider_ids" | "worker_profile_providers"> | undefined,
  workerProfiles: (Pick<WorkerProfile, "id"> & { group?: string | null })[] | null,
  providers: Pick<HarnessProviderSummary, "provider_id">[],
  /** Loaded `profiles/groups` catalog; a listed group with no member leaves is still known. */
  workerGroups: readonly Pick<WorkerGroup, "id">[] | null = null,
): ProfileOverrideRow[] {
  const declared = job ? declaredProfileProviderIds(job as HarnessJobSummary) : new Map<string, string>();
  const groupOf = new Map((workerProfiles ?? []).map((p) => [p.id, p.group ?? null] as const));
  const declaresGroup = [...declared.keys()].some((key) => key.startsWith(GROUP_KEY_PREFIX));
  const viaGroupOf = (id: string): string | null => {
    const group = groupOf.get(id);
    return group && declared.has(GROUP_KEY_PREFIX + group) ? group : null;
  };
  // A leaf resolved through its group's default is not an external route. Without a profile
  // list the leaf's group is unknown, so a declared group key suppresses the flag.
  const external = new Set(
    job
      ? resolvedProfileProviderIds(job as HarnessJobSummary).filter(
          (id) =>
            !declared.has(id) && viaGroupOf(id) === null && !(workerProfiles === null && declaresGroup),
        )
      : [],
  );
  const known = workerProfiles === null ? null : new Set(workerProfiles.map((p) => p.id));
  // Known groups: those the catalog lists (even with no member leaves) and those leaves name.
  const knownGroups = new Set([
    ...(workerGroups ?? []).map((g) => GROUP_KEY_PREFIX + g.id),
    ...(workerProfiles ?? []).flatMap((p) => (p.group ? [GROUP_KEY_PREFIX + p.group] : [])),
  ]);
  const ids = new Set<string>([...(known ?? []), ...knownGroups, ...declared.keys(), ...external]);
  const providerIds = new Set(providers.map((p) => p.provider_id));
  const isGroupKey = (id: string) => id.startsWith(GROUP_KEY_PREFIX);
  // Group defaults first, then leaves (each sorted).
  const ordered = [...[...ids].filter(isGroupKey).sort(), ...[...ids].filter((id) => !isGroupKey(id)).sort()];
  return ordered.map((profileId) => {
    const current = declared.get(profileId) ?? "";
    const isGroup = isGroupKey(profileId);
    return {
      profileId,
      current,
      deleted: known !== null && (isGroup ? !knownGroups.has(profileId) : !known.has(profileId)),
      external: external.has(profileId),
      profileListUnavailable: known === null,
      missingOption:
        current && !providerIds.has(current) ? { value: current, label: `${current} (목록에 없음)` } : null,
      isGroup,
      viaGroup: isGroup || current ? null : viaGroupOf(profileId),
    };
  });
}

/** 빈 값은 제거를 의미한다. 항목이 없으면 undefined (payload에서 생략). */
export function buildWorkerProfileProviderIds(
  entries: Iterable<readonly [string, string]>,
): Record<string, string> | undefined {
  const pairs: [string, string][] = [];
  for (const [key, value] of entries) {
    const trimmed = value.trim();
    if (trimmed) pairs.push([key, trimmed]);
  }
  // fromEntries defines own properties, so a "__proto__" key cannot touch the prototype.
  return pairs.length ? Object.fromEntries(pairs) : undefined;
}

export function isHarnessRunSnapshot(value: unknown): value is HarnessRunSnapshot {
  if (!value || typeof value !== "object") return false;
  const run = value as Record<string, unknown>;
  return (
    isSafeId(run.run_id) &&
    typeof run.job_id === "string" &&
    typeof run.status === "string" &&
    typeof run.is_terminal === "boolean" &&
    typeof run.settlement_missing === "boolean" &&
    // null or a non-string source is malformed; it must not pass as "absent" (managed).
    (run.source === undefined || typeof run.source === "string")
  );
}

export function canSubmitNewStart(state: StartFlowState): boolean {
  return state.phase !== "submitting" && state.phase !== "uncertain";
}

export function beginStart(state: StartFlowState, jobId: string, startRequestId: string): StartFlowState {
  if (!canSubmitNewStart(state)) return state;
  if (!isSafeId(jobId) || !isStartRequestId(startRequestId)) return state;
  return { phase: "submitting", jobId, startRequestId };
}

export function onStartTransportError(state: StartFlowState): StartFlowState {
  if (state.phase !== "submitting") return state;
  return {
    phase: "uncertain",
    jobId: state.jobId,
    startRequestId: state.startRequestId,
    message: "시작 여부 확인 불가 — 자동 재시도하지 않습니다. 기존 요청 상태로 확인하세요.",
  };
}

export function onStartHttpResponse(
  state: StartFlowState,
  status: number,
  body: Record<string, unknown> | null,
): StartFlowState {
  if (state.phase !== "submitting") return state;
  if ((status === 200 || status === 201) && body && isSafeId(body.run_id)) {
    return {
      phase: "started",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      runId: body.run_id,
      replayed: status === 200 || body.idempotent_replay === true,
    };
  }
  const err = body?.error as Record<string, unknown> | undefined;
  const pdf = pdfStartFailure(err?.code);
  const isPdfError = typeof err?.code === "string" && err.code.startsWith("pdf_");
  if (isPdfError ? status === pdf?.[0] : [400, 403, 404, 413, 415].includes(status)) {
    const reason = pdf?.[1] ??
      (typeof err?.message === "string" ? err.message : `시작이 거부되었습니다 (${status}).`);
    return {
      phase: "confirmed_not_created",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      reason,
    };
  }
  return {
    phase: "uncertain",
    jobId: state.jobId,
    startRequestId: state.startRequestId,
    message: "시작 여부 확인 불가 — 자동 재시도하지 않습니다. 기존 요청 상태로 확인하세요.",
  };
}

export function onLookupResponse(
  state: StartFlowState,
  status: number,
  body: Record<string, unknown> | null,
): StartFlowState {
  if (state.phase !== "uncertain") return state;
  if (status === 200 && body?.status === "pending") {
    return {
      ...state,
      message: "시작 요청이 처리 중입니다. 완료될 때까지 새 실행을 시작하지 마세요.",
    };
  }
  if (status === 200 && body?.status === "created" && isSafeId(body.run_id)) {
    return {
      phase: "started",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      runId: body.run_id,
      replayed: true,
    };
  }
  if (status === 200 && body?.status === "denied") {
    return {
      phase: "confirmed_not_created",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      reason:
        typeof body.reason_code === "string"
          ? `시작 요청이 거부되어 실행이 생성되지 않았습니다 (${body.reason_code}).`
          : "시작 요청이 거부되어 실행이 생성되지 않았습니다.",
    };
  }
  if (status === 200 && body?.status === "failed_before_start") {
    return {
      phase: "confirmed_not_created",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      reason: pdfStartFailure(body.reason_code)?.[1] ?? (
        typeof body.reason_code === "string"
          ? `실행 시작 전 오류가 발생해 실행이 생성되지 않았습니다 (${body.reason_code}).`
          : "실행 시작 전 오류가 발생해 실행이 생성되지 않았습니다."),
    };
  }
  const err = body?.error as Record<string, unknown> | undefined;
  if (status === 404 && err?.code === "start_request_not_found") {
    return {
      phase: "confirmed_not_created",
      jobId: state.jobId,
      startRequestId: state.startRequestId,
      reason: "해당 시작 요청으로 생성된 실행이 없습니다. 이제 별도의 새 실행을 시작할 수 있습니다.",
    };
  }
  // Lookup failure (e.g. 500/502/503 or transport failure) is NEVER proof of non-creation.
  return state;
}

function pdfStartFailure(code: unknown): readonly [number, string] | undefined {
  switch (code) {
    case "pdf_unreadable": return [400, "PDF 구조를 읽을 수 없습니다."];
    case "pdf_encrypted": return [400, "암호화되지 않은 PDF를 선택해 주세요."];
    case "pdf_limit_exceeded": return [400, "PDF가 지원 한도를 초과했습니다."];
    case "pdf_parser_unavailable": return [503, "PDF 판독기를 사용할 수 없습니다."];
    case "pdf_parser_busy": return [503, "PDF 판독기가 사용 중입니다. 잠시 후 새 실행을 시작해 주세요."];
    case "pdf_parser_timeout": return [503, "PDF 판독 시간이 초과되었습니다. 잠시 후 새 실행을 시작해 주세요."];
  }
}

export function resetForExplicitNewRun(state: StartFlowState): StartFlowState {
  if (state.phase === "submitting" || state.phase === "uncertain") {
    return state;
  }
  return { phase: "idle" };
}

export function classifyRunOutcome(run: HarnessRunSnapshot): { code: string; label: string } | null {
  if (run.read_error || run.status === "read_error") return null;
  if (!run.is_terminal) return null;
  if (run.status === "completed" && (run.settlement_missing || !run.objective_outcome)) {
    return { code: "incomplete", label: "목표 미달 (정산 없음)" };
  }
  switch (run.objective_outcome) {
    case "achieved":
      return { code: "achieved", label: "목표 달성" };
    case "incomplete":
      return { code: "incomplete", label: "목표 미달" };
    case "failed":
      return { code: "failed", label: "실패" };
    case "cancelled":
      return { code: "cancelled", label: "취소됨" };
    case "interrupted":
      // A CLI run whose process ended before it settled: no verdict exists, so none is implied.
      return { code: "interrupted", label: "중단됨" };
    default:
      return { code: "incomplete", label: "목표 미달" };
  }
}

export function formatPermissionStatus(record: Pick<PermissionRecord, "status">): {
  label: string;
  approved: boolean;
} {
  switch (record.status) {
    case "approved":
      return { label: "재신청 승인됨", approved: true };
    case "submitted":
      return { label: "범위 축소 재신청 제출됨 (미승인)", approved: false };
    case "original_denial":
      return { label: "권한 거부됨", approved: false };
    case "denied":
    case "gate_denied":
    case "reviewer_declined":
      return { label: "재신청 거부됨", approved: false };
    case "discarded":
    case "invalid_revision":
    case "revision_failed":
      return { label: "재신청 미반영", approved: false };
    default:
      return { label: "권한 확인 필요", approved: false };
  }
}

export type PublicationView =
  | { state: "unpublished"; label: string }
  | { state: "read_error"; label: string }
  | {
      state: "published";
      revision: number;
      settlement: Record<string, unknown>;
      outcomeLabel: string;
      markdown: string;
      /** The revision's published JSON, read with the Markdown (unified report view). */
      report: Record<string, unknown>;
    };

export function classifyPublication(
  revisionsResponse: {
    status: number;
    data?: { run_id?: string; published?: boolean; latest_only?: boolean; revisions?: unknown[] } | null;
  },
  reportJsonResponse: { status: number; data?: Record<string, unknown> | null } | null,
  reportMdResponse: { status: number; text?: string | null } | null,
  expectedRunId: string,
  expectedRevision: number | null,
): PublicationView {
  if (revisionsResponse.status !== 200) {
    return { state: "read_error", label: "조회 오류" };
  }
  const revData = revisionsResponse.data;
  if (
    !revData ||
    !Array.isArray(revData.revisions) ||
    (revData.run_id !== undefined && revData.run_id !== expectedRunId) ||
    (revData.published !== undefined && revData.published !== Boolean(revData.revisions.length)) ||
    (revData.latest_only === true && revData.revisions.length > 1)
  ) {
    return { state: "read_error", label: "조회 오류" };
  }
  if (revData.revisions.length === 0) {
    return { state: "unpublished", label: "아직 게시되지 않음" };
  }
  if (
    expectedRevision === null ||
    !Number.isSafeInteger(expectedRevision) ||
    expectedRevision < 0 ||
    !revData.revisions.some((value) => {
      const entry = plainRecord(value);
      return (
        entry?.revision === expectedRevision &&
        (entry.registered === undefined || entry.registered === true) &&
        (entry.run_id === undefined || entry.run_id === expectedRunId)
      );
    }) ||
    !reportJsonResponse ||
    !reportMdResponse
  ) {
    return { state: "read_error", label: "조회 오류" };
  }
  if (reportJsonResponse.status !== 200 || reportMdResponse.status !== 200) {
    return { state: "read_error", label: "조회 오류" };
  }
  const report = reportJsonResponse.data;
  const markdown = reportMdResponse.text;
  if (!report || typeof markdown !== "string" || !markdown.trim()) {
    return { state: "read_error", label: "조회 오류" };
  }
  if (report.run_id !== expectedRunId) {
    return { state: "read_error", label: "조회 오류" };
  }
  const revInReport = Object.hasOwn(report, "revision") ? report.revision : 0;
  if (revInReport !== expectedRevision) {
    return { state: "read_error", label: "조회 오류" };
  }
  const settlement = plainRecord(report.settlement);
  const outcomeLabels: Record<string, string> = {
    achieved: "목표 달성",
    incomplete: "목표 미달",
    failed: "실패",
    cancelled: "취소됨",
  };
  if (
    !settlement ||
    settlement.run !== expectedRunId ||
    typeof settlement.id !== "string" ||
    !settlement.id.trim() ||
    typeof settlement.objective_outcome !== "string" ||
    !Object.hasOwn(outcomeLabels, settlement.objective_outcome)
  ) {
    return { state: "read_error", label: "조회 오류" };
  }
  return {
    state: "published",
    revision: expectedRevision,
    settlement,
    outcomeLabel: outcomeLabels[settlement.objective_outcome],
    markdown,
    report,
  };
}
