/**
 * Provider editor form: the summary shape the harness returns and the save payload the editor
 * sends back. Pure and import-free so Node can run the unit tests on this file directly
 * (`node --experimental-strip-types --test src/lib/provider-form.test.mjs`).
 *
 * The save payload follows the server's omit-means-keep contract (`write_provider` in
 * `src/base_harness/ui_jobs.py`): a preserved field the payload omits keeps its stored value,
 * and an explicit null clears it.
 */

/**
 * One provider as `_provider_summary` in `src/base_harness/ui_jobs.py` returns it. Fields
 * after `env_configured` are optional: a server that predates one omits the key, and the editor
 * then leaves the stored value alone.
 */
export interface HarnessProviderSummary {
  provider_id: string;
  schema_version: "provider-1";
  base_url: string;
  model: string;
  api_key_env: string;
  env_configured: boolean;
  /** Added by the job server when a key was entered in the UI; not part of the stored file. */
  runtime_key_configured?: boolean;
  timeout_s?: number | null;
  temperature?: number | null;
  max_output_tokens?: number | null;
  context_window_tokens?: number | null;
  context_output_reserve_tokens?: number | null;
  prompt_cache_key?: string | null;
  supports_tool_choice_none?: boolean;
  /** Request format; absent or null means "openai_responses". */
  api_format?: "openai_responses" | "anthropic" | null;
  /** anthropic-version header; set only with api_format "anthropic" (null: 2023-06-01). */
  anthropic_version?: string | null;
  /** Prompt cache TTL; set only with api_format "anthropic" (null: 5m). */
  prompt_cache_ttl?: "5m" | "1h" | null;
  /** `reasoning.effort` only, sanitized; the stored `reasoning` object is never returned. */
  reasoning_effort?: string | null;
  max_retries?: number | null;
  retry_backoff_base_s?: number | null;
  retry_backoff_max_s?: number | null;
}

/** `reasoning.effort` levels the harness clients accept ("minimal" maps to "low" on Anthropic). */
export const REASONING_EFFORTS = ["none", "minimal", "low", "medium", "high", "xhigh", "max"] as const;

/** Context budget fields: omitted when untouched, null to clear, exact positive integer otherwise. */
export const PROVIDER_CONTEXT_TOKEN_FIELDS = ["context_window_tokens", "context_output_reserve_tokens"] as const;
export type ProviderContextTokenField = (typeof PROVIDER_CONTEXT_TOKEN_FIELDS)[number];

/** The editor's inputs as the form holds them: raw strings, not yet trimmed. */
export interface ProviderFormValues {
  provider_id: string;
  base_url: string;
  model: string;
  api_key_env: string;
  timeout_s: string;
  temperature: string;
  max_output_tokens: string;
  max_retries: string;
  context_window_tokens: string;
  context_output_reserve_tokens: string;
  reasoning_effort: string;
}

const PROVIDER_FORM_FIELDS = [
  "provider_id",
  "base_url",
  "model",
  "api_key_env",
  "timeout_s",
  "temperature",
  "max_output_tokens",
  "max_retries",
  "context_window_tokens",
  "context_output_reserve_tokens",
  "reasoning_effort",
] as const satisfies readonly (keyof ProviderFormValues)[];

/** API-format fields of the save body, as `buildProviderApiFormatFields` in harness-jobs builds them. */
export interface ProviderApiFormatFields {
  api_format: "openai_responses" | "anthropic";
  anthropic_version: string | null;
  prompt_cache_ttl: "5m" | "1h" | null;
}

/** Body of `POST /api/harness/providers` (create) and `PUT /api/harness/providers/<id>` (edit). */
export interface ProviderSavePayload extends Partial<ProviderApiFormatFields> {
  schema_version: "provider-1";
  base_url: string;
  model: string;
  api_key_env: string;
  /** Create only; an edit names the provider in the URL. */
  provider_id?: string;
  timeout_s?: number;
  temperature?: number;
  max_output_tokens?: number;
  max_retries?: number;
  /** Absent: keep the stored value. null: clear it. */
  context_window_tokens?: number | null;
  /** Absent: keep the stored value. null: clear it. */
  context_output_reserve_tokens?: number | null;
  /** Absent: keep the stored object verbatim. null: clear it. */
  reasoning?: { effort: string } | null;
}

export type ProviderSaveResult = { ok: true; payload: ProviderSavePayload } | { ok: false; error: string };

/** Reads the editor's fields from a `FormData` (or anything with the same `get`); a missing field is "". */
export function readProviderFormValues(source: { get(name: string): unknown }): ProviderFormValues {
  const values = {} as ProviderFormValues;
  for (const name of PROVIDER_FORM_FIELDS) values[name] = String(source.get(name) ?? "");
  return values;
}

/**
 * The integer `raw` spells, when it is ASCII digits only and within 1..Number.MAX_SAFE_INTEGER;
 * otherwise null. The range is checked on the digits themselves: Number() would round
 * 9007199254740993 to ...992 and accept a value the operator never entered.
 */
export function parsePositiveSafeInt(raw: string): number | null {
  if (!/^[0-9]+$/.test(raw)) return null;
  const value = BigInt(raw);
  if (value < BigInt(1) || value > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return Number(raw);
}

function optionalNumber(raw: string): number | null {
  const text = raw.trim();
  return text === "" ? null : Number(text);
}

/**
 * Builds the save body from the form, or the validation message to show instead.
 *
 * `provider` is the summary the form was opened with (an edit), or null/undefined for a new
 * provider. `apiFormatFields` supplies the API-format fields and may throw an Error whose
 * message is shown; it runs last, so its message appears only when the other fields are valid.
 */
export function buildProviderSavePayload(input: {
  provider?: HarnessProviderSummary | null;
  values: ProviderFormValues;
  apiFormatFields: () => ProviderApiFormatFields;
}): ProviderSaveResult {
  const { values } = input;
  const provider = input.provider ?? null;
  const isEdit = provider !== null;
  const payload: ProviderSavePayload = {
    schema_version: "provider-1",
    base_url: values.base_url.trim(),
    model: values.model.trim(),
    api_key_env: values.api_key_env.trim(),
  };
  if (!isEdit) payload.provider_id = values.provider_id.trim();
  const timeoutS = optionalNumber(values.timeout_s);
  if (timeoutS !== null) payload.timeout_s = timeoutS;
  const temperature = optionalNumber(values.temperature);
  if (temperature !== null) payload.temperature = temperature;
  const maxOutputTokens = optionalNumber(values.max_output_tokens);
  if (maxOutputTokens !== null) {
    if (!Number.isInteger(maxOutputTokens) || maxOutputTokens < 0) {
      return { ok: false, error: "출력 한도는 0 이상의 정수로 입력하세요." };
    }
    // 0 means "no output cap": the field is left out, the same as a blank input.
    if (maxOutputTokens > 0) payload.max_output_tokens = maxOutputTokens;
  }
  const maxRetries = optionalNumber(values.max_retries);
  if (maxRetries !== null) payload.max_retries = maxRetries;
  // Context budget: a field the user did not change is omitted, so the server keeps the stored
  // value verbatim (the summary's number may already be rounded above the JS safe-integer
  // range). A changed number is saved; a changed blank is sent as null (clear), which can only
  // happen when the summary showed a stored value.
  for (const key of PROVIDER_CONTEXT_TOKEN_FIELDS) {
    if (values[key] === String(provider?.[key] ?? "")) continue;
    const raw = values[key].trim();
    if (raw === "") {
      if (provider?.[key] != null) payload[key] = null;
      continue;
    }
    const tokens = parsePositiveSafeInt(raw);
    if (tokens === null) {
      return {
        ok: false,
        error: `${key}은(는) 1 이상 ${Number.MAX_SAFE_INTEGER} 이하의 정수(숫자만)로 입력하세요.`,
      };
    }
    payload[key] = tokens;
  }
  // Reasoning: the summary carries only a sanitized effort string, never the stored object, so
  // an untouched select sends nothing and the server keeps the stored value verbatim. A changed
  // select sends the new effort, or null to clear a stored one.
  if (values.reasoning_effort !== (provider?.reasoning_effort ?? "")) {
    const effort = values.reasoning_effort.trim();
    if (effort) payload.reasoning = { effort };
    else if (isEdit) payload.reasoning = null;
  }
  try {
    Object.assign(payload, input.apiFormatFields());
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "API 형식 설정을 확인하세요." };
  }
  return { ok: true, payload };
}
