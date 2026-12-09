import { buildProviderApiFormatFields } from "./harness-jobs.ts";
import {
  buildProviderSavePayload,
  PROVIDER_CONTEXT_TOKEN_FIELDS,
  parsePositiveSafeInt,
  REASONING_EFFORTS,
  readProviderFormValues,
} from "./provider-form.ts";
import assert from "node:assert/strict";
import test from "node:test";

const OPENAI_FIELDS = { api_format: "openai_responses", anthropic_version: null, prompt_cache_ttl: null };
const MAX_SAFE = "9007199254740991";
const tokenError = (key) => `${key}은(는) 1 이상 9007199254740991 이하의 정수(숫자만)로 입력하세요.`;

/** A stored provider as `_provider_summary` (src/base_harness/ui_jobs.py) returns it. */
const stored = (overrides = {}) => ({
  provider_id: "basalt",
  schema_version: "provider-1",
  base_url: "https://api.example.com/v1",
  model: "gpt-4.1",
  api_key_env: "LLM_API_KEY",
  env_configured: true,
  timeout_s: null,
  temperature: null,
  max_output_tokens: null,
  context_window_tokens: null,
  context_output_reserve_tokens: null,
  prompt_cache_key: null,
  supports_tool_choice_none: false,
  api_format: "openai_responses",
  anthropic_version: null,
  prompt_cache_ttl: null,
  reasoning_effort: null,
  max_retries: null,
  retry_backoff_base_s: null,
  retry_backoff_max_s: null,
  ...overrides,
});

/** The form as the editor renders it for `provider` (its defaultValues), before any edit. */
const untouched = (provider) => ({
  provider_id: "",
  base_url: provider?.base_url ?? "",
  model: provider?.model ?? "",
  api_key_env: provider?.api_key_env ?? "LLM_API_KEY",
  timeout_s: String(provider?.timeout_s ?? ""),
  temperature: String(provider?.temperature ?? ""),
  max_output_tokens: String(provider?.max_output_tokens ?? ""),
  max_retries: String(provider?.max_retries ?? ""),
  context_window_tokens: String(provider?.context_window_tokens ?? ""),
  context_output_reserve_tokens: String(provider?.context_output_reserve_tokens ?? ""),
  reasoning_effort: provider?.reasoning_effort ?? "",
});

const build = (provider, edits = {}, apiFormatFields = () => OPENAI_FIELDS) =>
  buildProviderSavePayload({ provider, values: { ...untouched(provider), ...edits }, apiFormatFields });

const payloadOf = (result) => {
  assert.equal(result.ok, true, result.ok ? undefined : result.error);
  return result.payload;
};

test("parsePositiveSafeInt accepts only ASCII digits spelling 1..Number.MAX_SAFE_INTEGER", () => {
  assert.equal(parsePositiveSafeInt("1"), 1);
  assert.equal(parsePositiveSafeInt("1000000"), 1_000_000);
  assert.equal(parsePositiveSafeInt(MAX_SAFE), Number.MAX_SAFE_INTEGER);
  assert.equal(parsePositiveSafeInt("0007"), 7);
  for (const raw of [
    "",
    "0",
    "000",
    "-1",
    "+1",
    "1.5",
    "1e6",
    "0x10",
    "1_000",
    "1,000",
    " 1",
    "1 ",
    "abc",
    "１２", // full-width digits
    "9007199254740992",
    // Number() rounds this to ...992; the digits typed must decide, not the rounded float.
    "9007199254740993",
    "9".repeat(400),
  ]) {
    assert.equal(parsePositiveSafeInt(raw), null, JSON.stringify(raw));
  }
});

test("readProviderFormValues reads every editor field as a string and a missing field as empty", () => {
  const fd = new FormData();
  fd.set("base_url", " https://api.example.com/v1 ");
  fd.set("context_window_tokens", "200000");
  fd.set("unrelated", "ignored");
  assert.deepEqual(readProviderFormValues(fd), {
    provider_id: "",
    base_url: " https://api.example.com/v1 ",
    model: "",
    api_key_env: "",
    timeout_s: "",
    temperature: "",
    max_output_tokens: "",
    max_retries: "",
    context_window_tokens: "200000",
    context_output_reserve_tokens: "",
    reasoning_effort: "",
  });
});

test("create: a minimal form sends the required fields, the id and the API format only", () => {
  const result = build(undefined, {
    provider_id: " basalt ",
    base_url: " https://api.example.com/v1 ",
    model: " gpt-4.1 ",
    api_key_env: " LLM_API_KEY ",
  });
  assert.deepEqual(payloadOf(result), {
    schema_version: "provider-1",
    base_url: "https://api.example.com/v1",
    model: "gpt-4.1",
    api_key_env: "LLM_API_KEY",
    provider_id: "basalt",
    ...OPENAI_FIELDS,
  });
});

test("create: every filled field is sent, and blank optional fields never become null", () => {
  const filled = payloadOf(
    build(null, {
      provider_id: "basalt",
      base_url: "https://api.example.com/v1",
      model: "gpt-4.1",
      timeout_s: "30.5",
      temperature: "0",
      max_output_tokens: "4096",
      max_retries: "0",
      context_window_tokens: "1000000",
      context_output_reserve_tokens: "32768",
      reasoning_effort: "high",
    }),
  );
  assert.deepEqual(filled, {
    schema_version: "provider-1",
    base_url: "https://api.example.com/v1",
    model: "gpt-4.1",
    api_key_env: "LLM_API_KEY",
    provider_id: "basalt",
    timeout_s: 30.5,
    temperature: 0,
    max_output_tokens: 4096,
    max_retries: 0,
    context_window_tokens: 1_000_000,
    context_output_reserve_tokens: 32768,
    reasoning: { effort: "high" },
    ...OPENAI_FIELDS,
  });

  // A new provider has nothing stored to clear: blank (even whitespace) must not send null.
  const blank = payloadOf(
    build(null, {
      provider_id: "basalt",
      context_window_tokens: " ",
      context_output_reserve_tokens: "",
      reasoning_effort: " ",
    }),
  );
  for (const key of [...PROVIDER_CONTEXT_TOKEN_FIELDS, "reasoning"]) assert.equal(key in blank, false, key);
});

test("edit: an untouched form omits provider_id and every keep-when-omitted field", () => {
  const provider = stored({
    timeout_s: 60,
    temperature: 0.2,
    max_output_tokens: 8192,
    max_retries: 3,
    context_window_tokens: 1_000_000,
    context_output_reserve_tokens: 32768,
    reasoning_effort: "high",
    retry_backoff_base_s: 1.5,
    retry_backoff_max_s: 30,
    prompt_cache_key: "cache-key",
    supports_tool_choice_none: true,
  });
  const payload = payloadOf(build(provider));
  assert.deepEqual(payload, {
    schema_version: "provider-1",
    base_url: "https://api.example.com/v1",
    model: "gpt-4.1",
    api_key_env: "LLM_API_KEY",
    timeout_s: 60,
    temperature: 0.2,
    max_output_tokens: 8192,
    max_retries: 3,
    ...OPENAI_FIELDS,
  });
  // Absence is the contract (the server keeps an omitted key); undefined-valued keys would
  // also vanish from JSON, so check the wire form as well.
  const wire = JSON.parse(JSON.stringify(payload));
  for (const key of [
    "provider_id",
    "reasoning",
    "context_window_tokens",
    "context_output_reserve_tokens",
    "retry_backoff_base_s",
    "retry_backoff_max_s",
    "prompt_cache_key",
    "supports_tool_choice_none",
  ]) {
    assert.equal(key in payload, false, key);
    assert.equal(key in wire, false, key);
  }
});

test("edit: a typed provider_id is ignored; the URL names the provider", () => {
  assert.equal("provider_id" in payloadOf(build(stored(), { provider_id: "other" })), false);
});

test("edit reasoning: untouched is omitted, a new effort is sent, clearing a stored effort sends null", () => {
  const withEffort = stored({ reasoning_effort: "high" });
  assert.equal("reasoning" in payloadOf(build(withEffort)), false);
  assert.deepEqual(payloadOf(build(withEffort, { reasoning_effort: "low" })).reasoning, { effort: "low" });

  const cleared = payloadOf(build(withEffort, { reasoning_effort: "" }));
  assert.equal("reasoning" in cleared, true);
  assert.equal(cleared.reasoning, null);
  assert.equal(JSON.parse(JSON.stringify(cleared)).reasoning, null);

  // Nothing stored: "지정 안 함" left as is stays omitted, and picking a level sends it.
  for (const provider of [stored(), stored({ reasoning_effort: undefined })]) {
    assert.equal("reasoning" in payloadOf(build(provider)), false);
    assert.deepEqual(payloadOf(build(provider, { reasoning_effort: "xhigh" })).reasoning, { effort: "xhigh" });
  }
});

test("edit reasoning: a stored level outside the list survives untouched and every listed level can be chosen", () => {
  const custom = stored({ reasoning_effort: "experimental" });
  assert.equal("reasoning" in payloadOf(build(custom)), false);
  assert.deepEqual(REASONING_EFFORTS, ["none", "minimal", "low", "medium", "high", "xhigh", "max"]);
  for (const effort of REASONING_EFFORTS) {
    assert.deepEqual(payloadOf(build(custom, { reasoning_effort: effort })).reasoning, { effort });
  }
});

for (const key of ["context_window_tokens", "context_output_reserve_tokens"]) {
  const other = PROVIDER_CONTEXT_TOKEN_FIELDS.find((name) => name !== key);

  test(`edit ${key}: untouched is omitted, a new value is sent, clearing a stored value sends null`, () => {
    const provider = stored({ [key]: 200_000, [other]: 4096 });
    assert.equal(key in payloadOf(build(provider)), false);

    const changed = payloadOf(build(provider, { [key]: "400000" }));
    assert.equal(changed[key], 400_000);
    assert.equal(other in changed, false, "the untouched sibling stays omitted");

    const cleared = payloadOf(build(provider, { [key]: "" }));
    assert.equal(key in cleared, true);
    assert.equal(cleared[key], null);
    assert.equal(JSON.parse(JSON.stringify(cleared))[key], null);
    assert.equal(payloadOf(build(provider, { [key]: "   " }))[key], null);
    assert.equal(other in cleared, false, "the untouched sibling stays omitted");
  });

  test(`edit ${key}: a blank field with nothing stored is omitted, not cleared`, () => {
    for (const provider of [stored(), stored({ [key]: undefined })]) {
      assert.equal(key in payloadOf(build(provider)), false);
      assert.equal(key in payloadOf(build(provider, { [key]: "  " })), false);
      assert.equal(payloadOf(build(provider, { [key]: "1" }))[key], 1);
    }
  });

  test(`edit ${key}: a stored value past the safe-integer range is kept by omission`, () => {
    // JSON.parse already rounded 2**53 + 1 in the summary; echoing it back would rewrite the file.
    const provider = stored({ [key]: JSON.parse("9007199254740993") });
    assert.equal(key in payloadOf(build(provider)), false);
  });

  test(`${key}: changed values are validated on the digits typed`, () => {
    for (const provider of [undefined, stored({ [key]: 200_000 })]) {
      for (const raw of ["1", MAX_SAFE, ` ${MAX_SAFE} `]) {
        assert.equal(payloadOf(build(provider, { [key]: raw }))[key], Number(raw.trim()), raw);
      }
      for (const raw of ["0", "-1", "1.5", "1e6", "9007199254740992", "9007199254740993", "abc", "1_000", "0x10"]) {
        assert.deepEqual(build(provider, { [key]: raw }), { ok: false, error: tokenError(key) }, raw);
      }
    }
  });
}

test("max_output_tokens: blank and 0 omit the field, a positive integer is sent, anything else is refused", () => {
  const provider = stored({ max_output_tokens: 8192 });
  for (const raw of ["", " ", "0"]) {
    assert.equal("max_output_tokens" in payloadOf(build(provider, { max_output_tokens: raw })), false, raw);
  }
  assert.equal(payloadOf(build(provider, { max_output_tokens: "16384" })).max_output_tokens, 16384);
  for (const raw of ["-1", "1.5", "abc"]) {
    assert.deepEqual(
      build(provider, { max_output_tokens: raw }),
      { ok: false, error: "출력 한도는 0 이상의 정수로 입력하세요." },
      raw,
    );
  }
});

test("blank timeout_s, temperature and max_retries are omitted on edit", () => {
  const provider = stored({ timeout_s: 60, temperature: 0.2, max_retries: 3 });
  const payload = payloadOf(build(provider, { timeout_s: "", temperature: " ", max_retries: "" }));
  for (const key of ["timeout_s", "temperature", "max_retries"]) assert.equal(key in payload, false, key);
});

test("API-format fields come from the supplied builder and its error is reported last", () => {
  const anthropic = () =>
    buildProviderApiFormatFields({ apiFormat: "anthropic", anthropicVersion: "2023-06-01", promptCacheTtl: "1h" });
  const payload = payloadOf(build(stored(), {}, anthropic));
  assert.equal(payload.api_format, "anthropic");
  assert.equal(payload.anthropic_version, "2023-06-01");
  assert.equal(payload.prompt_cache_ttl, "1h");

  const badVersion = () =>
    buildProviderApiFormatFields({ apiFormat: "anthropic", anthropicVersion: "2023", promptCacheTtl: "" });
  assert.deepEqual(build(stored(), {}, badVersion), {
    ok: false,
    error: "anthropic_version은 YYYY-MM-DD 형식으로 입력하세요.",
  });
  // A field error wins over an API-format error, as the editor has always reported them.
  assert.deepEqual(build(stored(), { context_window_tokens: "0" }, badVersion), {
    ok: false,
    error: tokenError("context_window_tokens"),
  });
  assert.deepEqual(
    build(stored(), {}, () => {
      throw "not an Error";
    }),
    { ok: false, error: "API 형식 설정을 확인하세요." },
  );
});

test("validation reports the first invalid field in form order", () => {
  const edits = { max_output_tokens: "-1", context_window_tokens: "0", context_output_reserve_tokens: "0" };
  assert.equal(build(stored(), edits).error, "출력 한도는 0 이상의 정수로 입력하세요.");
  assert.equal(build(stored(), { ...edits, max_output_tokens: "" }).error, tokenError("context_window_tokens"));
  assert.equal(
    build(stored(), { ...edits, max_output_tokens: "", context_window_tokens: "" }).error,
    tokenError("context_output_reserve_tokens"),
  );
});
