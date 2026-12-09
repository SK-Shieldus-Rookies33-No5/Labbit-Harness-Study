"use client";

import * as React from "react";

import { PencilIcon, PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  buildProviderApiFormatFields,
  type HarnessProviderSummary,
  isHarnessProviderSummary,
} from "@/lib/harness-jobs";

type ListFailure = "authorization" | "unreachable" | "read-error";

type ProviderList =
  | { status: "loading" | ListFailure }
  | { status: "ready"; providers: ProviderRow[] }
  | { status: "partial"; providers: ProviderRow[]; issues: string[] };

const listErrors: Record<ListFailure, string> = {
  authorization: "하네스 제공자 목록을 조회하려면 인증 및 접근 권한을 확인하세요.",
  unreachable: "하네스 제공자 서버에 연결할 수 없습니다.",
  "read-error": "하네스 제공자 목록을 불러올 수 없습니다.",
};

/**
 * Summary fields this editor reads beyond the shared `HarnessProviderSummary`. All optional:
 * a server that predates them omits the keys, and the editor then leaves the stored values alone.
 */
type ProviderRow = HarnessProviderSummary & {
  context_window_tokens?: number | null;
  context_output_reserve_tokens?: number | null;
  retry_backoff_base_s?: number | null;
  retry_backoff_max_s?: number | null;
};

/** `reasoning.effort` levels the harness clients accept ("minimal" maps to "low" on Anthropic). */
const REASONING_EFFORTS = ["none", "minimal", "low", "medium", "high", "xhigh", "max"] as const;

function isProviderRow(value: unknown): value is ProviderRow {
  if (!isHarnessProviderSummary(value) || typeof value.env_configured !== "boolean") {
    return false;
  }
  if (value.runtime_key_configured != null && typeof value.runtime_key_configured !== "boolean") return false;
  const { timeout_s, temperature, max_output_tokens, max_retries, reasoning_effort } = value;
  const {
    context_window_tokens,
    context_output_reserve_tokens,
    retry_backoff_base_s,
    retry_backoff_max_s,
  } = value as unknown as Record<string, unknown>;
  return (
    [
      timeout_s,
      temperature,
      max_output_tokens,
      max_retries,
      context_window_tokens,
      context_output_reserve_tokens,
      retry_backoff_base_s,
      retry_backoff_max_s,
    ].every((field) => field == null || Number.isFinite(field)) &&
    (reasoning_effort == null || typeof reasoning_effort === "string")
  );
}

function ProviderKeySheet({ provider, onSaved }: { provider: HarnessProviderSummary; onSaved: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const keyInput = React.useRef<HTMLInputElement>(null);

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const key = keyInput.current?.value;
    if (!key) return;
    setSaving(true);
    setError(null);
    try {
      const response = await fetch(`/api/harness/providers/${encodeURIComponent(provider.provider_id)}/key`, {
        method: "PUT",
        credentials: "omit",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ api_key: key }),
      });
      if (!response.ok) {
        const result = (await response.json().catch(() => null)) as { error?: { code?: string } } | null;
        setError(result?.error?.code === "invalid_api_key"
          ? "API 키는 빈 값 없이 인쇄 가능한 영문 ASCII 문자로 입력하세요. 최대 4096바이트입니다."
          : result?.error?.code === "not_found"
            ? "UI 서버가 API 키 경로를 지원하지 않습니다. UI 서버를 다시 시작하세요."
            : `API 키를 적용하지 못했습니다 (HTTP ${response.status}). 작업 서버 연결을 확인하세요.`);
        return;
      }
      if (keyInput.current) keyInput.current.value = "";
      setOpen(false);
      onSaved();
    } catch {
      setError("작업 서버에 연결할 수 없습니다.");
    } finally {
      setSaving(false);
    }
  }

  async function clear() {
    setSaving(true);
    setError(null);
    try {
      const response = await fetch(`/api/harness/providers/${encodeURIComponent(provider.provider_id)}/key`, {
        method: "DELETE", credentials: "omit", cache: "no-store",
      });
      if (!response.ok) {
        setError(`서버에 입력한 API 키를 지우지 못했습니다 (HTTP ${response.status}).`);
        return;
      }
      if (keyInput.current) keyInput.current.value = "";
      setOpen(false);
      onSaved();
    } catch {
      setError("작업 서버에 연결할 수 없습니다.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={(next) => {
      if (saving) return;
      if (!next && keyInput.current) keyInput.current.value = "";
      setError(null);
      setOpen(next);
    }}>
      <SheetTrigger asChild>
        <Button type="button" size="sm" variant="outline">API 키 입력</Button>
      </SheetTrigger>
      <SheetContent className="w-full sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{provider.provider_id} API 키</SheetTitle>
          <SheetDescription>
            키는 작업 서버 메모리에만 보관합니다. 서버를 재시작하면 다시 입력해야 합니다.
            제공자 JSON과 실행 기록에는 저장되지 않습니다.
          </SheetDescription>
        </SheetHeader>
        <form onSubmit={submit} className="grid gap-4 px-4 py-2">
          <Field>
            <FieldLabel htmlFor={`provider-key-${provider.provider_id}`}>API 키</FieldLabel>
            <Input
              id={`provider-key-${provider.provider_id}`}
              ref={keyInput}
              type="password"
              autoComplete="off"
              spellCheck={false}
              maxLength={4096}
              placeholder={provider.runtime_key_configured ? "새 키를 입력하면 교체됩니다" : "API 키 입력"}
              required
            />
            <FieldDescription>모델 {provider.model}의 점검 실행과 연결 확인에 사용합니다.</FieldDescription>
          </Field>
          {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={saving}>{saving ? "적용 중…" : "키 적용"}</Button>
            {provider.runtime_key_configured && (
              <Button type="button" variant="outline" disabled={saving} onClick={() => void clear()}>
                서버에 입력한 키 지우기
              </Button>
            )}
          </div>
        </form>
      </SheetContent>
    </Sheet>
  );
}

async function readProviderList(): Promise<ProviderList> {
  let response: Response;
  try {
    response = await fetch("/api/harness/providers", { credentials: "omit" });
  } catch {
    return { status: "unreachable" };
  }
  if (response.status === 401 || response.status === 403) return { status: "authorization" };
  if (response.status === 502 || response.status === 503) return { status: "unreachable" };
  if (!response.ok) return { status: "read-error" };

  let data: { providers?: unknown; total?: unknown } | null;
  try {
    data = await response.json();
  } catch (error) {
    return { status: error instanceof SyntaxError ? "read-error" : "unreachable" };
  }
  if (!Array.isArray(data?.providers)) return { status: "read-error" };

  const rows: unknown[] = data.providers;
  const providers = rows.filter(isProviderRow);
  const issues: string[] = [];
  if (providers.length !== rows.length) {
    issues.push("형식이 잘못된 제공자 항목은 표시할 수 없습니다.");
  }
  if ("total" in data && (!Number.isInteger(data.total) || data.total !== rows.length)) {
    issues.push("응답의 총 항목 수가 목록 길이와 일치하지 않습니다.");
  }
  return issues.length > 0 ? { status: "partial", providers, issues } : { status: "ready", providers };
}

class ProviderProbeNotAllowed extends Error {}

async function requestProviderProbe(path: string, baseUrl: string, keyName: string, signal?: AbortSignal) {
  return fetch(path, {
    method: "POST",
    credentials: "omit",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ base_url: baseUrl.trim(), api_key_env: keyName.trim() }),
    signal,
  });
}

async function readModels(baseUrl: string, keyName: string, signal: AbortSignal): Promise<string[]> {
  const response = await requestProviderProbe("/api/harness/provider-models", baseUrl, keyName, signal);
  const payload = (await response.json().catch(() => null)) as { models?: unknown; error?: { code?: string } } | null;
  if (response.ok && Array.isArray(payload?.models) && payload.models.every((item) => typeof item === "string")) {
    return payload.models;
  }
  switch (payload?.error?.code) {
    case "provider_probe_not_allowed":
      throw new ProviderProbeNotAllowed();
    case "invalid_probe_url":
      throw new Error("Base URL을 확인하세요. HTTPS 또는 신뢰할 수 있는 사설·Tailscale·로컬 IP의 HTTP를 사용하세요.");
    case "invalid_probe_configuration":
      throw new Error("작업 서버의 .provider-probes.json 형식을 확인하세요.");
    case "provider_probe_key_missing":
      throw new Error("작업 서버에 API 키 환경변수가 설정되지 않았습니다.");
    case "provider_probe_auth_failed":
      throw new Error("제공자가 API 키를 거부했습니다.");
    case "upstream_unavailable":
      throw new Error("하네스 작업 서버에 연결할 수 없습니다.");
    default:
      throw new Error("제공자의 /models 응답을 확인할 수 없습니다.");
  }
}

function ProviderSheet({ provider, onSaved }: { provider?: ProviderRow; onSaved: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [baseUrl, setBaseUrl] = React.useState(provider?.base_url ?? "");
  const [keyName, setKeyName] = React.useState(provider?.api_key_env ?? "LLM_API_KEY");
  const [model, setModel] = React.useState(provider?.model ?? "");
  const [apiFormat, setApiFormat] = React.useState<string>(provider?.api_format ?? "openai_responses");
  const [anthropicVersion, setAnthropicVersion] = React.useState(provider?.anthropic_version ?? "");
  const [promptCacheTtl, setPromptCacheTtl] = React.useState<string>(provider?.prompt_cache_ttl ?? "");
  const [models, setModels] = React.useState<string[] | null>(null);
  const [lookupError, setLookupError] = React.useState("");
  const [loadingModels, setLoadingModels] = React.useState(false);
  const [testResult, setTestResult] = React.useState<{ error: boolean; text: string } | null>(null);
  const [testing, setTesting] = React.useState(false);
  const [approvalAction, setApprovalAction] = React.useState<"lookup" | "test" | null>(null);
  const [approving, setApproving] = React.useState(false);
  const [approvalError, setApprovalError] = React.useState("");
  const declineApproval = React.useRef<HTMLButtonElement>(null);
  const modelRequest = React.useRef<AbortController | null>(null);
  const testRequest = React.useRef<AbortController | null>(null);
  const formId = React.useId();
  const isEdit = Boolean(provider);
  const canProbe = Boolean(baseUrl.trim()) && /^[A-Za-z_][A-Za-z0-9_]*$/.test(keyName.trim());

  React.useEffect(() => {
    if (approvalAction) declineApproval.current?.focus();
  }, [approvalAction]);

  React.useEffect(
    () => () => {
      modelRequest.current?.abort();
      testRequest.current?.abort();
    },
    [],
  );

  async function loadModels() {
    const controller = new AbortController();
    modelRequest.current?.abort();
    modelRequest.current = controller;
    setLoadingModels(true);
    setLookupError("");
    setModels(null);
    try {
      const ids = await readModels(baseUrl, keyName, controller.signal);
      if (!controller.signal.aborted) setModels(ids);
    } catch (err) {
      if (controller.signal.aborted) return;
      if (err instanceof ProviderProbeNotAllowed) setApprovalAction("lookup");
      else setLookupError(err instanceof Error ? err.message : "모델 조회에 실패했습니다.");
    } finally {
      if (!controller.signal.aborted) setLoadingModels(false);
    }
  }

  function resetTest() {
    testRequest.current?.abort();
    setTesting(false);
    setTestResult(null);
  }

  function resetProbe() {
    resetTest();
    modelRequest.current?.abort();
    setApprovalAction(null);
    setApprovalError("");
    setModels(null);
    setLookupError("");
    setLoadingModels(false);
  }

  async function testConnection() {
    const controller = new AbortController();
    testRequest.current?.abort();
    testRequest.current = controller;
    setTesting(true);
    setTestResult(null);
    try {
      const ids = await readModels(baseUrl, keyName, controller.signal);
      if (controller.signal.aborted) return;
      const missing = Boolean(model.trim()) && !ids.includes(model.trim());
      setTestResult({
        error: missing,
        text: missing
          ? "연결은 성공했지만 선택한 모델이 목록에 없습니다."
          : "연결 성공: 제공자의 모델 목록을 조회했습니다.",
      });
    } catch (err) {
      if (!controller.signal.aborted) {
        if (err instanceof ProviderProbeNotAllowed) setApprovalAction("test");
        else setTestResult({ error: true, text: err instanceof Error ? err.message : "연결을 확인할 수 없습니다." });
      }
    } finally {
      if (!controller.signal.aborted) setTesting(false);
    }
  }

  async function requestApproval() {
    if (!approvalAction || approving) return;
    setApproving(true);
    setApprovalError("");
    try {
      const response = await requestProviderProbe("/api/harness/provider-models/approve", baseUrl, keyName);
      const result = (await response.json().catch(() => null)) as {
        approved?: boolean;
        error?: { code?: string };
      } | null;
      if (!response.ok || result?.approved !== true) {
        setApprovalError(
          result?.error?.code === "provider_approval_limit"
            ? "허용 목록이 가득 찼습니다. 작업 서버 관리자에게 기존 목록을 정리해 달라고 요청하세요."
            : "승인을 저장하지 못했습니다. 작업 서버를 실행한 터미널에서 승인 안내를 확인하세요.",
        );
        return;
      }
      setApprovalAction(null);
      if (approvalAction === "lookup") void loadModels();
      else void testConnection();
    } catch {
      setApprovalError("작업 서버에 승인 요청을 보내지 못했습니다.");
    } finally {
      setApproving(false);
    }
  }

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    const fd = new FormData(event.currentTarget);
    const providerId = String(fd.get("provider_id") ?? "").trim();
    const num = (key: string) => {
      const raw = String(fd.get(key) ?? "").trim();
      return raw === "" ? null : Number(raw);
    };
    const rawEffort = String(fd.get("reasoning_effort") ?? "");
    const body: Record<string, unknown> = {
      schema_version: "provider-1",
      base_url: String(fd.get("base_url") ?? "").trim(),
      model: String(fd.get("model") ?? "").trim(),
      api_key_env: String(fd.get("api_key_env") ?? "").trim(),
    };
    if (!isEdit) body.provider_id = providerId;
    const timeoutS = num("timeout_s");
    if (timeoutS !== null) body.timeout_s = timeoutS;
    const temperature = num("temperature");
    if (temperature !== null) body.temperature = temperature;
    const maxOutputTokens = num("max_output_tokens");
    if (maxOutputTokens !== null) {
      if (!Number.isInteger(maxOutputTokens) || maxOutputTokens < 0) {
        setError("출력 한도는 0 이상의 정수로 입력하세요.");
        return;
      }
      if (maxOutputTokens > 0) body.max_output_tokens = maxOutputTokens;
    }
    const maxRetries = num("max_retries");
    if (maxRetries !== null) body.max_retries = maxRetries;
    // Context budget: a field the user did not change is omitted, so the server keeps the stored
    // value verbatim (the summary's number may already be rounded above the JS safe-integer
    // range). A changed number is saved; a changed blank is sent as null (clear), which can only
    // happen when the summary showed a stored value.
    for (const key of ["context_window_tokens", "context_output_reserve_tokens"] as const) {
      if (String(fd.get(key) ?? "") === String(provider?.[key] ?? "")) continue;
      const raw = String(fd.get(key) ?? "").trim();
      if (raw === "") {
        if (provider?.[key] != null) body[key] = null;
        continue;
      }
      // Exact check on the digits typed: Number() would round 9007199254740993 to ...992 and
      // save a value the operator never entered.
      if (!/^\d+$/.test(raw) || BigInt(raw) < BigInt(1) || BigInt(raw) > BigInt(Number.MAX_SAFE_INTEGER)) {
        setError(`${key}은(는) 1 이상 ${Number.MAX_SAFE_INTEGER} 이하의 정수(숫자만)로 입력하세요.`);
        return;
      }
      body[key] = Number(raw);
    }
    // Reasoning: the summary carries only a sanitized effort string, never the stored object, so
    // an untouched select sends nothing and the server keeps the stored value verbatim. A changed
    // select sends the new effort, or null to clear a stored one.
    if (rawEffort !== (provider?.reasoning_effort ?? "")) {
      const effort = rawEffort.trim();
      if (effort) body.reasoning = { effort };
      else if (isEdit) body.reasoning = null;
    }
    try {
      Object.assign(
        body,
        buildProviderApiFormatFields({
          apiFormat,
          anthropicVersion,
          promptCacheTtl,
        }),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "API 형식 설정을 확인하세요.");
      return;
    }

    setSaving(true);
    try {
      const url = isEdit
        ? `/api/harness/providers/${encodeURIComponent(provider!.provider_id)}`
        : "/api/harness/providers";
      const res = await fetch(url, {
        method: isEdit ? "PUT" : "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "omit",
        body: JSON.stringify(body),
      });
      const json = (await res.json().catch(() => null)) as { error?: { message?: string } } | null;
      if (!res.ok) {
        setError(json?.error?.message ?? `저장 실패 (${res.status})`);
        return;
      }
      resetProbe();
      setOpen(false);
      onSaved();
    } catch {
      setError("제공자 설정을 저장하지 못했습니다.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Sheet
      open={open}
      onOpenChange={(next) => {
        if (approving) return;
        resetProbe();
        setError(null);
        setBaseUrl(provider?.base_url ?? "");
        setKeyName(provider?.api_key_env ?? "LLM_API_KEY");
        setModel(provider?.model ?? "");
        // A canceled API-format edit must not survive closing and reopening the editor.
        setApiFormat(provider?.api_format ?? "openai_responses");
        setAnthropicVersion(provider?.anthropic_version ?? "");
        setPromptCacheTtl(provider?.prompt_cache_ttl ?? "");
        setOpen(next);
      }}
    >
      <SheetTrigger asChild>
        <Button size="sm" variant={isEdit ? "outline" : "default"}>
          {isEdit ? <PencilIcon /> : <PlusIcon />}
          {isEdit ? "편집" : "새 제공자 추가"}
        </Button>
      </SheetTrigger>
      <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{isEdit ? `제공자 편집 (${provider!.provider_id})` : "새 하네스 제공자 (provider-1)"}</SheetTitle>
          <SheetDescription>
            실제 키는 제공자 목록의 API 키 입력 버튼에서 설정합니다. 여기서는 환경변수 이름만 저장합니다.
          </SheetDescription>
        </SheetHeader>
        <form id={formId} onSubmit={save} className={approvalAction ? "hidden" : "grid gap-3 px-4 py-2"}>
          {error && (
            <Alert variant="destructive">
              <AlertTitle>검증 오류</AlertTitle>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <FieldGroup>
            {!isEdit && (
              <Field>
                <FieldLabel htmlFor={`${formId}-pid`}>제공자 ID (`providers/&lt;id&gt;.json`)</FieldLabel>
                <Input
                  id={`${formId}-pid`}
                  name="provider_id"
                  placeholder="예: basalt"
                  pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
                  required
                />
              </Field>
            )}
            <Field>
              <FieldLabel htmlFor={`${formId}-base-url`}>Base URL</FieldLabel>
              <Input
                id={`${formId}-base-url`}
                name="base_url"
                value={baseUrl}
                onChange={(event) => {
                  resetProbe();
                  setBaseUrl(event.target.value);
                }}
                placeholder="https://api.example.com/v1"
                required
              />
            </Field>
            <Field>
              <FieldLabel htmlFor={`${formId}-model`}>모델 ID</FieldLabel>
              <Input
                id={`${formId}-model`}
                name="model"
                value={model}
                onChange={(event) => {
                  resetTest();
                  setModel(event.target.value);
                }}
                placeholder="gpt-4.1"
                required
              />
              <Button
                type="button"
                variant="outline"
                disabled={!canProbe || loadingModels || testing || saving}
                onClick={() => void loadModels()}
              >
                {loadingModels ? "모델 조회 중…" : "모델 조회"}
              </Button>
              {models && models.length > 0 && (
                <>
                  <FieldLabel htmlFor={`${formId}-model-list`}>제공자 모델 목록</FieldLabel>
                  <NativeSelect
                    id={`${formId}-model-list`}
                    value={models.includes(model) ? model : ""}
                    onChange={(event) => {
                      if (!event.target.value) return;
                      resetTest();
                      setModel(event.target.value);
                    }}
                  >
                    <NativeSelectOption value="">모델 선택</NativeSelectOption>
                    {models.map((id) => (
                      <NativeSelectOption key={id} value={id}>
                        {id}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                </>
              )}
              <FieldDescription aria-live="polite">
                {lookupError ||
                  (models?.length === 0
                    ? "제공자가 빈 모델 목록을 반환했습니다."
                    : "모델 ID는 직접 입력할 수도 있습니다.")}
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor={`${formId}-api-format`}>API 형식 (`api_format`)</FieldLabel>
              <NativeSelect
                id={`${formId}-api-format`}
                name="api_format"
                value={apiFormat}
                onChange={(event) => setApiFormat(event.target.value)}
              >
                <NativeSelectOption value="openai_responses">openai_responses</NativeSelectOption>
                <NativeSelectOption value="anthropic">anthropic (Messages API)</NativeSelectOption>
              </NativeSelect>
              <FieldDescription>
                anthropic은 Anthropic Messages API로 요청합니다. Base URL은 HTTPS여야 합니다.
              </FieldDescription>
            </Field>
            {apiFormat === "anthropic" && (
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel htmlFor={`${formId}-anthropic-version`}>anthropic_version</FieldLabel>
                  <Input
                    id={`${formId}-anthropic-version`}
                    name="anthropic_version"
                    pattern="[0-9]{4}-[0-9]{2}-[0-9]{2}"
                    placeholder="2023-06-01"
                    value={anthropicVersion}
                    onChange={(event) => setAnthropicVersion(event.target.value)}
                  />
                  <FieldDescription>빈 칸이면 2023-06-01을 사용합니다.</FieldDescription>
                </Field>
                <Field>
                  <FieldLabel htmlFor={`${formId}-cache-ttl`}>prompt_cache_ttl</FieldLabel>
                  <NativeSelect
                    id={`${formId}-cache-ttl`}
                    name="prompt_cache_ttl"
                    value={promptCacheTtl}
                    onChange={(event) => setPromptCacheTtl(event.target.value)}
                  >
                    <NativeSelectOption value="">기본 (5m)</NativeSelectOption>
                    <NativeSelectOption value="5m">5m</NativeSelectOption>
                    <NativeSelectOption value="1h">1h</NativeSelectOption>
                  </NativeSelect>
                  <FieldDescription>1h는 도구·시스템 프롬프트 캐시를 1시간 유지합니다.</FieldDescription>
                </Field>
              </div>
            )}
            <Field>
              <FieldLabel htmlFor={`${formId}-env`}>API 키 환경변수 이름 (`api_key_env`)</FieldLabel>
              <Input
                id={`${formId}-env`}
                name="api_key_env"
                value={keyName}
                onChange={(event) => {
                  resetProbe();
                  setKeyName(event.target.value);
                }}
                pattern="[A-Za-z_][A-Za-z0-9_]*"
                required
              />
              <FieldDescription>기존 방식대로 서버 환경변수나 .env에 키를 설정할 수 있습니다. 화면에서 입력할 키는 제공자 저장 후 목록에서 설정하세요.</FieldDescription>
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field>
                <FieldLabel htmlFor={`${formId}-timeout`}>timeout_s</FieldLabel>
                <Input
                  id={`${formId}-timeout`}
                  name="timeout_s"
                  type="number"
                  step="any"
                  min="0.1"
                  defaultValue={provider?.timeout_s ?? ""}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor={`${formId}-temp`}>temperature</FieldLabel>
                <Input
                  id={`${formId}-temp`}
                  name="temperature"
                  type="number"
                  step="any"
                  min="0"
                  defaultValue={provider?.temperature ?? ""}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor={`${formId}-tokens`}>max_output_tokens</FieldLabel>
                <Input
                  id={`${formId}-tokens`}
                  name="max_output_tokens"
                  type="number"
                  min="0"
                  step="1"
                  defaultValue={provider?.max_output_tokens ?? ""}
                />
                <FieldDescription>
                  빈 칸 또는 0이면 요청에서 출력 한도를 생략하며, 선택한 제공자의 기본 동작을 따릅니다.
                </FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor={`${formId}-retries`}>max_retries</FieldLabel>
                <Input
                  id={`${formId}-retries`}
                  name="max_retries"
                  type="number"
                  min="0"
                  defaultValue={provider?.max_retries ?? ""}
                />
              </Field>
            </div>
            <Field>
              <FieldLabel htmlFor={`${formId}-effort`}>reasoning.effort</FieldLabel>
              <NativeSelect
                id={`${formId}-effort`}
                name="reasoning_effort"
                defaultValue={provider?.reasoning_effort ?? ""}
              >
                <NativeSelectOption value="">지정 안 함</NativeSelectOption>
                {REASONING_EFFORTS.map((level) => (
                  <NativeSelectOption key={level} value={level}>
                    {level}
                  </NativeSelectOption>
                ))}
                {/* A stored level outside the list stays selectable so saving does not drop it. */}
                {provider?.reasoning_effort &&
                  !(REASONING_EFFORTS as readonly string[]).includes(provider.reasoning_effort) && (
                    <NativeSelectOption value={provider.reasoning_effort}>
                      {provider.reasoning_effort} (현재 값)
                    </NativeSelectOption>
                  )}
              </NativeSelect>
              <FieldDescription>
                xhigh·max는 Anthropic Opus 5.5 / Mythos 5.2 등 지원 모델에서만 동작합니다. 미지원 모델은 요청을 거부합니다.
              </FieldDescription>
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field>
                <FieldLabel htmlFor={`${formId}-context-window`}>context_window_tokens</FieldLabel>
                <Input
                  id={`${formId}-context-window`}
                  name="context_window_tokens"
                  type="number"
                  min="1"
                  step="1"
                  placeholder="예: 1000000"
                  defaultValue={provider?.context_window_tokens ?? ""}
                />
                <FieldDescription>모델의 컨텍스트 창 크기(토큰). 빈 칸이면 지정하지 않습니다.</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor={`${formId}-context-reserve`}>context_output_reserve_tokens</FieldLabel>
                <Input
                  id={`${formId}-context-reserve`}
                  name="context_output_reserve_tokens"
                  type="number"
                  min="1"
                  step="1"
                  placeholder="예: 32768"
                  defaultValue={provider?.context_output_reserve_tokens ?? ""}
                />
                <FieldDescription>출력용으로 남겨 둘 토큰. context_window_tokens보다 작아야 합니다.</FieldDescription>
              </Field>
            </div>
            {provider?.retry_backoff_base_s != null || provider?.retry_backoff_max_s != null ? (
              <FieldDescription>
                재시도 백오프(retry_backoff_base_s / retry_backoff_max_s): {provider.retry_backoff_base_s ?? "기본"}s /{" "}
                {provider.retry_backoff_max_s ?? "기본"}s — 편집 시 그대로 유지됩니다.
              </FieldDescription>
            ) : null}
          </FieldGroup>
        </form>
        <div className={approvalAction ? "hidden" : "grid gap-2 px-4"}>
          <Button
            type="button"
            variant="outline"
            disabled={!canProbe || testing || loadingModels || saving}
            onClick={() => void testConnection()}
          >
            {testing ? "연결 테스트 중…" : "연결 테스트"}
          </Button>
          <FieldDescription>
            현재 입력으로 모델 목록을 확인합니다. 모델 응답 생성이나 설정 저장은 하지 않습니다.
          </FieldDescription>
          {testResult && (
            <p role={testResult.error ? "alert" : "status"} className="text-sm">
              {testResult.text}
            </p>
          )}
        </div>
        <SheetFooter className={approvalAction ? "hidden" : "flex-row justify-end"}>
          <SheetClose asChild>
            <Button type="button" variant="outline">
              취소
            </Button>
          </SheetClose>
          <Button form={formId} type="submit" disabled={saving}>
            {saving ? "저장 중…" : "저장"}
          </Button>
        </SheetFooter>
        {approvalAction && (
          <section aria-labelledby={`${formId}-approval`} className="grid gap-3 px-4 py-2 text-sm">
            <h2 id={`${formId}-approval`} className="font-semibold">
              미승인 LLM 제공자
            </h2>
            <p>서버 키를 아래 주소로 전송하도록 저장할까요? 예를 누른 뒤 작업 서버 터미널에서도 확인해야 합니다.</p>
            <p className="break-all">요청 주소: {`${baseUrl.trim().replace(/\/+$/, "")}/models`}</p>
            <p className="break-all">키 환경변수: {keyName.trim()}</p>
            <p>승인은 이후에도 유지되며, 이 주소의 이전 키 승인을 대체할 수 있습니다.</p>
            {approving && <p role="status">작업 서버 터미널에서 승인 코드를 입력하세요.</p>}
            {approvalError && <p role="alert">{approvalError}</p>}
            <div className="flex justify-end gap-2">
              <Button
                ref={declineApproval}
                type="button"
                variant="outline"
                disabled={approving}
                onClick={() => {
                  setApprovalAction(null);
                  setApprovalError("");
                }}
              >
                아니오
              </Button>
              <Button type="button" disabled={approving} onClick={() => void requestApproval()}>
                예
              </Button>
            </div>
          </section>
        )}
      </SheetContent>
    </Sheet>
  );
}

export function HarnessProvidersPanel() {
  const [list, setList] = React.useState<ProviderList>({ status: "loading" });
  const [deleteError, setDeleteError] = React.useState<string | null>(null);
  const latestRequest = React.useRef(0);

  const load = React.useCallback(async () => {
    const request = ++latestRequest.current;
    setList({ status: "loading" });
    const result = await readProviderList();
    if (request === latestRequest.current) setList(result);
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function remove(providerId: string) {
    setDeleteError(null);
    try {
      const res = await fetch(`/api/harness/providers/${encodeURIComponent(providerId)}`, {
        method: "DELETE",
        credentials: "omit",
      });
      if (!res.ok) {
        setDeleteError(`제공자 삭제 실패 (${res.status})`);
        return;
      }
      await load();
    } catch {
      setDeleteError("제공자 삭제 중 오류가 발생했습니다.");
    }
  }

  const { status } = list;
  const providers = "providers" in list ? list.providers : [];

  return (
    <Card>
      <CardHeader className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <CardTitle role="heading" aria-level={1}>
            하네스 LLM 제공자 (`providers/*.json`)
          </CardTitle>
          <CardDescription>
            제공자별 API 키를 입력하거나 서버 환경변수를 사용할 수 있습니다. 화면에서 입력한 키는 서버 재시작 시 사라집니다.
          </CardDescription>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" variant="outline" onClick={() => void load()} disabled={status === "loading"}>
            <RefreshCwIcon />
            새로 고침
          </Button>
          <ProviderSheet onSaved={() => void load()} />
        </div>
      </CardHeader>
      <CardContent className="grid gap-3">
        {deleteError && (
          <Alert variant="destructive">
            <AlertTitle>제공자 작업 오류</AlertTitle>
            <AlertDescription>{deleteError}</AlertDescription>
          </Alert>
        )}
        {status === "loading" && (
          <p role="status" className="rounded-lg border border-dashed p-8 text-center text-muted-foreground text-sm">
            제공자 목록 불러오는 중…
          </p>
        )}
        {status === "ready" && providers.length === 0 && (
          <p role="status" className="rounded-lg border border-dashed p-8 text-center text-muted-foreground text-sm">
            유효한 provider-1 설정이 없습니다. 유효하지 않은 파일은 목록에서 제외됩니다.
          </p>
        )}
        {status === "partial" && (
          <Alert>
            <AlertTitle>제공자 목록 부분 조회</AlertTitle>
            <AlertDescription>{list.issues.join(" ")}</AlertDescription>
          </Alert>
        )}
        {(status === "authorization" || status === "unreachable" || status === "read-error") && (
          <Alert variant="destructive">
            <AlertTitle>제공자 목록 조회 오류</AlertTitle>
            <AlertDescription>{listErrors[status]}</AlertDescription>
          </Alert>
        )}
        {providers.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>ID</TableHead>
                <TableHead>모델</TableHead>
                <TableHead>Base URL</TableHead>
                <TableHead>API 키</TableHead>
                <TableHead>작업</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {providers.map((item) => (
                <TableRow key={item.provider_id}>
                  <TableCell className="font-mono text-xs">{item.provider_id}</TableCell>
                  <TableCell className="font-mono text-xs">{item.model}</TableCell>
                  <TableCell className="font-mono text-xs">{item.base_url}</TableCell>
                  <TableCell>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <code className="text-xs">{item.api_key_env}</code>
                      <Badge variant={item.runtime_key_configured || item.env_configured ? "default" : "secondary"}>
                        {item.runtime_key_configured ? "화면에서 입력한 키 적용됨" :
                          item.env_configured ? "환경변수 키 확인됨" : "키 미설정"}
                      </Badge>
                    </div>
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap gap-2">
                      <ProviderKeySheet provider={item} onSaved={() => void load()} />
                      <ProviderSheet provider={item} onSaved={() => void load()} />
                      <Button type="button" size="sm" variant="outline" onClick={() => void remove(item.provider_id)}>
                        <Trash2Icon />
                        삭제
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}
