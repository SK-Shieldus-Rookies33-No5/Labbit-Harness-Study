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
import { type HarnessProviderSummary, isHarnessProviderSummary } from "@/lib/harness-jobs";

type ListFailure = "authorization" | "unreachable" | "read-error";

type ProviderList =
  | { status: "loading" | ListFailure }
  | { status: "ready"; providers: HarnessProviderSummary[] }
  | { status: "partial"; providers: HarnessProviderSummary[]; issues: string[] };

const listErrors: Record<ListFailure, string> = {
  authorization: "하네스 제공자 목록을 조회하려면 인증 및 접근 권한을 확인하세요.",
  unreachable: "하네스 제공자 서버에 연결할 수 없습니다.",
  "read-error": "하네스 제공자 목록을 불러올 수 없습니다.",
};

function isProviderRow(value: unknown): value is HarnessProviderSummary {
  if (!isHarnessProviderSummary(value) || typeof value.env_configured !== "boolean") {
    return false;
  }
  const { timeout_s, temperature, max_output_tokens, max_retries, reasoning_effort } = value;
  return (
    [timeout_s, temperature, max_output_tokens, max_retries].every(
      (field) => field == null || Number.isFinite(field),
    ) &&
    (reasoning_effort == null || typeof reasoning_effort === "string")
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

function ProviderSheet({ provider, onSaved }: { provider?: HarnessProviderSummary; onSaved: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const formId = React.useId();
  const isEdit = Boolean(provider);

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    const fd = new FormData(event.currentTarget);
    const providerId = String(fd.get("provider_id") ?? "").trim();
    const num = (key: string) => {
      const raw = String(fd.get(key) ?? "").trim();
      return raw === "" ? null : Number(raw);
    };
    const effort = String(fd.get("reasoning_effort") ?? "").trim();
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
    if (effort) body.reasoning = { effort };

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
      setOpen(false);
      onSaved();
    } catch {
      setError("제공자 설정을 저장하지 못했습니다.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={setOpen}>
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
            API 키 평문은 저장하지 않고 환경변수 이름(`api_key_env`)만 `providers/*.json`에 저장합니다.
          </SheetDescription>
        </SheetHeader>
        <form id={formId} onSubmit={save} className="grid gap-3 px-4 py-2">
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
                defaultValue={provider?.base_url ?? ""}
                placeholder="https://api.example.com/v1"
                required
              />
            </Field>
            <Field>
              <FieldLabel htmlFor={`${formId}-model`}>모델 ID</FieldLabel>
              <Input
                id={`${formId}-model`}
                name="model"
                defaultValue={provider?.model ?? ""}
                placeholder="gpt-4.1"
                required
              />
            </Field>
            <Field>
              <FieldLabel htmlFor={`${formId}-env`}>API Key 환경변수 이름 (`api_key_env`)</FieldLabel>
              <Input
                id={`${formId}-env`}
                name="api_key_env"
                defaultValue={provider?.api_key_env ?? "LLM_API_KEY"}
                pattern="[A-Za-z_][A-Za-z0-9_]*"
                required
              />
              <FieldDescription>실제 키 값은 서버 환경변수(`.env`)에서만 읽습니다.</FieldDescription>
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
                <NativeSelectOption value="none">none</NativeSelectOption>
                <NativeSelectOption value="low">low</NativeSelectOption>
                <NativeSelectOption value="medium">medium</NativeSelectOption>
                <NativeSelectOption value="high">high</NativeSelectOption>
              </NativeSelect>
            </Field>
          </FieldGroup>
        </form>
        <SheetFooter className="flex-row justify-end">
          <SheetClose asChild>
            <Button type="button" variant="outline">
              취소
            </Button>
          </SheetClose>
          <Button form={formId} type="submit" disabled={saving}>
            {saving ? "저장 중…" : "저장"}
          </Button>
        </SheetFooter>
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
            `provider-1` 설정을 조회·관리합니다. API 키는 환경변수 이름과 설정 여부만 표시합니다.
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
                <TableHead>API Key 환경변수</TableHead>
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
                      <Badge variant={item.env_configured ? "default" : "secondary"}>
                        {item.env_configured ? "환경변수 설정됨" : "환경변수 미설정"}
                      </Badge>
                    </div>
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap gap-2">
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
