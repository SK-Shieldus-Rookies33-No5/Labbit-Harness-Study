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
  const [providers, setProviders] = React.useState<HarnessProviderSummary[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/harness/providers", { credentials: "omit" });
      if (!res.ok) {
        setError("하네스 제공자 목록을 불러올 수 없습니다.");
        return;
      }
      const data = (await res.json()) as { providers?: unknown[] };
      setProviders(Array.isArray(data.providers) ? data.providers.filter(isHarnessProviderSummary) : []);
    } catch {
      setError("하네스 제공자 서버에 연결할 수 없습니다.");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function remove(providerId: string) {
    setError(null);
    try {
      const res = await fetch(`/api/harness/providers/${encodeURIComponent(providerId)}`, {
        method: "DELETE",
        credentials: "omit",
      });
      if (!res.ok) {
        setError(`제공자 삭제 실패 (${res.status})`);
        return;
      }
      await load();
    } catch {
      setError("제공자 삭제 중 오류가 발생했습니다.");
    }
  }

  return (
    <Card>
      <CardHeader className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <CardTitle>하네스 LLM 제공자 (`providers/*.json`)</CardTitle>
          <CardDescription>
            `provider-1` 엄격 JSON 설정을 추가·편집합니다. 비밀값은 `api_key_env` 이름만 저장합니다.
          </CardDescription>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" variant="outline" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon />
            새로 고침
          </Button>
          <ProviderSheet onSaved={() => void load()} />
        </div>
      </CardHeader>
      <CardContent className="grid gap-3">
        {error && (
          <Alert variant="destructive">
            <AlertTitle>오류</AlertTitle>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {providers.length === 0 ? (
          <p className="rounded-lg border border-dashed p-8 text-center text-muted-foreground text-sm">
            {loading ? "제공자 목록 불러오는 중…" : "등록된 provider-1 설정 파일이 없습니다."}
          </p>
        ) : (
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
