"use client";

import * as React from "react";

import { PencilIcon, PlusIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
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
import { Textarea } from "@/components/ui/textarea";
import {
  buildWorkerProfileProviderIds,
  type HarnessJobSummary,
  type HarnessProviderSummary,
  profileOverrideRows,
} from "@/lib/harness-jobs";
import type { WorkerProfile } from "@/lib/worker-profiles";

const PROFILE_FIELD_PREFIX = "wpp:";
const DOCUMENT_PROFILES = new Set(["document_summary", "document_comparison"]);

export function ExperimentConfigSheet({
  job,
  providers,
  workerProfiles,
  onSaved,
}: {
  job?: HarnessJobSummary;
  providers: HarnessProviderSummary[];
  workerProfiles: WorkerProfile[] | null;
  onSaved: (savedJobId: string) => void;
}) {
  const isEdit = Boolean(job);
  const [open, setOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const formId = React.useId();

  const [useAuthHeader, setUseAuthHeader] = React.useState(Boolean(job?.auth_header));
  const [useFileDownload, setUseFileDownload] = React.useState(Boolean(job?.file_download));
  const [useSqlmap, setUseSqlmap] = React.useState(Boolean(job?.private_tools?.sqlmap_sqli_scan));
  const [stopOnWorkerFailure, setStopOnWorkerFailure] = React.useState(Boolean(job?.budgets?.stop_on_worker_failure));
  const [autoCriteria, setAutoCriteria] = React.useState(Boolean(job?.auto_criteria));
  const [sqlmapGet, setSqlmapGet] = React.useState(true);
  const [sqlmapPost, setSqlmapPost] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setError(null);
    setUseAuthHeader(Boolean(job?.auth_header));
    setUseFileDownload(Boolean(job?.file_download));
    const sqlmap = job?.private_tools?.sqlmap_sqli_scan as { methods?: string[] } | undefined;
    setUseSqlmap(Boolean(sqlmap));
    setSqlmapGet(sqlmap?.methods ? sqlmap.methods.includes("GET") : true);
    setSqlmapPost(sqlmap?.methods ? sqlmap.methods.includes("POST") : false);
    setStopOnWorkerFailure(Boolean(job?.budgets?.stop_on_worker_failure));
    setAutoCriteria(Boolean(job?.auto_criteria));
  }, [open, job]);

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    const fd = new FormData(event.currentTarget);
    const str = (key: string) => String(fd.get(key) ?? "").trim();
    const intOpt = (key: string) => {
      const raw = str(key);
      return raw === "" ? undefined : Number.parseInt(raw, 10);
    };
    const floatOpt = (key: string) => {
      const raw = str(key);
      return raw === "" ? undefined : Number(raw);
    };
    const floatNullable = (key: string) => {
      const raw = str(key);
      return raw === "" ? null : Number(raw);
    };

    const allowedHosts = str("allowed_hosts")
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);

    const budgets: Record<string, unknown> = {
      stop_on_worker_failure: stopOnWorkerFailure,
    };
    for (const k of [
      "max_rounds",
      "max_intents_per_round",
      "max_total_intents",
      "max_total_steps",
      "max_total_tool_calls",
      "min_intent_steps",
      "min_intent_tool_calls",
      "max_concurrency",
      "max_no_progress_rounds",
      "max_planner_steps_per_round",
      "max_planner_tool_calls_per_round",
      "max_permission_revisions",
    ]) {
      const v = intOpt(`b_${k}`);
      if (v !== undefined && !Number.isNaN(v)) budgets[k] = v;
    }

    const loop: Record<string, unknown> = {};
    for (const k of [
      "max_steps",
      "max_tool_calls",
      "repeat_call_limit",
      "max_truncated_retries",
      "stop_after_findings",
    ]) {
      const v = intOpt(`l_${k}`);
      if (v !== undefined && !Number.isNaN(v)) loop[k] = v;
    }

    const timeouts: Record<string, unknown> = {
      run_s: floatNullable("t_run_s"),
      planner_round_s: floatNullable("t_planner_round_s"),
      request_s: floatNullable("t_request_s"),
    };
    for (const k of ["finalize_reserve_s", "tool_s", "run_wait_s"]) {
      const v = floatOpt(`t_${k}`);
      if (v !== undefined && !Number.isNaN(v)) timeouts[k] = v;
    }

    let requiredWork: Record<string, unknown> | undefined;
    const rawReqWork = str("required_work");
    if (rawReqWork) {
      try {
        requiredWork = JSON.parse(rawReqWork) as Record<string, unknown>;
      } catch {
        setError("required_work는 올바른 JSON 객체여야 합니다.");
        return;
      }
    }

    let criteria: Record<string, unknown> | undefined;
    const rawCriteria = str("criteria");
    if (!autoCriteria && rawCriteria) {
      try {
        criteria = JSON.parse(rawCriteria) as Record<string, unknown>;
      } catch {
        setError("criteria는 올바른 JSON 객체여야 합니다.");
        return;
      }
    }

    const jobId = isEdit ? job!.job_id : str("job_id");
    const payload: Record<string, unknown> = {
      schema_version: "experiment-1",
      name: str("name") || jobId,
      objective: str("objective"),
      target: {
        base_url: str("base_url"),
        allowed_hosts: allowedHosts,
      },
      budgets,
      loop,
      timeouts,
    };
    if (!isEdit) payload.job_id = jobId;
    const providerId = str("provider_id");
    if (providerId) payload.provider_id = providerId;
    const plannerProviderId = str("planner_provider_id");
    if (plannerProviderId) payload.planner_provider_id = plannerProviderId;
    const workerProviderId = str("worker_provider_id");
    if (workerProviderId) payload.worker_provider_id = workerProviderId;
    const profileProviderIds = buildWorkerProfileProviderIds(
      [...fd.entries()]
        .filter(([key]) => key.startsWith(PROFILE_FIELD_PREFIX))
        .map(([key, value]) => [key.slice(PROFILE_FIELD_PREFIX.length), String(value)] as const),
    );
    if (profileProviderIds) payload.worker_profile_provider_ids = profileProviderIds;
    const outputSubdir = str("output_subdir");
    if (outputSubdir) payload.output_subdir = outputSubdir;
    if (requiredWork && Object.keys(requiredWork).length > 0) payload.required_work = requiredWork;
    payload.auto_criteria = autoCriteria;
    if (!autoCriteria && criteria && Object.keys(criteria).length > 0) payload.criteria = criteria;

    if (useAuthHeader) {
      payload.auth_header = {
        name: str("auth_name"),
        value_env: str("auth_value_env"),
      };
    }
    if (useFileDownload) {
      const markers = str("fd_markers")
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);
      payload.file_download = {
        target_path: str("fd_target_path"),
        max_depth: intOpt("fd_max_depth") ?? 4,
        expected_markers: markers,
      };
    }
    if (useSqlmap) {
      const methods = [sqlmapGet ? "GET" : "", sqlmapPost ? "POST" : ""].filter(Boolean);
      payload.private_tools = {
        sqlmap_sqli_scan: {
          approval_url: str("sm_approval_url"),
          methods,
          max_requests: intOpt("sm_max_requests") ?? 40,
          timeout_s: floatOpt("sm_timeout_s") ?? 540,
          max_calls: intOpt("sm_max_calls") ?? 1,
        },
      };
    }

    setSaving(true);
    try {
      const url = isEdit ? `/api/harness/jobs/${encodeURIComponent(jobId)}` : "/api/harness/jobs";
      const res = await fetch(url, {
        method: isEdit ? "PUT" : "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "omit",
        body: JSON.stringify(payload),
      });
      const json = (await res.json().catch(() => null)) as { error?: { message?: string } } | null;
      if (!res.ok) {
        setError(json?.error?.message ?? `저장 실패 (${res.status})`);
        return;
      }
      setOpen(false);
      onSaved(jobId);
    } catch {
      setError("실험 설정을 저장하지 못했습니다.");
    } finally {
      setSaving(false);
    }
  }

  const fd = job?.file_download as { target_path?: string; max_depth?: number; expected_markers?: string[] } | null;
  const overrideRows = profileOverrideRows(job, workerProfiles, providers);
  const sm = job?.private_tools?.sqlmap_sqli_scan as
    | { approval_url?: string; max_requests?: number; timeout_s?: number; max_calls?: number }
    | undefined;

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button size="sm" variant={isEdit ? "outline" : "default"}>
          {isEdit ? <PencilIcon /> : <PlusIcon />}
          {isEdit ? "선택 작업 편집" : "새 실험 설정"}
        </Button>
      </SheetTrigger>
      <SheetContent className="overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-2xl">
        <SheetHeader className="wrap-anywhere pr-14">
          <SheetTitle className="wrap-anywhere">
            {isEdit ? `실험 설정 편집 (${job!.job_id})` : "새 실험 설정 (experiment-1)"}
          </SheetTitle>
          <SheetDescription>
            CLI `run-plan`과 동일한 `experiment-1` 스키마를 검증해 `experiments/*.json`에 저장합니다.
          </SheetDescription>
        </SheetHeader>
        <form id={formId} onSubmit={save} className="grid gap-4 px-4 py-2">
          {error && (
            <Alert variant="destructive">
              <AlertTitle>설정 검증 오류</AlertTitle>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <FieldGroup className="min-w-0 wrap-anywhere [&_[data-slot=field-label]]:block [&_[data-slot=field]]:min-w-0">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {!isEdit && (
                <Field>
                  <FieldLabel htmlFor={`${formId}-jid`}>작업 파일 ID (`experiments/&lt;id&gt;.json`)</FieldLabel>
                  <Input
                    id={`${formId}-jid`}
                    name="job_id"
                    placeholder="local-check"
                    pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
                    required
                  />
                </Field>
              )}
              <Field>
                <FieldLabel htmlFor={`${formId}-name`}>실험 이름 (`name`)</FieldLabel>
                <Input
                  id={`${formId}-name`}
                  name="name"
                  defaultValue={job?.name ?? ""}
                  placeholder="local-check"
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor={`${formId}-pid`}>LLM 제공자 (`provider_file`)</FieldLabel>
                <NativeSelect id={`${formId}-pid`} name="provider_id" defaultValue={job?.provider_id ?? ""}>
                  <NativeSelectOption value="">환경변수 (LLM_PROVIDER_FILE)</NativeSelectOption>
                  {providers.map((p) => (
                    <NativeSelectOption key={p.provider_id} value={p.provider_id}>
                      {p.provider_id} ({p.model})
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </Field>
              {(
                [
                  ["planner", "플래너 제공자 (`planner_provider_file`)", job?.planner_provider_id],
                  ["worker", "워커 제공자 (`worker_provider_file`)", job?.worker_provider_id],
                ] as const
              ).map(([role, label, current]) => (
                <Field key={role}>
                  <FieldLabel htmlFor={`${formId}-${role}-pid`}>{label}</FieldLabel>
                  <NativeSelect id={`${formId}-${role}-pid`} name={`${role}_provider_id`} defaultValue={current ?? ""}>
                    <NativeSelectOption value="">기본 제공자 사용</NativeSelectOption>
                    {providers.map((p) => (
                      <NativeSelectOption key={p.provider_id} value={p.provider_id}>
                        {p.provider_id} ({p.model})
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                </Field>
              ))}
              <Field>
                <FieldLabel htmlFor={`${formId}-out`}>출력 하위 폴더 (`output.dir`)</FieldLabel>
                <Input
                  id={`${formId}-out`}
                  name="output_subdir"
                  defaultValue={job?.output_subdir ?? ""}
                  placeholder="runs/experiments/<subdir>"
                />
              </Field>
            </div>

            <details className="rounded-md border p-3" open={overrideRows.some((row) => row.current !== "")}>
              <summary className="cursor-pointer font-medium text-sm">워커 프로필별 제공자 오버라이드 (선택)</summary>
              <div className="mt-3 grid gap-3">
                {workerProfiles === null && (
                  <p className="text-muted-foreground text-xs">프로필 목록을 불러오지 못했습니다.</p>
                )}
                {overrideRows.length === 0 && workerProfiles !== null && (
                  <p className="text-muted-foreground text-xs">워커 프로필이 없습니다.</p>
                )}
                {overrideRows.map((row) => (
                  <Field key={row.profileId}>
                    <FieldLabel htmlFor={`${formId}-wpp-${row.profileId}`}>
                      {row.profileId}
                      {row.deleted && " (삭제된 프로필 — 해제 필요)"}
                    </FieldLabel>
                    <NativeSelect
                      id={`${formId}-wpp-${row.profileId}`}
                      name={`${PROFILE_FIELD_PREFIX}${row.profileId}`}
                      defaultValue={row.current}
                    >
                      <NativeSelectOption value="">기본 워커 제공자 사용</NativeSelectOption>
                      {row.missingOption && (
                        <NativeSelectOption value={row.missingOption.value}>
                          {row.missingOption.label}
                        </NativeSelectOption>
                      )}
                      {providers.map((p) => (
                        <NativeSelectOption key={p.provider_id} value={p.provider_id}>
                          {p.provider_id} ({p.model})
                        </NativeSelectOption>
                      ))}
                    </NativeSelect>
                    {row.external && <FieldDescription>외부 경로 — 저장하면 제거됨</FieldDescription>}
                    {DOCUMENT_PROFILES.has(row.profileId) && (
                      <FieldDescription>첨부 문서 내용이 이 제공자로 전송됩니다</FieldDescription>
                    )}
                  </Field>
                ))}
              </div>
            </details>

            <Field>
              <FieldLabel htmlFor={`${formId}-obj`}>목표 (`objective`)</FieldLabel>
              <Textarea
                id={`${formId}-obj`}
                name="objective"
                rows={3}
                defaultValue={job?.objective ?? "Discover endpoints on {base_url} and audit security headers."}
                required
              />
            </Field>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor={`${formId}-url`}>대상 URL (`target.base_url`)</FieldLabel>
                <Input
                  id={`${formId}-url`}
                  name="base_url"
                  defaultValue={job?.target.base_url ?? "http://127.0.0.1:8080/"}
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor={`${formId}-hosts`}>허용 호스트 (`target.allowed_hosts`, 쉼표/줄바꿈)</FieldLabel>
                <Textarea
                  id={`${formId}-hosts`}
                  name="allowed_hosts"
                  rows={2}
                  defaultValue={job?.target.allowed_hosts.join("\n") ?? "127.0.0.1:8080"}
                  required
                />
              </Field>
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <h3 className="font-medium text-sm">예산 (`budgets`)</h3>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {[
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
                ].map(([key, defVal]) => (
                  <Field key={String(key)}>
                    <FieldLabel htmlFor={`${formId}-b-${key}`} className="text-xs">
                      {key}
                    </FieldLabel>
                    <Input
                      id={`${formId}-b-${key}`}
                      name={`b_${key}`}
                      type="number"
                      defaultValue={String(job?.budgets?.[String(key)] ?? defVal)}
                    />
                  </Field>
                ))}
              </div>
              <label className="flex items-center gap-2 text-xs">
                <Checkbox
                  checked={stopOnWorkerFailure}
                  onCheckedChange={(checked) => setStopOnWorkerFailure(checked === true)}
                />
                <span>stop_on_worker_failure</span>
              </label>
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <h3 className="font-medium text-sm">워커 루프 (`loop`)</h3>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {[
                  ["max_steps", 6],
                  ["max_tool_calls", 10],
                  ["repeat_call_limit", 3],
                  ["max_truncated_retries", 2],
                  ["stop_after_findings", 0],
                ].map(([key, defVal]) => (
                  <Field key={String(key)}>
                    <FieldLabel htmlFor={`${formId}-l-${key}`} className="text-xs">
                      {key}
                    </FieldLabel>
                    <Input
                      id={`${formId}-l-${key}`}
                      name={`l_${key}`}
                      type="number"
                      defaultValue={String(job?.loop?.[String(key)] ?? defVal)}
                    />
                  </Field>
                ))}
              </div>
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <h3 className="font-medium text-sm">시간 제한 (`timeouts`, 초)</h3>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {[
                  ["run_s", 600],
                  ["planner_round_s", 120],
                  ["request_s", 90],
                  ["finalize_reserve_s", 90],
                  ["tool_s", 15],
                  ["run_wait_s", ""],
                ].map(([key, defVal]) => (
                  <Field key={String(key)}>
                    <FieldLabel htmlFor={`${formId}-t-${key}`} className="text-xs">
                      {key}
                    </FieldLabel>
                    <Input
                      id={`${formId}-t-${key}`}
                      name={`t_${key}`}
                      type="number"
                      step="any"
                      placeholder={key === "run_wait_s" ? "자동(run_s+60)" : "null"}
                      defaultValue={
                        (key === "run_s" || key === "planner_round_s" || key === "request_s") &&
                        job?.timeouts?.[key] === null
                          ? ""
                          : String(job?.timeouts?.[String(key)] ?? defVal)
                      }
                    />
                  </Field>
                ))}
              </div>
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <label className="flex items-center gap-2 font-medium text-sm">
                <Checkbox checked={useAuthHeader} onCheckedChange={(checked) => setUseAuthHeader(checked === true)} />
                <span>인증 헤더 선언 (`auth_header`)</span>
              </label>
              {useAuthHeader && (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor={`${formId}-auth-name`} className="text-xs">
                      헤더 이름 (`name`)
                    </FieldLabel>
                    <Input
                      id={`${formId}-auth-name`}
                      name="auth_name"
                      defaultValue={job?.auth_header?.name ?? "Authorization"}
                      required
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor={`${formId}-auth-env`} className="text-xs">
                      환경변수 이름 (`value_env`)
                    </FieldLabel>
                    <Input
                      id={`${formId}-auth-env`}
                      name="auth_value_env"
                      defaultValue={job?.auth_header?.value_env ?? "LAB_AUTH_HEADER"}
                      required
                    />
                  </Field>
                </div>
              )}
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <label className="flex items-center gap-2 font-medium text-sm">
                <Checkbox
                  checked={useFileDownload}
                  onCheckedChange={(checked) => setUseFileDownload(checked === true)}
                />
                <span>파일 다운로드 탐색 프로필 (`file_download`)</span>
              </label>
              {useFileDownload && (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor={`${formId}-fd-path`} className="text-xs">
                      target_path
                    </FieldLabel>
                    <Input
                      id={`${formId}-fd-path`}
                      name="fd_target_path"
                      defaultValue={fd?.target_path ?? "/etc/passwd"}
                      required
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor={`${formId}-fd-depth`} className="text-xs">
                      max_depth (1..6)
                    </FieldLabel>
                    <Input
                      id={`${formId}-fd-depth`}
                      name="fd_max_depth"
                      type="number"
                      min="1"
                      max="6"
                      defaultValue={fd?.max_depth ?? 4}
                    />
                  </Field>
                  <Field className="sm:col-span-2">
                    <FieldLabel htmlFor={`${formId}-fd-markers`} className="text-xs">
                      expected_markers (쉼표/줄바꿈)
                    </FieldLabel>
                    <Textarea
                      id={`${formId}-fd-markers`}
                      name="fd_markers"
                      rows={2}
                      defaultValue={Array.isArray(fd?.expected_markers) ? fd.expected_markers.join("\n") : ""}
                    />
                  </Field>
                </div>
              )}
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <label className="flex items-center gap-2 font-medium text-sm">
                <Checkbox checked={useSqlmap} onCheckedChange={(checked) => setUseSqlmap(checked === true)} />
                <span>비공개 도구 (`private_tools.sqlmap_sqli_scan`)</span>
              </label>
              {useSqlmap && (
                <div className="grid gap-2">
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor={`${formId}-sm-url`} className="text-xs">
                        approval_url
                      </FieldLabel>
                      <Input
                        id={`${formId}-sm-url`}
                        name="sm_approval_url"
                        defaultValue={sm?.approval_url ?? "http://127.0.0.1:8080/*"}
                        required
                      />
                    </Field>
                    <div className="flex items-end gap-4 pb-2 text-xs">
                      <label className="flex items-center gap-1.5">
                        <Checkbox checked={sqlmapGet} onCheckedChange={(c) => setSqlmapGet(c === true)} />
                        <span>GET</span>
                      </label>
                      <label className="flex items-center gap-1.5">
                        <Checkbox checked={sqlmapPost} onCheckedChange={(c) => setSqlmapPost(c === true)} />
                        <span>POST</span>
                      </label>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                    <Field>
                      <FieldLabel htmlFor={`${formId}-sm-requests`} className="text-xs">
                        max_requests
                      </FieldLabel>
                      <Input
                        id={`${formId}-sm-requests`}
                        name="sm_max_requests"
                        type="number"
                        defaultValue={sm?.max_requests ?? 40}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor={`${formId}-sm-timeout`} className="text-xs">
                        timeout_s
                      </FieldLabel>
                      <Input
                        id={`${formId}-sm-timeout`}
                        name="sm_timeout_s"
                        type="number"
                        step="any"
                        defaultValue={sm?.timeout_s ?? 540}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor={`${formId}-sm-calls`} className="text-xs">
                        max_calls
                      </FieldLabel>
                      <Input
                        id={`${formId}-sm-calls`}
                        name="sm_max_calls"
                        type="number"
                        defaultValue={sm?.max_calls ?? 1}
                      />
                    </Field>
                  </div>
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor={`${formId}-reqwork`}>required_work (JSON, 선택)</FieldLabel>
                <Textarea
                  id={`${formId}-reqwork`}
                  name="required_work"
                  rows={2}
                  defaultValue={
                    job?.required_work && Object.keys(job.required_work).length > 0
                      ? JSON.stringify(job.required_work, null, 2)
                      : ""
                  }
                  placeholder='{"intent-id": ["tool_name"]}'
                />
              </Field>
              <Field>
                <FieldLabel htmlFor={`${formId}-criteria`}>criteria (JSON, 선택)</FieldLabel>
                <label className="flex items-center gap-2 text-xs mb-1">
                  <Checkbox checked={autoCriteria} onCheckedChange={(checked) => setAutoCriteria(checked === true)} />
                  <span>기준 자동 생성 (auto_criteria)</span>
                </label>
                <Textarea
                  id={`${formId}-criteria`}
                  name="criteria"
                  rows={2}
                  disabled={autoCriteria}
                  defaultValue={job?.criteria ? JSON.stringify(job.criteria, null, 2) : ""}
                  placeholder='{"rules": [...]}'
                />
                <FieldDescription>
                  `auto_criteria`를 켜면 실행 시 `evidence-inventory-v1` 기준을 자동 적용하며, 명시적 `criteria`는 함께
                  설정할 수 없습니다.
                </FieldDescription>
              </Field>
            </div>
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
