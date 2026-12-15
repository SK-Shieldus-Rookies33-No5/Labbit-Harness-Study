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
  CHECKLIST_TARGET_KINDS,
  type ChecklistPdfOption,
  type ChecklistTargetKind,
  CONTEXT_MODE_LABELS,
  CONTEXT_MODES,
  type ContextMode,
  type HarnessJobSummary,
  type HarnessProviderSummary,
  isChecklistTargetKind,
  isContextMode,
  profileOverrideRows,
  routeIssueLines,
} from "@/lib/harness-jobs";
import {
  BUDGET_FIELDS,
  buildJobSavePayload,
  GUARD_CONFLICT_MESSAGES,
  initialProviderSelections,
  initialSheetState,
  LOOP_FIELDS,
  NULLABLE_TIMEOUTS,
  PROFILE_FIELD_PREFIX,
  providerSelectOptions,
  type SheetState,
  sheetFieldDefaults,
  sqlmapIsDormant,
  TIMEOUT_FIELDS,
} from "@/lib/job-sheet";
import {
  SCAN_PROFILES,
  type ScanProfileId,
  workerScopeDisplay,
  workerScopeOf,
} from "@/lib/scan-profiles";
import type { WorkerGroup, WorkerProfile } from "@/lib/worker-profiles";

const DOCUMENT_PROFILES = new Set(["document_summary", "document_comparison"]);

const budgetLabels: Record<string, string> = {
  max_rounds: "최대 탐색 회차",
  max_intents_per_round: "회차당 최대 작업 수",
  max_total_intents: "전체 최대 작업 수",
  max_total_steps: "전체 최대 단계 수",
  max_total_tool_calls: "전체 최대 도구 호출 수",
  min_intent_steps: "작업당 최소 단계 수",
  min_intent_tool_calls: "작업당 최소 도구 호출 수",
  max_concurrency: "동시 실행 작업 수",
  max_no_progress_rounds: "진전 없을 때 중단 회차",
  max_planner_steps_per_round: "회차당 계획 단계 수",
  max_planner_tool_calls_per_round: "회차당 계획 도구 호출 수",
  max_permission_revisions: "권한 요청 수정 횟수",
};

const loopLabels: Record<string, string> = {
  max_steps: "워커당 최대 단계",
  max_tool_calls: "워커당 최대 도구 호출",
  repeat_call_limit: "동일 도구 호출 반복 제한",
  max_truncated_retries: "응답 잘림 재시도 횟수",
  stop_after_findings: "발견 건수 중단 기준 (0이면 사용 안 함)",
};

const timeoutLabels: Record<string, string> = {
  run_s: "전체 점검 시간 (초)",
  planner_round_s: "회차별 계획 시간 (초)",
  request_s: "요청 처리 시간 (초)",
  finalize_reserve_s: "최종 정리 예약 시간 (초)",
  tool_s: "도구 호출 제한 시간 (초)",
  run_wait_s: "실행 대기 제한 시간 (초)",
};

export function ExperimentConfigSheet({
  job,
  providers,
  providersUnavailable = false,
  workerProfiles,
  workerGroups = null,
  checklistPdfs = [],
  onSaved,
  startOpen = false,
}: {
  job?: HarnessJobSummary;
  providers: HarnessProviderSummary[];
  /** The provider catalog could not be loaded; declared selections are kept as they are. */
  providersUnavailable?: boolean;
  workerProfiles: WorkerProfile[] | null;
  /** Loaded task-nature groups (empty groups included); null when unknown. */
  workerGroups?: WorkerGroup[] | null;
  /** Safe relative checklist PDF options discovered by the jobs server. */
  checklistPdfs?: ChecklistPdfOption[];
  onSaved: (savedJobId: string) => void;
  startOpen?: boolean;
}) {
  const isEdit = Boolean(job);
  // "제한 없음"은 worker_profiles 를 생략한 경우뿐이다. 체크박스로 표현할 수 없는 명시 목록은 읽기 전용.
  const scope = workerScopeOf(job?.worker_profiles);
  const scopeDisplay = workerScopeDisplay(job?.worker_profiles, job?.worker_profiles_resolved);
  const scopeReadOnly = isEdit && scope.kind === "explicit";
  const unrestrictedEdit = isEdit && scope.kind === "unrestricted";
  const routeLines = isEdit ? routeIssueLines(job) : [];
  const routesBlocked = routeLines.length > 0;
  const outputCustom = isEdit && Boolean(job?.edit_guards?.output_custom);
  const privateToolsCustom = isEdit && Boolean(job?.edit_guards?.private_tools_custom);
  const hadFileDownload = isEdit && Boolean(job?.file_download);
  const hadWritePolicy = isEdit && Boolean(job?.coverage_unlock?.write_policy);
  const hadChecklistPdf = isEdit && Boolean(job?.checklist_pdf);
  const hadContractChecks = isEdit && Boolean(job?.contract_checks);
  const hasCustomCompletionRules = Boolean(job && (
    job.has_criteria && !job.auto_criteria
  ));
  const [open, setOpen] = React.useState(startOpen);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const formId = React.useId();
  // 시트를 연 시점의 상태. revision 은 열 때만 갱신한다(폴링으로 job 이 바뀌어도 유지).
  const [state, setState] = React.useState<SheetState>(() => initialSheetState(job));
  const [checklistPath, setChecklistPath] = React.useState<string>(() => job?.checklist_pdf?.path ?? "");
  const [providerSelections, setProviderSelections] = React.useState<Record<string, string>>(
    () => initialProviderSelections(job, workerProfiles, providers, workerGroups),
  );
  const patch = (next: Partial<SheetState>) => setState((current) => ({ ...current, ...next }));
  const {
    scanProfiles, scanProfilesTouched, useAuthHeader, useFileDownload, replaceFileDownload,
    useXssBrowser, confirmRepeatSafeGet, xssScopeMode, xssLocalSignerStatus,
    useSqlmap, sqlmapGet, sqlmapPost,
    stopOnWorkerFailure, contextMode, coreCompat,
    useWritePolicy, replaceWritePolicy,
    useChecklistPdf, checklistTargetKind,
    useContractChecks, replaceContractChecks,
    autoCriteria, coverageBola,
  } = state;
  const setUseAuthHeader = (v: boolean) => patch({ useAuthHeader: v });
  const setUseFileDownload = (v: boolean) => patch({ useFileDownload: v });
  const setUseXssBrowser = (v: boolean) => patch({ useXssBrowser: v, xssBrowserTouched: true });
  const setConfirmRepeatSafeGet = (v: boolean) => patch({ confirmRepeatSafeGet: v, xssBrowserTouched: true });
  const setXssScopeMode = (v: "exact" | "origin") => patch({ xssScopeMode: v, xssBrowserTouched: true });
  const setXssLocalSignerStatus = (v: boolean) => patch({ xssLocalSignerStatus: v, xssBrowserTouched: true });
  const setReplaceFileDownload = (v: boolean) => patch({ replaceFileDownload: v });
  const setUseSqlmap = (v: boolean) => patch({ useSqlmap: v, sqlmapTouched: true });
  const setSqlmapGet = (v: boolean) => patch({ sqlmapGet: v, sqlmapTouched: true });
  const setSqlmapPost = (v: boolean) => patch({ sqlmapPost: v, sqlmapTouched: true });
  const setStopOnWorkerFailure = (v: boolean) => patch({ stopOnWorkerFailure: v });
  const setContextMode = (v: ContextMode) => patch({ contextMode: v });
  const setCoreCompat = (v: boolean) => patch({ coreCompat: v, coreCompatTouched: true });
  const setUseWritePolicy = (v: boolean) => patch({ useWritePolicy: v });
  const setReplaceWritePolicy = (v: boolean) => patch({ replaceWritePolicy: v });
  const setUseChecklistPdf = (v: boolean) => patch({ useChecklistPdf: v, checklistPdfTouched: true });
  const setChecklistTargetKind = (v: ChecklistTargetKind) =>
    patch({ checklistTargetKind: v, checklistPdfTouched: true });
  const setUseContractChecks = (v: boolean) => patch({ useContractChecks: v });
  const setReplaceContractChecks = (v: boolean) => patch({ replaceContractChecks: v });
  const setAutoCriteria = (v: boolean) => patch({ autoCriteria: v });
  const setCoverageBola = (v: boolean) => patch({ coverageBola: v });
  const hasSqliCoverage = Boolean(job?.coverage_checks?.sqli);

  function toggleScanProfile(id: ScanProfileId, checked: boolean) {
    setState((current) => ({
      ...current,
      scanProfilesTouched: true,
      scanProfiles: SCAN_PROFILES
        .filter((profile) => profile.id === id ? checked : current.scanProfiles.includes(profile.id))
        .map((profile) => profile.id),
    }));
  }

  // biome-ignore lint/correctness/useExhaustiveDependencies: Catalog polling must not overwrite edits in an open sheet.
  React.useEffect(() => {
    if (!open) return;
    setError(null);
    setState(initialSheetState(job));
    setChecklistPath(job?.checklist_pdf?.path ?? "");
    setProviderSelections(initialProviderSelections(job, workerProfiles, providers, workerGroups));
  }, [open, job?.job_id]);

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    const form = new FormData(event.currentTarget);
    const result = buildJobSavePayload({
      job,
      state,
      value: (key) => String(form.get(key) ?? ""),
      entries: [...form.entries()].map(([key, v]) => [key, String(v)] as const),
      newJobId: () =>
        `scan-${Date.now().toString(36)}-${Array.from(crypto.getRandomValues(new Uint8Array(3)),
          (byte) => byte.toString(16).padStart(2, "0")).join("")}`,
    });
    if (!result.ok) {
      setError(result.error);
      return;
    }
    const { jobId, payload } = result;

    setSaving(true);
    try {
      const url = isEdit ? `/api/harness/jobs/${encodeURIComponent(jobId)}` : "/api/harness/jobs";
      const res = await fetch(url, {
        method: isEdit ? "PUT" : "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "omit",
        body: JSON.stringify(payload),
      });
      const json = (await res.json().catch(() => null)) as { error?: { code?: string; message?: string } } | null;
      if (!res.ok) {
        if (json?.error?.code === "job_conflict") {
          setError("다른 곳에서 이 설정이 변경되었습니다. 시트를 닫고 다시 열어 최신 설정을 불러온 뒤 저장해 주세요.");
          return;
        }
        const guardMessage = GUARD_CONFLICT_MESSAGES[json?.error?.code ?? ""];
        if (guardMessage) {
          setError(guardMessage);
          return;
        }
        setError(json?.error?.message ?? `저장 실패 (${res.status})`);
        return;
      }
      setOpen(false);
      onSaved(jobId);
    } catch {
      setError("점검 설정을 저장하지 못했습니다.");
    } finally {
      setSaving(false);
    }
  }

  const defaults = sheetFieldDefaults(job, workerProfiles, providers, workerGroups);
  // Provider selects are controlled and keep the value captured at open (or the operator's
  // choice) whatever the catalog does afterwards; options always include the current value.
  const selectionOf = (name: string, fallback = "") => providerSelections[name] ?? defaults[name] ?? fallback;
  const select = (name: string, value: string) =>
    setProviderSelections((current) => ({ ...current, [name]: value }));
  const sqlmapDormant = sqlmapIsDormant(job);

  const fd = job?.file_download as { max_depth?: number } | null;
  const overrideRows = profileOverrideRows(job, workerProfiles, providers, workerGroups);

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button size="sm" variant={isEdit ? "outline" : "default"}>
          {isEdit ? <PencilIcon /> : <PlusIcon />}
          {isEdit ? "선택 설정 편집" : "새 점검 시작"}
        </Button>
      </SheetTrigger>
      <SheetContent className="overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-2xl">
        <SheetHeader className="wrap-anywhere pr-14">
          <SheetTitle className="wrap-anywhere">
            {isEdit ? `점검 설정 편집 (${job!.job_id})` : "새 점검 설정"}
          </SheetTitle>
          <SheetDescription>
            대상과 점검 유형을 선택해 저장하세요. 저장 후 작업 화면에서 점검 시작 버튼을 누르면 실행됩니다.
          </SheetDescription>
        </SheetHeader>
        <form id={formId} onSubmit={save} className="grid gap-4 px-4 py-2">
          {error && (
            <Alert variant="destructive">
              <AlertTitle>설정 검증 오류</AlertTitle>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          {routesBlocked && (
            <Alert variant="destructive">
              <AlertTitle>이 설정은 화면에서 저장할 수 없습니다</AlertTitle>
              <AlertDescription>
                <p>
                  선언된 모델 경로를 제공자 목록으로 표현할 수 없어, 저장하면 다른 모델로 바뀌거나 오버라이드가 사라질 수
                  있습니다. 실험 파일을 직접 수정하세요.
                </p>
                <ul className="mt-1 list-disc pl-4">
                  {routeLines.map((line) => <li key={line}>{line}</li>)}
                </ul>
              </AlertDescription>
            </Alert>
          )}
          <FieldGroup className="min-w-0 wrap-anywhere [&_[data-slot=field-label]]:block [&_[data-slot=field]]:min-w-0">
            <p className="text-sm font-medium text-primary">1. 기본 정보</p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor={`${formId}-name`}>점검 이름</FieldLabel>
                <Input
                  id={`${formId}-name`}
                  name="name"
                  defaultValue={defaults.name}
                  placeholder="bank-xss-check (비우면 자동 생성)"
                  pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
                  maxLength={64}
                />
                <FieldDescription>영문·숫자로 시작하고 영문·숫자·점·밑줄·하이픈만 사용할 수 있습니다.</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor={`${formId}-pid`}>LLM 제공자</FieldLabel>
                <NativeSelect
                  id={`${formId}-pid`}
                  name="provider_id"
                  value={selectionOf("provider_id")}
                  onChange={(event) => select("provider_id", event.currentTarget.value)}
                >
                  {providerSelectOptions(selectionOf("provider_id"), providers, "환경변수 (LLM_PROVIDER_FILE)").map((option) => (
                    <NativeSelectOption key={option.value || "-"} value={option.value}>
                      {option.label}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
                {providersUnavailable && (
                  <FieldDescription className="text-amber-700 dark:text-amber-400">
                    제공자 목록을 불러오지 못했습니다. 선언된 제공자 선택은 바꾸지 않는 한 그대로 저장됩니다.
                  </FieldDescription>
                )}
                <FieldDescription>
                  제공자 설정에서 모델과 주소를 선택합니다. API 키는 시스템 → LLM에서 제공자별로 입력합니다.
                </FieldDescription>
              </Field>
              {(
                [
                  ["planner", "플래너 제공자 (`planner_provider_file`)"],
                  ["worker", "워커 제공자 (`worker_provider_file`)"],
                ] as const
              ).map(([role, label]) => (
                <Field key={role}>
                  <FieldLabel htmlFor={`${formId}-${role}-pid`}>{label}</FieldLabel>
                  <NativeSelect
                    id={`${formId}-${role}-pid`}
                    name={`${role}_provider_id`}
                    value={selectionOf(`${role}_provider_id`)}
                    onChange={(event) => select(`${role}_provider_id`, event.currentTarget.value)}
                  >
                    {providerSelectOptions(selectionOf(`${role}_provider_id`), providers, "기본 제공자 사용").map((option) => (
                      <NativeSelectOption key={option.value || "-"} value={option.value}>
                        {option.label}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                </Field>
              ))}
              <Field>
                <FieldLabel htmlFor={`${formId}-judge-pid`}>Judge 제공자 (`judge_provider_file`)</FieldLabel>
                <NativeSelect
                  id={`${formId}-judge-pid`}
                  name="judge_provider_id"
                  value={selectionOf("judge_provider_id")}
                  onChange={(event) => select("judge_provider_id", event.currentTarget.value)}
                >
                  {providerSelectOptions(selectionOf("judge_provider_id"), providers, "사용 안 함 (Judge 비활성)").map((option) => (
                    <NativeSelectOption key={option.value || "-"} value={option.value}>
                      {option.label}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
                <FieldDescription>
                  선택한 경우에만 Layer 3 Judge가 이 제공자를 씁니다. 비워 두면 다른 제공자로 대체하지 않고 Judge를 끕니다.
                </FieldDescription>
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
                      {row.isGroup ? `그룹 기본값 · ${row.profileId.slice("group:".length)}` : row.profileId}
                      {row.deleted && (row.isGroup ? " (삭제된 그룹 — 해제 필요)" : " (삭제된 프로필 — 해제 필요)")}
                    </FieldLabel>
                    <NativeSelect
                      id={`${formId}-wpp-${row.profileId}`}
                      name={`${PROFILE_FIELD_PREFIX}${row.profileId}`}
                      value={selectionOf(`${PROFILE_FIELD_PREFIX}${row.profileId}`, row.current)}
                      onChange={(event) => select(`${PROFILE_FIELD_PREFIX}${row.profileId}`, event.currentTarget.value)}
                    >
                      {providerSelectOptions(
                        selectionOf(`${PROFILE_FIELD_PREFIX}${row.profileId}`, row.current),
                        providers,
                        "기본 워커 제공자 사용",
                      ).map((option) => (
                        <NativeSelectOption key={option.value || "-"} value={option.value}>
                          {option.label}
                        </NativeSelectOption>
                      ))}
                    </NativeSelect>
                    {row.external && <FieldDescription>외부 경로 — 이 화면에서 저장할 수 없음 (파일 직접 수정)</FieldDescription>}
                    {row.isGroup && (
                      <FieldDescription>이 그룹에 속한 선택된 모든 프로필에 적용됩니다. 프로필별 지정이 우선합니다.</FieldDescription>
                    )}
                    {row.viaGroup && <FieldDescription>그룹 기본값(group:{row.viaGroup})을 따릅니다.</FieldDescription>}
                    {DOCUMENT_PROFILES.has(row.profileId) && (
                      <FieldDescription>첨부 문서 내용이 이 제공자로 전송됩니다</FieldDescription>
                    )}
                  </Field>
                ))}
              </div>
            </details>

            <Field>
              <FieldLabel htmlFor={`${formId}-url`}>대상 URL</FieldLabel>
              <Input
                id={`${formId}-url`}
                name="base_url"
                type="url"
                placeholder="https://bank.ctype.cloud/"
                defaultValue={defaults.base_url}
                required
              />
              <FieldDescription>주소 끝의 #/ 경로는 자동으로 제거하고, 허용 호스트는 URL에서 설정합니다.</FieldDescription>
            </Field>

            <div className="grid gap-3 rounded-lg border p-4">
              <div>
                <h3 className="font-medium text-sm">2. 취약점 점검 유형</h3>
                <p className="text-muted-foreground text-xs">기본값은 4개 모두입니다. 선택한 유형의 워커만 실행합니다.</p>
                {unrestrictedEdit && !scanProfilesTouched && (
                  <p className="mt-2 text-xs text-amber-700 dark:text-amber-400">
                    {scopeDisplay.badge} · {scopeDisplay.note} 체크를 변경하면 선택한 유형으로 실행 범위가 좁혀집니다.
                  </p>
                )}
                {hasCustomCompletionRules && (
                  <p className="mt-2 text-xs text-amber-700 dark:text-amber-400">
                    점검 유형을 변경한다면 고급 설정의 완료 판정 기준도 확인하세요. 기존 규칙은 그대로 유지됩니다.
                  </p>
                )}
              </div>
              {scopeReadOnly ? (
                <div className="grid gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                  <p className="font-medium">
                    {scopeDisplay.badge} (읽기 전용 · {scopeDisplay.note})
                  </p>
                  <div className="flex flex-wrap gap-1.5" role="group" aria-label="선언된 워커 프로필">
                    {scopeDisplay.items.map((item) => (
                      <span key={item.id} className="rounded border bg-background px-1.5 py-0.5 font-mono">
                        {item.label}
                      </span>
                    ))}
                  </div>
                  {scopeDisplay.expandedTo && scopeDisplay.expandedTo.length > 0 && (
                    <p className="text-muted-foreground">
                      실행 프로필: <span className="font-mono">{scopeDisplay.expandedTo.join(", ")}</span>
                    </p>
                  )}
                  <p className="text-muted-foreground">
                    이 목록은 4개 점검 유형 선택으로 그대로 표현할 수 없어 이 화면에서 변경하지 않습니다. 저장해도 그대로
                    유지됩니다.
                  </p>
                </div>
              ) : (
              <>
              <label className="flex cursor-pointer items-center gap-2 rounded-md bg-muted/50 px-3 py-2 text-sm font-medium">
                <Checkbox
                  checked={scanProfiles.length === SCAN_PROFILES.length ? true : scanProfiles.length ? "indeterminate" : false}
                  onCheckedChange={(checked) => {
                    patch({
                      scanProfilesTouched: true,
                      scanProfiles: checked === true ? SCAN_PROFILES.map(({ id }) => id) : [],
                    });
                  }}
                />
                <span>전체 선택 ({SCAN_PROFILES.length}개)</span>
              </label>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {SCAN_PROFILES.map(({ id, label, description }) => (
                  <label key={id} className="flex cursor-pointer items-start gap-2 rounded-md border p-3">
                    <Checkbox
                      className="mt-0.5"
                      checked={scanProfiles.includes(id)}
                      onCheckedChange={(checked) => toggleScanProfile(id, checked === true)}
                    />
                    <span className="grid gap-0.5 text-sm">
                      <span className="font-medium">{label}</span>
                      <span className="text-xs text-muted-foreground">{description}</span>
                    </span>
                  </label>
                ))}
              </div>
              </>
              )}
              <p className="text-muted-foreground text-xs">파일 다운로드의 검증 대상 경로는 필요한 경우 아래 고급 설정에서 지정할 수 있습니다.</p>
            </div>

            <details className="rounded-lg border px-4 py-3">
              <summary className="cursor-pointer font-medium text-sm">고급 설정 (선택)</summary>
              <div className="mt-4 grid gap-3">
                {hasCustomCompletionRules && (
                  <p className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                    기존 완료 판정 기준과 필수 작업 조건이 선택한 점검 유형과 맞는지 확인하세요. 저장해도 자동으로 바뀌지 않습니다.
                  </p>
                )}
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {!isEdit && (
                    <Field>
                      <FieldLabel htmlFor={`${formId}-jid`}>설정 파일 이름</FieldLabel>
                      <Input
                        id={`${formId}-jid`}
                        name="job_id"
                        placeholder="비워두면 자동 생성"
                        pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
                      />
                    </Field>
                  )}
                  <Field>
                    <FieldLabel htmlFor={`${formId}-out`}>CLI 결과 폴더 (`output.dir`)</FieldLabel>
                    {outputCustom ? (
                      <p id={`${formId}-out`} className="rounded-md border bg-muted/40 px-3 py-2 text-xs">
                        사용자 지정 경로 — 이 화면에서 표시·변경할 수 없으며 저장해도 그대로 유지됩니다.
                      </p>
                    ) : (
                      <Input
                        id={`${formId}-out`}
                        name="output_subdir"
                        defaultValue={defaults.output_subdir}
                        placeholder="비워두면 설정 이름 사용"
                      />
                    )}
                    <FieldDescription>
                      CLI(run-experiment)로 실행할 때 쓰는 runs/experiments/&lt;이름&gt; 폴더입니다. 이 화면에서 시작한 실행은
                      이 값과 관계없이 UI 실행 저장소(runs/ui/&lt;실행 ID&gt;)에 저장됩니다.
                    </FieldDescription>
                  </Field>
                </div>
                <Field>
                  <FieldLabel htmlFor={`${formId}-obj`}>점검 목표</FieldLabel>
                  <Textarea
                    id={`${formId}-obj`}
                    name="objective"
                    rows={3}
                    defaultValue={defaults.objective}
                    placeholder="비워두면 선택한 점검 유형에 맞춰 자동 생성"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor={`${formId}-hosts`}>추가 허용 호스트</FieldLabel>
                  <Textarea
                    id={`${formId}-hosts`}
                    name="allowed_hosts"
                    rows={2}
                    defaultValue={defaults.allowed_hosts}
                    placeholder="비워두면 대상 URL의 호스트 사용"
                  />
                  <FieldDescription>여러 호스트는 쉼표 또는 줄바꿈으로 구분합니다.</FieldDescription>
                </Field>

                <div className="grid gap-3 rounded-md border p-3">
                  <label className="flex items-center gap-2 text-sm font-medium">
                    <Checkbox checked={useXssBrowser} onCheckedChange={(checked) => setUseXssBrowser(checked === true)} />
                    브라우저로 XSS 실행 관찰
                  </label>
                  <p className="text-muted-foreground text-xs">
                    서버에서 별도로 허용한 경우에만 실행됩니다. 관찰할 GET 주소와 정적 파일 경로를 정확히 지정해야 합니다.
                  </p>
                  {useXssBrowser && (
                    <>
                      <Field>
                        <FieldLabel htmlFor={`${formId}-xss-targets`}>반복 실행해도 안전한 GET 대상 URL</FieldLabel>
                        <Textarea
                          id={`${formId}-xss-targets`}
                          name="xss_browser_targets"
                          rows={3}
                          defaultValue={defaults.xss_browser_targets}
                          placeholder="https://example.test/"
                        />
                        <FieldDescription>같은 출처의 정확한 URL을 줄마다 하나씩 입력하세요. 검색 조건과 # 경로는 제외합니다.</FieldDescription>
                      </Field>
                      <Field>
                        <FieldLabel htmlFor={`${formId}-xss-static`}>필요한 정적 파일 경로</FieldLabel>
                        <Textarea
                          id={`${formId}-xss-static`}
                          name="xss_browser_static_paths"
                          rows={3}
                          defaultValue={defaults.xss_browser_static_paths}
                          placeholder="/assets/app.js"
                        />
                        <FieldDescription>스크립트·스타일·이미지 등 정확한 경로만 허용합니다. 비우면 대상 URL만 브라우저에서 읽습니다.</FieldDescription>
                      </Field>
                      <Field>
                        <FieldLabel htmlFor={`${formId}-xss-query`}>반복 실행해도 안전한 쿼리 GET 경로</FieldLabel>
                        <Textarea
                          id={`${formId}-xss-query`}
                          name="xss_browser_query_paths"
                          rows={2}
                          defaultValue={defaults.xss_browser_query_paths}
                          placeholder="/api/search keyword,page"
                        />
                        <FieldDescription>한 줄에 정확한 경로와 허용할 파라미터 이름을 입력하세요. 다른 이름의 쿼리는 차단합니다.</FieldDescription>
                      </Field>
                      <Field>
                        <FieldLabel htmlFor={`${formId}-xss-external`}>외부 스타일·폰트 HTTPS 출처 (선택)</FieldLabel>
                        <Textarea
                          id={`${formId}-xss-external`}
                          name="xss_browser_external_origins"
                          rows={2}
                          defaultValue={defaults.xss_browser_external_origins}
                          placeholder={"https://fonts.googleapis.com\nhttps://fonts.gstatic.com"}
                        />
                        <FieldDescription>최대 4개의 정확한 HTTPS 출처를 줄마다 하나씩 입력합니다. 해당 출처의 스타일시트와 폰트 GET만 허용합니다.</FieldDescription>
                      </Field>
                      <label className="flex items-start gap-2 text-sm">
                        <Checkbox
                          className="mt-0.5"
                          checked={confirmRepeatSafeGet}
                          onCheckedChange={(checked) => setConfirmRepeatSafeGet(checked === true)}
                        />
                        입력한 대상 URL과 쿼리 GET 경로는 브라우저가 다시 요청해도 상태 변경이 없음을 확인했습니다.
                      </label>
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        <Field>
                          <FieldLabel htmlFor={`${formId}-xss-scope`} className="text-xs">
                            브라우저 관찰 범위 (`scope_mode`)
                          </FieldLabel>
                          <NativeSelect
                            id={`${formId}-xss-scope`}
                            value={xssScopeMode}
                            onChange={(event) => {
                              const next = event.currentTarget.value;
                              if (next === "exact" || next === "origin") setXssScopeMode(next);
                            }}
                          >
                            <NativeSelectOption value="exact">지정 URL만 (exact)</NativeSelectOption>
                            <NativeSelectOption value="origin">대상 출처 전체 (origin)</NativeSelectOption>
                          </NativeSelect>
                        </Field>
                        <label className="flex items-center gap-2 pt-4 text-xs">
                          <Checkbox
                            checked={xssLocalSignerStatus}
                            onCheckedChange={(checked) => setXssLocalSignerStatus(checked === true)}
                          />
                          <span>로컬 서명기 상태 확인 (`local_signer_status`)</span>
                        </label>
                      </div>
                    </>
                  )}
                </div>

            <div className="rounded-md border p-3 grid gap-2">
              <h3 className="font-medium text-sm">점검 작업량 제한</h3>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {BUDGET_FIELDS.map(([key]) => (
                  <Field key={String(key)}>
                    <FieldLabel htmlFor={`${formId}-b-${key}`} className="text-xs">
                      {budgetLabels[String(key)]}
                    </FieldLabel>
                    <Input
                      id={`${formId}-b-${key}`}
                      name={`b_${key}`}
                      type="number"
                      defaultValue={defaults[`b_${key}`]}
                    />
                  </Field>
                ))}
              </div>
              <label className="flex items-center gap-2 text-xs">
                <Checkbox
                  checked={stopOnWorkerFailure}
                  onCheckedChange={(checked) => setStopOnWorkerFailure(checked === true)}
                />
                <span>워커 실패 시 점검 중단</span>
              </label>
              <Field>
                <FieldLabel htmlFor={`${formId}-context-mode`} className="text-xs">
                  컨텍스트 모드
                </FieldLabel>
                <NativeSelect
                  id={`${formId}-context-mode`}
                  value={contextMode}
                  onChange={(event) => {
                    const next = event.currentTarget.value;
                    if (isContextMode(next)) setContextMode(next);
                  }}
                >
                  {CONTEXT_MODES.map((mode) => (
                    <NativeSelectOption key={mode} value={mode}>
                      {CONTEXT_MODE_LABELS[mode]}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
                <FieldDescription>
                  플래너·워커에 전달할 컨텍스트 구성 방식입니다. 기본값은 레거시이며, 인텐트 리니지는 작업 계보 기반 컨텍스트를 사용합니다.
                </FieldDescription>
              </Field>
              <label className="flex items-center gap-2 text-xs">
                <Checkbox
                  checked={coreCompat}
                  onCheckedChange={(checked) => setCoreCompat(checked === true)}
                />
                <span>코어 호환 모드 (`core_compat`)</span>
              </label>
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <h3 className="font-medium text-sm">워커 실행 제한</h3>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {LOOP_FIELDS.map(([key]) => (
                  <Field key={String(key)}>
                    <FieldLabel htmlFor={`${formId}-l-${key}`} className="text-xs">
                      {loopLabels[String(key)]}
                    </FieldLabel>
                    <Input
                      id={`${formId}-l-${key}`}
                      name={`l_${key}`}
                      type="number"
                      defaultValue={defaults[`l_${key}`]}
                    />
                  </Field>
                ))}
              </div>
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <h3 className="font-medium text-sm">시간 제한</h3>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {TIMEOUT_FIELDS.map(([key]) => (
                  <Field key={String(key)}>
                    <FieldLabel htmlFor={`${formId}-t-${key}`} className="text-xs">
                      {timeoutLabels[String(key)]}
                    </FieldLabel>
                    <Input
                      id={`${formId}-t-${key}`}
                      name={`t_${key}`}
                      type="number"
                      step="any"
                      placeholder={key === "run_wait_s" ? "자동 (전체 점검 시간 + 60초)" :
                        NULLABLE_TIMEOUTS.includes(key) ? "비워두면 제한 없음" :
                        "비워두면 기본값 사용"}
                      defaultValue={defaults[`t_${key}`]}
                    />
                  </Field>
                ))}
              </div>
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <label className="flex items-center gap-2 font-medium text-sm">
                <Checkbox checked={useAuthHeader} onCheckedChange={(checked) => setUseAuthHeader(checked === true)} />
                <span>인증 헤더 설정</span>
              </label>
              {useAuthHeader && (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor={`${formId}-auth-name`} className="text-xs">
                      인증 헤더 이름
                    </FieldLabel>
                    <Input
                      id={`${formId}-auth-name`}
                      name="auth_name"
                      defaultValue={defaults.auth_name}
                      required
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor={`${formId}-auth-env`} className="text-xs">
                      인증 값의 환경변수 이름
                    </FieldLabel>
                    <Input
                      id={`${formId}-auth-env`}
                      name="auth_value_env"
                      defaultValue={defaults.auth_value_env}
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
                <span>파일 다운로드 검증 대상 지정</span>
              </label>
              {!useFileDownload && hadFileDownload && (
                <p className="text-xs text-amber-700 dark:text-amber-400">
                  저장하면 기존 파일 다운로드 검증 대상 선언이 삭제됩니다.
                </p>
              )}
              {useFileDownload && hadFileDownload && !replaceFileDownload && (
                <div className="grid gap-2 text-xs">
                  <p>
                    저장된 검증 대상 경로는 가려진 값으로만 표시되며(읽기 전용) 저장해도 원본이 그대로 유지됩니다.
                  </p>
                  <dl className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                    <div>
                      <dt className="inline font-medium">검증할 파일 경로: </dt>
                      <dd className="inline font-mono">[path] (가려짐)</dd>
                    </div>
                    <div>
                      <dt className="inline font-medium">최대 깊이: </dt>
                      <dd className="inline font-mono">{String(fd?.max_depth ?? "")}</dd>
                    </div>
                  </dl>
                  <div>
                    <Button type="button" size="sm" variant="outline" onClick={() => setReplaceFileDownload(true)}>
                      새 값으로 교체
                    </Button>
                  </div>
                </div>
              )}
              {useFileDownload && (!hadFileDownload || replaceFileDownload) && (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor={`${formId}-fd-path`} className="text-xs">
                      검증할 파일 경로
                    </FieldLabel>
                    <Input
                      id={`${formId}-fd-path`}
                      name="fd_target_path"
                      defaultValue={defaults.fd_target_path}
                      placeholder="/etc/passwd"
                      required
                    />
                    {hadFileDownload && (
                      <FieldDescription>
                        기존 경로를 대체합니다.{" "}
                        <button type="button" className="underline" onClick={() => setReplaceFileDownload(false)}>
                          교체 취소
                        </button>
                      </FieldDescription>
                    )}
                  </Field>
                  <Field>
                    <FieldLabel htmlFor={`${formId}-fd-depth`} className="text-xs">
                      경로 이동 최대 깊이 (1~6)
                    </FieldLabel>
                    <Input
                      id={`${formId}-fd-depth`}
                      name="fd_max_depth"
                      type="number"
                      min="1"
                      max="6"
                      defaultValue={defaults.fd_max_depth}
                    />
                  </Field>
                  <Field className="sm:col-span-2">
                    <FieldLabel htmlFor={`${formId}-fd-markers`} className="text-xs">
                      응답에서 확인할 문구 (쉼표/줄바꿈)
                    </FieldLabel>
                    <Textarea
                      id={`${formId}-fd-markers`}
                      name="fd_markers"
                      rows={2}
                      defaultValue={defaults.fd_markers}
                    />
                  </Field>
                </div>
              )}
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              {privateToolsCustom ? (
                <p className="text-xs">
                  사용자 지정 private_tools 선언(실행 파일 위치 등)이 있습니다. 이 화면에서 표시·변경할 수 없으며 저장해도
                  그대로 유지됩니다.
                </p>
              ) : (
              <label className="flex items-center gap-2 font-medium text-sm">
                <Checkbox checked={useSqlmap} onCheckedChange={(checked) => setUseSqlmap(checked === true)} />
                <span>SQLMap 추가 점검 사용</span>
              </label>
              )}
              {sqlmapDormant && !privateToolsCustom && !state.sqlmapTouched && (
                <p className="text-xs text-muted-foreground">
                  현재 점검 유형에 SQLi가 없어 이 선언은 실행되지 않습니다. 바꾸지 않으면 저장해도 그대로 유지됩니다.
                </p>
              )}
              {useSqlmap && !privateToolsCustom && (
                <div className="grid gap-2">
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor={`${formId}-sm-url`} className="text-xs">
                        승인할 대상 URL 범위
                      </FieldLabel>
                      <Input
                        id={`${formId}-sm-url`}
                        name="sm_approval_url"
                        defaultValue={defaults.sm_approval_url}
                        required
                      />
                    </Field>
                    <div className="flex items-end gap-4 pb-2 text-xs">
                      <label className="flex items-center gap-1.5">
                        <Checkbox checked={sqlmapGet} onCheckedChange={(c) => setSqlmapGet(c === true)} />
                        <span>조회 요청 (GET)</span>
                      </label>
                      <label className="flex items-center gap-1.5">
                        <Checkbox checked={sqlmapPost} onCheckedChange={(c) => setSqlmapPost(c === true)} />
                        <span>전송 요청 (POST)</span>
                      </label>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                    <Field>
                      <FieldLabel htmlFor={`${formId}-sm-requests`} className="text-xs">
                        최대 요청 수
                      </FieldLabel>
                      <Input
                        id={`${formId}-sm-requests`}
                        name="sm_max_requests"
                        type="number"
                        defaultValue={defaults.sm_max_requests}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor={`${formId}-sm-timeout`} className="text-xs">
                        실행 제한 시간 (초)
                      </FieldLabel>
                      <Input
                        id={`${formId}-sm-timeout`}
                        name="sm_timeout_s"
                        type="number"
                        step="any"
                        defaultValue={defaults.sm_timeout_s}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor={`${formId}-sm-calls`} className="text-xs">
                        최대 실행 횟수
                      </FieldLabel>
                      <Input
                        id={`${formId}-sm-calls`}
                        name="sm_max_calls"
                        type="number"
                        defaultValue={defaults.sm_max_calls}
                      />
                    </Field>
                  </div>
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 gap-3">
              <Field>
                <FieldLabel htmlFor={`${formId}-criteria`}>완료 판정 기준 (JSON, 선택)</FieldLabel>
                <label className="flex items-center gap-2 text-xs mb-1">
                  <Checkbox checked={autoCriteria} onCheckedChange={(checked) => setAutoCriteria(checked === true)} />
                  <span>완료 판정 기준 자동 생성</span>
                </label>
                <Textarea
                  id={`${formId}-criteria`}
                  name="criteria"
                  rows={2}
                  disabled={autoCriteria}
                  defaultValue={defaults.criteria}
                  placeholder='{"rules": [...]}'
                />
                <FieldDescription>
                  자동 생성을 켜면 실행 시 기본 완료 판정 기준을 적용합니다. 직접 입력한 기준과 함께 사용할 수 없습니다.
                </FieldDescription>
              </Field>
              <Field>
                <label className="flex items-center gap-2 text-xs">
                  <Checkbox checked={coverageBola} onCheckedChange={(checked) => setCoverageBola(checked === true)} />
                  <span>BOLA 읽기 커버리지 정산 (coverage_checks: bola, GET)</span>
                </label>
                <FieldDescription>
                  켜면 관찰된 GET 객체 경로마다 두 계정의 교차 조회와 검증기 기록이 있어야 달성으로 정산합니다.
                  BOLA/IDOR 점검 유형을 선택해야 하며, `auto_criteria`, `sqlmap_sqli_scan`과 함께 쓸 수 없습니다.
                </FieldDescription>
                {hasSqliCoverage && (
                  <FieldDescription>
                    SQLi 커버리지 선언 있음, 이 화면에서 편집 불가. 저장해도 선언은 그대로 유지됩니다.
                  </FieldDescription>
                )}
              </Field>
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <label className="flex items-center gap-2 font-medium text-sm">
                <Checkbox
                  checked={useWritePolicy}
                  onCheckedChange={(checked) => setUseWritePolicy(checked === true)}
                />
                <span>테스트 계정 쓰기 정책 (`write_policy`)</span>
              </label>
              {!useWritePolicy && hadWritePolicy && (
                <p className="text-xs text-amber-700 dark:text-amber-400">
                  저장하면 기존 쓰기 정책 선언이 삭제됩니다.
                </p>
              )}
              {useWritePolicy && hadWritePolicy && !replaceWritePolicy && (
                <div className="grid gap-2 text-xs">
                  <p>
                    저장된 쓰기 정책의 계정·경로는 비공개이며, 교체하지 않고 저장하면 원본이 그대로 유지됩니다.
                  </p>
                  <dl className="grid grid-cols-2 gap-1 sm:grid-cols-3">
                    <div>
                      <dt className="inline font-medium">모드: </dt>
                      <dd className="inline font-mono">{job?.coverage_unlock?.write_policy?.mode}</dd>
                    </div>
                    <div>
                      <dt className="inline font-medium">허용 규칙: </dt>
                      <dd className="inline font-mono">{job?.coverage_unlock?.write_policy?.allow_rules}개</dd>
                    </div>
                    <div>
                      <dt className="inline font-medium">최대 쓰기: </dt>
                      <dd className="inline font-mono">{job?.coverage_unlock?.write_policy?.max_writes_total}회</dd>
                    </div>
                  </dl>
                  <div>
                    <Button type="button" size="sm" variant="outline" onClick={() => setReplaceWritePolicy(true)}>
                      새 JSON으로 교체
                    </Button>
                  </div>
                </div>
              )}
              {useWritePolicy && (!hadWritePolicy || replaceWritePolicy) && (
                <Field>
                  <FieldLabel htmlFor={`${formId}-write-policy`} className="text-xs">
                    쓰기 정책 JSON (`write-policy-1`)
                  </FieldLabel>
                  <Textarea
                    id={`${formId}-write-policy`}
                    name="write_policy_json"
                    rows={5}
                    defaultValue={defaults.write_policy_json}
                    placeholder={'{\n  "mode": "test_account",\n  "lab_confirmed": true,\n  "accounts": ["test1"],\n  "allow": [{"path": "/api/**", "methods": ["POST"], "max_calls": 100}]\n}'}
                  />
                  <FieldDescription>
                    `mode`, `lab_confirmed`, `accounts`, `allow`, `deny`, 예산 등을 JSON 객체로 입력합니다.
                    {hadWritePolicy && (
                      <>
                        {" "}
                        <button type="button" className="underline" onClick={() => setReplaceWritePolicy(false)}>
                          교체 취소
                        </button>
                      </>
                    )}
                  </FieldDescription>
                </Field>
              )}
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <label className="flex items-center gap-2 font-medium text-sm">
                <Checkbox
                  checked={useChecklistPdf}
                  onCheckedChange={(checked) => setUseChecklistPdf(checked === true)}
                />
                <span>점검 기준표 PDF (`checklist_pdf`)</span>
              </label>
              {!useChecklistPdf && hadChecklistPdf && (
                <p className="text-xs text-amber-700 dark:text-amber-400">
                  저장하면 기존 점검 기준표 PDF 선언이 삭제됩니다.
                </p>
              )}
              {useChecklistPdf && (
                <div className="grid gap-2">
                  {checklistPdfs.length > 0 && (
                    <Field>
                      <FieldLabel htmlFor={`${formId}-checklist-select`} className="text-xs">
                        발견된 기준표 PDF 선택
                      </FieldLabel>
                      <NativeSelect
                        id={`${formId}-checklist-select`}
                        value={checklistPdfs.some((item) => item.path === checklistPath) ? checklistPath : ""}
                        onChange={(event) => {
                          const next = event.currentTarget.value;
                          if (next) {
                            setChecklistPath(next);
                            patch({ checklistPdfTouched: true });
                          }
                        }}
                      >
                        <NativeSelectOption value="">직접 입력 또는 아래 목록에서 선택</NativeSelectOption>
                        {checklistPdfs.map((item) => (
                          <NativeSelectOption key={item.path} value={item.path}>
                            {item.file_name} ({item.path})
                          </NativeSelectOption>
                        ))}
                      </NativeSelect>
                    </Field>
                  )}
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                    <Field className="sm:col-span-2">
                      <FieldLabel htmlFor={`${formId}-checklist-path`} className="text-xs">
                        상대 경로 (`experiments/` 기준)
                      </FieldLabel>
                      <Input
                        id={`${formId}-checklist-path`}
                        name="checklist_pdf_path"
                        value={checklistPath}
                        onChange={(event) => {
                          setChecklistPath(event.currentTarget.value);
                          patch({ checklistPdfTouched: true });
                        }}
                        placeholder="../docs/Labbit점검기준표.pdf"
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor={`${formId}-checklist-kind`} className="text-xs">
                        대상 유형 (`target_kind`)
                      </FieldLabel>
                      <NativeSelect
                        id={`${formId}-checklist-kind`}
                        value={checklistTargetKind}
                        onChange={(event) => {
                          const next = event.currentTarget.value;
                          if (isChecklistTargetKind(next)) setChecklistTargetKind(next);
                        }}
                      >
                        {CHECKLIST_TARGET_KINDS.map((kind) => (
                          <NativeSelectOption key={kind} value={kind}>
                            {kind}
                          </NativeSelectOption>
                        ))}
                      </NativeSelect>
                    </Field>
                  </div>
                  <FieldDescription>
                    실험 폴더 기준 상대 경로(`.pdf`, 선두 `..` 1단계까지)만 허용하며 심볼릭 링크는 차단합니다.
                  </FieldDescription>
                </div>
              )}
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <label className="flex items-center gap-2 font-medium text-sm">
                <Checkbox
                  checked={useContractChecks}
                  onCheckedChange={(checked) => setUseContractChecks(checked === true)}
                />
                <span>호스트 계약 점검 (`contract_checks`)</span>
              </label>
              {!useContractChecks && hadContractChecks && (
                <p className="text-xs text-amber-700 dark:text-amber-400">
                  저장하면 기존 계약 점검 카탈로그 선언이 삭제됩니다.
                </p>
              )}
              {useContractChecks && hadContractChecks && !replaceContractChecks && (
                <div className="grid gap-2 text-xs">
                  <p>
                    저장된 계약 카탈로그는 교체하지 않고 저장하면 원본 그대로 유지됩니다.
                  </p>
                  <dl className="grid grid-cols-2 gap-1 sm:grid-cols-3">
                    <div>
                      <dt className="inline font-medium">카탈로그: </dt>
                      <dd className="inline font-mono">{job?.contract_checks?.catalog_id}</dd>
                    </div>
                    <div>
                      <dt className="inline font-medium">항목 수: </dt>
                      <dd className="inline font-mono">{job?.contract_checks?.items}개</dd>
                    </div>
                    <div>
                      <dt className="inline font-medium">판정 권한: </dt>
                      <dd className="inline font-mono">{job?.contract_checks?.planner_claim}</dd>
                    </div>
                  </dl>
                  <div>
                    <Button type="button" size="sm" variant="outline" onClick={() => setReplaceContractChecks(true)}>
                      새 JSON으로 교체
                    </Button>
                  </div>
                </div>
              )}
              {useContractChecks && (!hadContractChecks || replaceContractChecks) && (
                <Field>
                  <FieldLabel htmlFor={`${formId}-contract-checks`} className="text-xs">
                    계약 점검 카탈로그 JSON
                  </FieldLabel>
                  <Textarea
                    id={`${formId}-contract-checks`}
                    name="contract_checks_json"
                    rows={5}
                    defaultValue={defaults.contract_checks_json}
                    placeholder='{"version": 2, "catalog_id": "api-contract", "planner_claim": "advisory", "items": [...]}'
                  />
                  <FieldDescription>
                    `version`, `catalog_id`, `items`를 포함한 계약 카탈로그 JSON 객체를 입력합니다.
                    {hadContractChecks && (
                      <>
                        {" "}
                        <button type="button" className="underline" onClick={() => setReplaceContractChecks(false)}>
                          교체 취소
                        </button>
                      </>
                    )}
                  </FieldDescription>
                </Field>
              )}
            </div>
              </div>
            </details>
          </FieldGroup>
        </form>
        <SheetFooter className="flex-row justify-end">
          <SheetClose asChild>
            <Button type="button" variant="outline">
              취소
            </Button>
          </SheetClose>
          <Button form={formId} type="submit" disabled={saving || routesBlocked}>
            {saving ? "저장 중…" : isEdit ? "변경사항 저장" : "설정 저장하고 실행 준비"}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
