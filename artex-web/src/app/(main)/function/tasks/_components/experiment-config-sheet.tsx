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
  buildFileDownloadField,
  buildJobScopeFields,
  buildOutputField,
  buildPrivateToolsField,
  buildWorkerProfileProviderIds,
  containsMaskedMarker,
  hasUndisplayedCoverage,
  type HarnessJobSummary,
  type HarnessProviderSummary,
  profileOverrideRows,
  routeIssueLines,
} from "@/lib/harness-jobs";
import {
  allowedHostFromUrl,
  buildWorkerScopeFields,
  defaultScanObjective,
  effectiveWorkerProfiles,
  initialScanCheckboxes,
  keptPlannerGuidance,
  normalizeTargetUrl,
  SCAN_PROFILES,
  type ScanProfileId,
  workerProfileLabel,
  workerScopeOf,
} from "@/lib/scan-profiles";
import type { WorkerProfile } from "@/lib/worker-profiles";

const PROFILE_FIELD_PREFIX = "wpp:";
// 편집 화면이 표현할 수 없는 저장본을 서버가 보호할 때의 409 코드 (서버 메시지보다 우선 표시).
const GUARD_CONFLICT_MESSAGES: Record<string, string> = {
  job_route_unrepresentable:
    "이 설정의 모델 경로가 제공자 목록으로 표현되지 않아 화면에서 저장할 수 없습니다. 실험 파일을 직접 수정해 주세요.",
  job_scope_unrepresentable:
    "명시된 워커 프로필 목록은 이 화면에서 바꿀 수 없습니다. 실험 파일을 직접 수정해 주세요.",
  job_output_unrepresentable:
    "사용자 지정 CLI 결과 경로는 이 화면에서 바꿀 수 없습니다. 실험 파일을 직접 수정해 주세요.",
  job_private_tools_unrepresentable:
    "사용자 지정 private_tools 선언은 이 화면에서 바꿀 수 없습니다. 실험 파일을 직접 수정해 주세요.",
};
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
  workerProfiles,
  onSaved,
  startOpen = false,
}: {
  job?: HarnessJobSummary;
  providers: HarnessProviderSummary[];
  workerProfiles: WorkerProfile[] | null;
  onSaved: (savedJobId: string) => void;
  startOpen?: boolean;
}) {
  const isEdit = Boolean(job);
  // "제한 없음"은 worker_profiles 를 생략한 경우뿐이다. 체크박스로 표현할 수 없는 명시 목록은 읽기 전용.
  const scope = workerScopeOf(job?.worker_profiles);
  const scopeReadOnly = isEdit && scope.kind === "explicit";
  const unrestrictedEdit = isEdit && scope.kind === "unrestricted";
  const routeLines = isEdit ? routeIssueLines(job) : [];
  const routesBlocked = routeLines.length > 0;
  const outputCustom = isEdit && Boolean(job?.edit_guards?.output_custom);
  const privateToolsCustom = isEdit && Boolean(job?.edit_guards?.private_tools_custom);
  const hadFileDownload = isEdit && Boolean(job?.file_download);
  const hasCustomCompletionRules = Boolean(job && (
    job.has_criteria && !job.auto_criteria
  ));
  const [open, setOpen] = React.useState(startOpen);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const formId = React.useId();
  const [scanProfiles, setScanProfiles] = React.useState<ScanProfileId[]>(() => initialScanCheckboxes(scope));
  const [scanProfilesTouched, setScanProfilesTouched] = React.useState(false);

  const [useAuthHeader, setUseAuthHeader] = React.useState(Boolean(job?.auth_header));
  const [useFileDownload, setUseFileDownload] = React.useState(Boolean(job?.file_download));
  // 저장본의 경로는 가려진 표시값이므로 명시적으로 교체할 때만 입력란을 연다.
  const [replaceFileDownload, setReplaceFileDownload] = React.useState(false);
  const [useSqlmap, setUseSqlmap] = React.useState(Boolean(job?.private_tools?.sqlmap_sqli_scan));
  const [stopOnWorkerFailure, setStopOnWorkerFailure] = React.useState(Boolean(job?.budgets?.stop_on_worker_failure));
  const [autoCriteria, setAutoCriteria] = React.useState(Boolean(job?.auto_criteria));
  const [coverageBola, setCoverageBola] = React.useState(Boolean(job?.coverage_checks?.bola));
  // 시트를 연 시점의 저장본 revision. 폴링으로 job 이 바뀌어도 이 값은 열 때만 갱신한다.
  const [loadedRevision, setLoadedRevision] = React.useState<string | undefined>(job?.revision);
  const hiddenCoverage = hasUndisplayedCoverage(job);
  const hasSqliCoverage = Boolean(job?.coverage_checks?.sqli);
  const [sqlmapGet, setSqlmapGet] = React.useState(true);
  const [sqlmapPost, setSqlmapPost] = React.useState(false);

  function toggleScanProfile(id: ScanProfileId, checked: boolean) {
    setScanProfilesTouched(true);
    setScanProfiles((current) => SCAN_PROFILES
      .filter((profile) => profile.id === id ? checked : current.includes(profile.id))
      .map((profile) => profile.id));
  }

  // biome-ignore lint/correctness/useExhaustiveDependencies: Catalog polling must not overwrite edits in an open sheet.
  React.useEffect(() => {
    if (!open) return;
    setError(null);
    setUseAuthHeader(Boolean(job?.auth_header));
    setUseFileDownload(Boolean(job?.file_download));
    setReplaceFileDownload(false);
    const sqlmap = job?.private_tools?.sqlmap_sqli_scan as { methods?: string[] } | undefined;
    setUseSqlmap(Boolean(sqlmap));
    setSqlmapGet(sqlmap?.methods ? sqlmap.methods.includes("GET") : true);
    setSqlmapPost(sqlmap?.methods ? sqlmap.methods.includes("POST") : false);
    setStopOnWorkerFailure(Boolean(job?.budgets?.stop_on_worker_failure));
    setAutoCriteria(Boolean(job?.auto_criteria));
    setScanProfiles(initialScanCheckboxes(workerScopeOf(job?.worker_profiles)));
    setScanProfilesTouched(false);
    setCoverageBola(Boolean(job?.coverage_checks?.bola));
    setLoadedRevision(job?.revision);
  }, [open, job?.job_id]);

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

    if (routesBlocked) {
      setError(GUARD_CONFLICT_MESSAGES.job_route_unrepresentable);
      return;
    }
    if (!scopeReadOnly && scanProfiles.length === 0 && !(unrestrictedEdit && !scanProfilesTouched)) {
      setError("점검할 취약점 유형을 하나 이상 선택해 주세요.");
      return;
    }
    const targetUrl = normalizeTargetUrl(str("base_url"));
    const targetHost = targetUrl && allowedHostFromUrl(targetUrl);
    if (!targetHost) {
      setError("대상 URL은 http:// 또는 https:// 주소여야 하며, 계정 정보와 ?검색 조건은 포함할 수 없습니다.");
      return;
    }
    const allowedHosts = str("allowed_hosts")
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!allowedHosts.includes(targetHost)) allowedHosts.unshift(targetHost);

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

    let criteria: Record<string, unknown> | undefined;
    const rawCriteria = str("criteria");
    if (!autoCriteria && rawCriteria) {
      try {
        criteria = JSON.parse(rawCriteria) as Record<string, unknown>;
      } catch {
        setError("완료 판정 기준은 올바른 JSON 객체여야 합니다.");
        return;
      }
    }

    const jobId = isEdit ? job!.job_id : str("job_id") ||
      `scan-${Date.now().toString(36)}-${Array.from(crypto.getRandomValues(new Uint8Array(3)),
        (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
    const payload: Record<string, unknown> = {
      schema_version: "experiment-1",
      name: str("name") || jobId,
      objective: str("objective") || defaultScanObjective(scanProfiles),
      target: {
        base_url: targetUrl,
        allowed_hosts: allowedHosts,
      },
      budgets,
      loop,
      timeouts,
    };
    // 편집에서 명시 목록(표현 불가)이나 손대지 않은 생략 범위는 보내지 않는다 — 서버가 원본을 유지한다.
    const scopeFields = buildWorkerScopeFields({
      isEdit,
      stored: job?.worker_profiles,
      selected: scanProfiles,
      touched: scanProfilesTouched,
    });
    Object.assign(payload, scopeFields);
    const effectiveProfiles = effectiveWorkerProfiles(scopeFields, isEdit, job?.worker_profiles);
    const keptGuidance = keptPlannerGuidance(job?.planner_guidance, effectiveProfiles);
    if (keptGuidance) payload.planner_guidance = keptGuidance;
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
    Object.assign(payload, buildOutputField({ isEdit, outputCustom, value: str("output_subdir") }));
    payload.auto_criteria = autoCriteria;
    if (!autoCriteria && criteria && Object.keys(criteria).length > 0) payload.criteria = criteria;
    const sqlmapEnabled = privateToolsCustom
      ? Boolean(job?.private_tools)
      : useSqlmap && (!effectiveProfiles || effectiveProfiles.includes("sqli_proof"));
    if (isEdit && hiddenCoverage && (autoCriteria || sqlmapEnabled)) {
      setError("이 작업에는 이 화면에 표시되지 않는 커버리지 선언(SQLi)이 있어, auto_criteria 또는 sqlmap_sqli_scan을 켜면 저장이 거부됩니다.");
      return;
    }
    if (coverageBola) {
      if (effectiveProfiles && !effectiveProfiles.includes("bola_idor")) {
        setError("BOLA 읽기 커버리지를 사용하려면 취약점 점검 유형에서 BOLA/IDOR를 선택해 주세요.");
        return;
      }
      if (autoCriteria || sqlmapEnabled) {
        setError("coverage_checks는 auto_criteria, sqlmap_sqli_scan과 함께 설정할 수 없습니다.");
        return;
      }
    }
    // 편집은 표시하는 점검(bola)만 보내고 연 시점의 revision 을 함께 보낸다. 다른 점검은 서버가 유지한다.
    Object.assign(payload, buildJobScopeFields({ isEdit, coverageBola, revision: loadedRevision }));

    if (useAuthHeader) {
      payload.auth_header = {
        name: str("auth_name"),
        value_env: str("auth_value_env"),
      };
    }
    const fileDownloadField = buildFileDownloadField({
      isEdit,
      hadStored: hadFileDownload,
      enabled: useFileDownload,
      replace: replaceFileDownload,
      draft: {
        target_path: str("fd_target_path"),
        max_depth: intOpt("fd_max_depth") ?? 4,
        expected_markers: str("fd_markers").split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
      },
    });
    if (containsMaskedMarker(fileDownloadField.file_download)) {
      setError("파일 다운로드 검증 대상에 가려진 표시값([path] 등)은 쓸 수 없습니다. 실제 값을 입력해 주세요.");
      return;
    }
    Object.assign(payload, fileDownloadField);
    Object.assign(payload, buildPrivateToolsField({
      isEdit,
      custom: privateToolsCustom,
      enabled: sqlmapEnabled,
      draft: {
        approval_url: str("sm_approval_url"),
        methods: [sqlmapGet ? "GET" : "", sqlmapPost ? "POST" : ""].filter(Boolean),
        max_requests: intOpt("sm_max_requests") ?? 40,
        timeout_s: floatOpt("sm_timeout_s") ?? 540,
        max_calls: intOpt("sm_max_calls") ?? 1,
      },
    }));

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
                  defaultValue={job?.name ?? ""}
                  placeholder="bank-xss-check (비우면 자동 생성)"
                  pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
                  maxLength={64}
                />
                <FieldDescription>영문·숫자로 시작하고 영문·숫자·점·밑줄·하이픈만 사용할 수 있습니다.</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor={`${formId}-pid`}>LLM 제공자</FieldLabel>
                <NativeSelect id={`${formId}-pid`} name="provider_id" defaultValue={job?.provider_id ?? ""}>
                  <NativeSelectOption value="">환경변수 (LLM_PROVIDER_FILE)</NativeSelectOption>
                  {providers.map((p) => (
                    <NativeSelectOption key={p.provider_id} value={p.provider_id}>
                      {p.provider_id} ({p.model})
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
                <FieldDescription>
                  제공자 설정에서 모델과 주소를 선택합니다. API 키는 시스템 → LLM에서 제공자별로 입력합니다.
                </FieldDescription>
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
                    {row.external && <FieldDescription>외부 경로 — 이 화면에서 저장할 수 없음 (파일 직접 수정)</FieldDescription>}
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
                defaultValue={job?.target.base_url ?? ""}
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
                    worker_profiles 생략 · 유형 제한 없음 (모든 워커 프로필 사용 가능). 체크를 변경하면 선택한 유형으로 실행
                    범위가 좁혀집니다.
                  </p>
                )}
                {hasCustomCompletionRules && (
                  <p className="mt-2 text-xs text-amber-700 dark:text-amber-400">
                    점검 유형을 변경한다면 고급 설정의 완료 판정 기준도 확인하세요. 기존 규칙은 그대로 유지됩니다.
                  </p>
                )}
              </div>
              {scopeReadOnly && scope.kind === "explicit" ? (
                <div className="grid gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                  <p className="font-medium">명시된 워커 프로필 (읽기 전용 · 이 목록의 프로필만 실행)</p>
                  <div className="flex flex-wrap gap-1.5" aria-label="선언된 워커 프로필">
                    {scope.ids.map((id) => (
                      <span key={id} className="rounded border bg-background px-1.5 py-0.5 font-mono">
                        {id}
                        {workerProfileLabel(id) !== id && ` (${workerProfileLabel(id)})`}
                      </span>
                    ))}
                  </div>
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
                    setScanProfilesTouched(true);
                    setScanProfiles(checked === true ? SCAN_PROFILES.map(({ id }) => id) : []);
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
                        defaultValue={job?.output_subdir ?? ""}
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
                    defaultValue={job?.objective ?? ""}
                    placeholder="비워두면 선택한 점검 유형에 맞춰 자동 생성"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor={`${formId}-hosts`}>추가 허용 호스트</FieldLabel>
                  <Textarea
                    id={`${formId}-hosts`}
                    name="allowed_hosts"
                    rows={2}
                    defaultValue={job?.target.allowed_hosts.join("\n") ?? ""}
                    placeholder="비워두면 대상 URL의 호스트 사용"
                  />
                  <FieldDescription>여러 호스트는 쉼표 또는 줄바꿈으로 구분합니다.</FieldDescription>
                </Field>

            <div className="rounded-md border p-3 grid gap-2">
              <h3 className="font-medium text-sm">점검 작업량 제한</h3>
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
                      {budgetLabels[String(key)]}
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
                <span>워커 실패 시 점검 중단</span>
              </label>
            </div>

            <div className="rounded-md border p-3 grid gap-2">
              <h3 className="font-medium text-sm">워커 실행 제한</h3>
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
                      {loopLabels[String(key)]}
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
              <h3 className="font-medium text-sm">시간 제한</h3>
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
                      {timeoutLabels[String(key)]}
                    </FieldLabel>
                    <Input
                      id={`${formId}-t-${key}`}
                      name={`t_${key}`}
                      type="number"
                      step="any"
                      placeholder={key === "run_wait_s" ? "자동 (전체 점검 시간 + 60초)" :
                        ["run_s", "planner_round_s", "request_s"].includes(String(key)) ? "비워두면 제한 없음" :
                        "비워두면 기본값 사용"}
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
                      defaultValue={job?.auth_header?.name ?? "Authorization"}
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
                      <dd className="inline font-mono">{String(fd?.target_path ?? "")} (가려짐)</dd>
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
                      defaultValue={hadFileDownload ? "" : "/etc/passwd"}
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
                      defaultValue={fd?.max_depth ?? 4}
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
                      defaultValue={Array.isArray(fd?.expected_markers) ? fd.expected_markers.join("\n") : ""}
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
                        defaultValue={sm?.approval_url ?? "http://127.0.0.1:8080/*"}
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
                        defaultValue={sm?.max_requests ?? 40}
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
                        defaultValue={sm?.timeout_s ?? 540}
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
                        defaultValue={sm?.max_calls ?? 1}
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
                  defaultValue={job?.criteria ? JSON.stringify(job.criteria, null, 2) : ""}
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
