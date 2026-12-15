"use client";

import * as React from "react";

import Link from "next/link";

import {
  PaperclipIcon,
  PlayIcon,
  RefreshCwIcon,
  SearchCheckIcon,
  ShieldAlertIcon,
} from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  beginStart,
  buildStartBody,
  canSubmitNewStart,
  type ChecklistPdfOption,
  classifyRunOutcome,
  contextModeLabel,
  contextModeOf,
  createRequestSequencer,
  createStartRequestId,
  documentIdAt,
  type HarnessAttachment,
  type HarnessInvalidJob,
  type HarnessJobSummary,
  type HarnessProviderSummary,
  type HarnessRunSnapshot,
  activeRunForJob,
  isHarnessJobSummary,
  isHarnessRunSnapshot,
  onLookupResponse,
  onStartHttpResponse,
  onStartTransportError,
  parseAttachmentSummaries,
  parseChecklistPdfCatalog,
  parseInvalidJobs,
  parseProviderCatalog,
  readAttachments,
  remainingRunSeconds,
  resetForExplicitNewRun,
  type StartFlowState,
  coverageUnlockLabels,
  type HarnessServerOptions,
  parseServerOptions,
  runOptionLabels,
  serverOptionLabels,
  startNoticeLines,
  startRefusalLines,
  verificationOptionLabels,
} from "@/lib/harness-jobs";
import { workerScopeDisplay, xssCredentialsAvailable } from "@/lib/scan-profiles";
import { parseWorkerProfileCatalog, type WorkerGroup, type WorkerProfile } from "@/lib/worker-profiles";

import { nextProviderCatalog } from "@/lib/job-sheet";

import { ExperimentConfigSheet } from "./experiment-config-sheet";
import { PdfAnalysisControls, PdfAnalysisResult, type PdfSelection, usePdfAnalysis } from "./harness-pdf-analysis";
import { RunControlSlot, RunSourceBadge, statusLabel, useRunControl } from "./harness-run-controls";
import { XssCredentialSheet } from "./xss-credential-sheet";

// The run detail page lives in its own module; re-exported so existing importers keep working.
export { HarnessRunDetail } from "./harness-run-detail";

const PENDING_START_STORAGE_KEY = "labbit-harness-pending-start-v1";

function readPendingStart(): { jobId: string; startRequestId: string } | null {
  try {
    const raw = window.sessionStorage.getItem(PENDING_START_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (typeof parsed.jobId === "string" && typeof parsed.startRequestId === "string") {
      return { jobId: parsed.jobId, startRequestId: parsed.startRequestId };
    }
  } catch {
    // Ignore storage read errors.
  }
  return null;
}

function writePendingStart(pending: { jobId: string; startRequestId: string } | null): void {
  try {
    if (pending === null) {
      window.sessionStorage.removeItem(PENDING_START_STORAGE_KEY);
    } else {
      window.sessionStorage.setItem(PENDING_START_STORAGE_KEY, JSON.stringify(pending));
    }
  } catch {
    // Ignore storage write errors.
  }
}

function profileOverrideSummary(job: HarnessJobSummary): string {
  const raw = job.worker_profile_providers;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return "";
  return Object.entries(raw)
    .map(([id, p]) => `${id} → ${p?.file_name ?? p?.source ?? "?"}`)
    .join(", ");
}

export function HarnessJobsPanel({
  requestedJobId,
  requestedCreate = false,
}: {
  requestedJobId?: string | null;
  requestedCreate?: boolean;
}) {
  const [jobs, setJobs] = React.useState<HarnessJobSummary[]>([]);
  const [invalidJobs, setInvalidJobs] = React.useState<HarnessInvalidJob[]>([]);
  const [serverOptions, setServerOptions] = React.useState<HarnessServerOptions | null>(null);
  const [providers, setProviders] = React.useState<HarnessProviderSummary[]>([]);
  const [providersUnavailable, setProvidersUnavailable] = React.useState(false);
  const [workerProfiles, setWorkerProfiles] = React.useState<WorkerProfile[] | null>(null);
  const [workerGroups, setWorkerGroups] = React.useState<WorkerGroup[] | null>(null);
  const [checklistPdfs, setChecklistPdfs] = React.useState<ChecklistPdfOption[]>([]);
  const [selectedJobId, setSelectedJobId] = React.useState<string>("");
  const [startJudgeOnCancel, setStartJudgeOnCancel] = React.useState<boolean | null>(null);
  const [startXssBrowserEnabled, setStartXssBrowserEnabled] = React.useState<boolean | null>(null);
  const [runs, setRuns] = React.useState<HarnessRunSnapshot[]>([]);
  const [now, setNow] = React.useState(() => Date.now());
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [lookingUp, setLookingUp] = React.useState(false);
  const [flow, setFlow] = React.useState<StartFlowState>({ phase: "idle" });
  const submittingRef = React.useRef(false);
  const [attachments, setAttachments] = React.useState<HarnessAttachment[]>([]);
  const [attachmentError, setAttachmentError] = React.useState<string | null>(null);
  const [readingAttachments, setReadingAttachments] = React.useState(false);
  const attachmentInput = React.useRef<HTMLInputElement>(null);
  const attachmentRead = React.useRef<symbol | null>(null);
  const startContext = React.useRef<symbol | null>(null);
  const analysis = usePdfAnalysis();
  const clearAnalysis = analysis.clear;

  // biome-ignore lint/correctness/useExhaustiveDependencies: Changing jobs invalidates the old file draft.
  React.useLayoutEffect(() => {
    startContext.current = Symbol();
    const onPageHide = () => {
      startContext.current = null;
    };
    const onPageShow = () => { startContext.current = Symbol(); };
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("pageshow", onPageShow);
    clearAnalysis();
    setAttachments([]);
    setAttachmentError(null);
    setReadingAttachments(false);
    setStartJudgeOnCancel(null);
    setStartXssBrowserEnabled(null);
    return () => {
      attachmentRead.current = null;
      startContext.current = null;
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow);
    };
  }, [selectedJobId, clearAnalysis]);

  const catalogLoads = React.useRef(createRequestSequencer());
  const loadCatalogAndRuns = React.useCallback(async () => {
    // Refreshes overlap (3s poll, control actions, manual refresh); only the newest may write
    // state, so a slow stale response cannot bring back outdated run statuses and controls.
    const isLatest = catalogLoads.current.begin();
    setLoading(true);
    setLoadError(null);
    try {
      const profilesPromise = fetch("/api/harness/worker-profiles", { credentials: "omit" })
        .then(async (res) => (res.ok ? parseWorkerProfileCatalog(await res.json()) : null))
        .catch(() => null);
      const checklistPdfsPromise = fetch("/api/harness/checklist-pdfs", { credentials: "omit" })
        .then(async (res) => (res.ok ? parseChecklistPdfCatalog(await res.json()) : []))
        .catch(() => []);
      const [jobsRes, runsRes, provRes] = await Promise.all([
        fetch("/api/harness/jobs", { credentials: "omit" }),
        fetch("/api/harness/runs", { credentials: "omit" }),
        fetch("/api/harness/providers", { credentials: "omit" }),
      ]);
      if (!isLatest()) return;
      if (!jobsRes.ok || !runsRes.ok) {
        if ([401, 403].includes(jobsRes.status) || [401, 403].includes(runsRes.status)) {
          startContext.current = Symbol();
          clearAnalysis();
        }
        setLoadError("하네스 작업 서버에 연결할 수 없습니다.");
        return;
      }
      const jobsJson = (await jobsRes.json()) as { jobs?: unknown[]; invalid_jobs?: unknown; server_options?: unknown };
      const runsJson = (await runsRes.json()) as { runs?: unknown[] };
      const providerCatalog = parseProviderCatalog(provRes.ok, provRes.ok ? await provRes.json().catch(() => null) : null);
      if (!isLatest()) return;
      const validJobs = Array.isArray(jobsJson.jobs) ? jobsJson.jobs.filter(isHarnessJobSummary) : [];
      const validRuns = Array.isArray(runsJson.runs) ? runsJson.runs.filter(isHarnessRunSnapshot) : [];
      setJobs(validJobs);
      setInvalidJobs(parseInvalidJobs(jobsJson.invalid_jobs));
      setServerOptions(parseServerOptions(jobsJson.server_options));
      setRuns(validRuns);
      // A transient failed refresh keeps the catalog already loaded (an open sheet keeps its options).
      setProviders((previous) => nextProviderCatalog(previous, providerCatalog));
      setProvidersUnavailable(providerCatalog.unavailable);
      const [profileCatalog, availableChecklistPdfs] = await Promise.all([
        profilesPromise,
        checklistPdfsPromise,
      ]);
      if (!isLatest()) return;
      setWorkerProfiles(profileCatalog?.profiles ?? null);
      setWorkerGroups(profileCatalog?.groups ?? null);
      setChecklistPdfs(availableChecklistPdfs);
      setSelectedJobId((prev) =>
        prev && validJobs.some((j) => j.job_id === prev) ? prev :
          (validJobs.find((j) => j.job_id === requestedJobId)?.job_id ?? validJobs[0]?.job_id ?? ""),
      );
    } catch {
      if (isLatest()) setLoadError("하네스 작업 목록을 불러오는 중 오류가 발생했습니다.");
    } finally {
      if (isLatest()) setLoading(false);
    }
  }, [clearAnalysis, requestedJobId]);
  const applyRunSnapshot = React.useCallback((snapshot: HarnessRunSnapshot) => {
    setRuns((previous) => previous.map((r) => (r.run_id === snapshot.run_id ? { ...r, ...snapshot } : r)));
  }, []);
  const { busy: controlBusy, controlError, runControl } = useRunControl(loadCatalogAndRuns, applyRunSnapshot);

  React.useEffect(() => {
    const pending = readPendingStart();
    if (pending) {
      setFlow({
        phase: "uncertain",
        jobId: pending.jobId,
        startRequestId: pending.startRequestId,
        message: "이전 시작 요청의 응답이 확인되지 않았습니다. 자동 재시도하지 않습니다.",
      });
    }
    void loadCatalogAndRuns();
  }, [loadCatalogAndRuns]);

  React.useEffect(() => {
    const clock = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(clock);
  }, []);

  React.useEffect(() => {
    if (!runs.some((run) => !run.is_terminal && !run.read_error)) return;
    const poll = window.setInterval(() => void loadCatalogAndRuns(), 3000);
    return () => window.clearInterval(poll);
  }, [runs, loadCatalogAndRuns]);

  const selectedJob = jobs.find((item) => item.job_id === selectedJobId) ?? null;
  const canEditAttachments = Boolean(selectedJob && !readingAttachments && !analysis.busy && canSubmitNewStart(flow));
  const startRefusals = selectedJob ? startRefusalLines(selectedJob) : [];
  const hasJudgeConfigured = Boolean(selectedJob?.judge_provider && selectedJob.judge_provider.source !== "disabled");
  const effectiveJudgeOnCancel = startJudgeOnCancel ?? serverOptions?.judge_on_cancel ?? false;
  const serverXssAvailable = serverOptions?.xss_browser_enabled ?? true;
  const effectiveXssBrowserEnabled = startXssBrowserEnabled ?? serverXssAvailable;

  async function handleAttachFiles(event: React.ChangeEvent<HTMLInputElement>) {
    const files = Array.from(event.currentTarget.files ?? []);
    event.currentTarget.value = "";
    if (!files.length || !canEditAttachments || attachmentRead.current || submittingRef.current) return;
    const read = Symbol();
    attachmentRead.current = read;
    setReadingAttachments(true);
    setAttachmentError(null);
    try {
      const next = await readAttachments(attachments, files);
      if (attachmentRead.current === read) setAttachments(next);
    } catch (error) {
      if (attachmentRead.current === read) {
        setAttachmentError(error instanceof Error ? error.message : "첨부 파일을 읽을 수 없습니다.");
      }
    } finally {
      if (attachmentRead.current === read) {
        attachmentRead.current = null;
        setReadingAttachments(false);
      }
    }
  }

  async function handleStartNewRun(
    selection?: PdfSelection,
    job: HarnessJobSummary | null = selectedJob,
    files: HarnessAttachment[] = attachments,
  ) {
    if (!job || !canSubmitNewStart(flow) || readingAttachments || analysis.busy ||
      submittingRef.current || attachmentRead.current) return;
    const reqId = createStartRequestId();
    const context = startContext.current;
    const index = selection ? Number(selection.id.slice(1)) - 1 : -1;
    const selectedPdf = files[index];
    if (selection && (!selectedPdf || !("media_type" in selectedPdf))) return;
    let body: string;
    try {
      const startOpts = {
        ...(startJudgeOnCancel !== null ? { judgeOnCancel: startJudgeOnCancel } : {}),
        ...(job.xss_browser && startXssBrowserEnabled !== null
          ? { xssBrowserEnabled: startXssBrowserEnabled }
          : {}),
      };
      body = buildStartBody(reqId, files, undefined, startOpts);
    } catch (error) {
      setAttachmentError(error instanceof RangeError ? error.message : "시작 요청을 만들 수 없습니다.");
      return;
    }
    submittingRef.current = true;
    clearAnalysis();
    setAttachmentError(null);
    const submitting = beginStart(flow, job.job_id, reqId);
    setFlow(submitting);
    writePendingStart({ jobId: job.job_id, startRequestId: reqId });
    try {
      const response = await fetch(`/api/harness/jobs/${encodeURIComponent(job.job_id)}/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "omit",
        cache: "no-store",
        body,
      });
      const data = (await response.json().catch(() => null)) as Record<string, unknown> | null;
      const next = onStartHttpResponse(submitting, response.status, data);
      setFlow(next);
      if (next.phase !== "uncertain") {
        writePendingStart(null);
      }
      if (next.phase === "started") {
        if (job.job_id === selectedJobId && files === attachments) setAttachments([]);
        if (
          response.status === 201 && data?.idempotent_replay === false &&
          data.start_request_id === reqId && data.job_id === job.job_id &&
          context !== null && startContext.current === context && selection && selectedPdf
        ) {
          void analysis.analyze(next.runId, selection, async (signal) => {
            const detail = await fetch(`/api/harness/runs/${encodeURIComponent(next.runId)}`, {
              credentials: "omit", cache: "no-store", signal,
            });
            if (!detail.ok || startContext.current !== context) return false;
            const snapshot = await detail.json();
            const registered = parseAttachmentSummaries(snapshot?.attachments)?.[index];
            return snapshot?.run_id === next.runId && registered?.id === selection.id &&
              registered.name === selectedPdf.name && registered.size_bytes === selectedPdf.size_bytes;
          });
        }
        await loadCatalogAndRuns();
      }
    } catch {
      setFlow(onStartTransportError(submitting));
    } finally {
      submittingRef.current = false;
    }
  }

  async function handleLookupExistingRequest() {
    if (flow.phase !== "uncertain" || lookingUp) return;
    setLookingUp(true);
    try {
      const response = await fetch(`/api/harness/starts/${encodeURIComponent(flow.startRequestId)}`, {
        credentials: "omit",
      });
      const data = (await response.json().catch(() => null)) as Record<string, unknown> | null;
      const next = onLookupResponse(flow, response.status, data);
      setFlow(next);
      if (next.phase !== "uncertain") {
        writePendingStart(null);
      }
      if (next.phase === "started") {
        setAttachments([]);
        await loadCatalogAndRuns();
      }
    } catch {
      // Lookup failure never proves non-creation; remain in uncertain state.
    } finally {
      setLookingUp(false);
    }
  }

  function handlePrepareSeparateRun() {
    startContext.current = Symbol();
    clearAnalysis();
    setFlow((prev) => resetForExplicitNewRun(prev));
  }

  return (
    <div className="flex flex-col gap-4 px-4 lg:px-6">
      <Card>
        <CardHeader className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <CardTitle>취약점 점검 시작</CardTitle>
            <CardDescription>
              점검 설정을 만들거나 기존 설정을 고른 뒤, 아래 점검 시작 버튼을 누르세요.
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <ExperimentConfigSheet
              startOpen={requestedCreate}
              providers={providers}
              providersUnavailable={providersUnavailable}
              workerProfiles={workerProfiles}
              workerGroups={workerGroups}
              checklistPdfs={checklistPdfs}
              onSaved={(savedId) => {
                setSelectedJobId(savedId);
                void loadCatalogAndRuns();
              }}
            />
            {selectedJob && (
              <ExperimentConfigSheet
                job={selectedJob}
                providers={providers}
                providersUnavailable={providersUnavailable}
                workerProfiles={workerProfiles}
                workerGroups={workerGroups}
                checklistPdfs={checklistPdfs}
                onSaved={(savedId) => {
                  setSelectedJobId(savedId);
                  void loadCatalogAndRuns();
                }}
              />
            )}
            {selectedJob && xssCredentialsAvailable(selectedJob.worker_profiles, selectedJob.worker_profiles_resolved) && (
              <XssCredentialSheet key={selectedJob.job_id} jobId={selectedJob.job_id} />
            )}
            <Button variant="outline" size="sm" onClick={() => void loadCatalogAndRuns()} disabled={loading}>
              <RefreshCwIcon />
              새로 고침
            </Button>
          </div>
        </CardHeader>
        <CardContent className="grid gap-4">
          <div className="grid gap-2 rounded-lg border bg-primary/5 p-4 text-sm sm:grid-cols-2">
            <p><span className="font-semibold text-primary">1. 설정 선택</span><br />대상과 점검 유형을 새로 입력하거나 기존 설정을 선택하세요.</p>
            <p><span className="font-semibold text-primary">2. 점검 시작</span><br />API 키는 <Link href="/system/llm/" className="underline">시스템 → LLM</Link>에서 제공자별로 설정한 뒤 아래 버튼으로 실행하세요.</p>
          </div>
          {loadError && (
            <Alert variant="destructive">
              <AlertTitle>조회 오류</AlertTitle>
              <AlertDescription>{loadError}</AlertDescription>
            </Alert>
          )}
          {controlError && <p role="alert" className="text-destructive text-sm">{controlError}</p>}
          {requestedJobId && selectedJobId === requestedJobId && (
            <p role="status" className="text-muted-foreground text-sm">
              파일 작업 {selectedJobId} 선택됨. 실행은 별도로 시작해야 합니다.
            </p>
          )}

          {invalidJobs.length > 0 && (
            <details className="rounded-md border border-amber-500/40 bg-amber-500/10 text-sm" role="status">
              <summary className="cursor-pointer px-3 py-2 font-medium">
                실행할 수 없는 설정 파일 {invalidJobs.length}개 (검증 실패 · 목록에서 제외됨)
              </summary>
              <ul aria-label="검증 실패 설정 목록" className="grid gap-1 border-t px-3 py-2 text-xs">
                {invalidJobs.map((item) => (
                  <li key={item.job_id} className="wrap-anywhere">
                    <span className="font-mono font-medium">{item.job_id}</span>: {item.error}
                  </li>
                ))}
              </ul>
            </details>
          )}
          {jobs.length === 0 && !loading && !loadError && (
            <p className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
              아직 점검 설정이 없습니다. 위의 새 점검 시작 버튼으로 첫 설정을 만들어 주세요.
            </p>
          )}
          {jobs.length > 0 && (
            <div className="grid gap-3">
              <details className="rounded-md border">
              <summary className="cursor-pointer px-3 py-2 text-sm font-medium">기존 점검 설정 목록 ({jobs.length}개)</summary>
              <ul aria-label="실험 설정 목록" className="divide-y border-t">
                {jobs.map((job) => {
                  const active = activeRunForJob(runs, job.job_id);
                  const remaining = remainingRunSeconds(job, active, now);
                  return (
                    <li key={job.job_id} className="flex flex-wrap items-center justify-between gap-2 p-3">
                      <button
                        type="button"
                        className="min-w-0 text-left font-medium text-sm hover:underline"
                        onClick={() => setSelectedJobId(job.job_id)}
                        disabled={!canSubmitNewStart(flow)}
                        aria-current={selectedJobId === job.job_id ? "true" : undefined}
                      >
                        {job.name} <span className="text-muted-foreground">({job.job_id})</span>
                      </button>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-muted-foreground text-xs">
                          {active ? `남은 시간(설정 기준 추정): ${remaining === null ? "확인 불가" :
                            `${Math.floor(remaining / 60)}분 ${String(remaining % 60).padStart(2, "0")}초`}` : "실행 중 아님"}
                        </span>
                        <RunControlSlot
                          run={active}
                          busy={controlBusy}
                          onAction={(runId, action) => void runControl(runId, action)}
                        />
                      </div>
                    </li>
                  );
                })}
              </ul>
              </details>
              <div className="flex flex-wrap items-center gap-3">
                <label htmlFor="harness-job-select" className="text-sm font-medium">
                  실행할 점검 설정
                </label>
                <NativeSelect
                  id="harness-job-select"
                  value={selectedJobId}
                  onChange={(event) => setSelectedJobId(event.currentTarget.value)}
                  disabled={!canSubmitNewStart(flow)}
                >
                  {jobs.map((job) => (
                    <NativeSelectOption key={job.job_id} value={job.job_id}>
                      {job.name} ({job.job_id})
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </div>

              {selectedJob && (
                <div className="rounded-md border bg-muted/30 p-3 text-sm grid gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{selectedJob.name}</span>
                    {selectedJob.has_criteria && <Badge variant="secondary">기준 포함</Badge>}
                    {selectedJob.auto_criteria && <Badge variant="secondary">기준 자동 생성</Badge>}
                    {contextModeOf(selectedJob) !== "legacy" && (
                      <Badge variant="outline">{contextModeLabel(selectedJob)}</Badge>
                    )}
                  </div>
                  <WorkerScopeBadges
                    workerProfiles={selectedJob.worker_profiles}
                    resolved={selectedJob.worker_profiles_resolved}
                  />
                  <p className="text-muted-foreground whitespace-pre-wrap break-words">{selectedJob.objective}</p>
                  <dl className="grid grid-cols-1 gap-1 text-xs sm:grid-cols-2">
                    <div>
                      <dt className="font-medium inline">대상 URL: </dt>
                      <dd className="inline font-mono">{selectedJob.target.base_url}</dd>
                    </div>
                    <div>
                      <dt className="font-medium inline">허용 호스트: </dt>
                      <dd className="inline font-mono">{selectedJob.target.allowed_hosts.join(", ")}</dd>
                    </div>
                    <div>
                      <dt className="font-medium inline">예산: </dt>
                      <dd className="inline font-mono">
                        rounds={selectedJob.budgets.max_rounds}, steps={selectedJob.budgets.max_total_steps}, calls=
                        {selectedJob.budgets.max_total_tool_calls}
                      </dd>
                    </div>
                    <div>
                      <dt className="inline font-medium">컨텍스트 모드: </dt>
                      <dd className="inline font-mono">{contextModeLabel(selectedJob)}</dd>
                    </div>
                    <div>
                      <dt className="font-medium inline">프로바이더: </dt>
                      <dd className="inline font-mono">
                        {selectedJob.planner_provider &&
                        selectedJob.worker_provider &&
                        selectedJob.planner_provider.file_name !== selectedJob.worker_provider.file_name
                          ? `플래너: ${selectedJob.planner_provider.file_name ?? selectedJob.planner_provider.source} / 워커: ${selectedJob.worker_provider.file_name ?? selectedJob.worker_provider.source}`
                          : (selectedJob.provider.file_name ?? selectedJob.provider.source)}
                      </dd>
                    </div>
                    <div>
                      <dt className="font-medium inline">Judge 제공자: </dt>
                      <dd className="inline font-mono">
                        {selectedJob.judge_provider?.file_name ?? "사용 안 함"}
                      </dd>
                    </div>
                    {profileOverrideSummary(selectedJob) && (
                      <div className="sm:col-span-2">
                        <dt className="inline font-medium">프로필 오버라이드: </dt>
                        <dd className="inline font-mono">{profileOverrideSummary(selectedJob)}</dd>
                      </div>
                    )}
                    {runOptionLabels(selectedJob).length > 0 && (
                      <div className="sm:col-span-2">
                        <dt className="inline font-medium">실행 옵션 (파일 전용): </dt>
                        <dd className="inline-flex flex-wrap gap-1 align-middle">
                          {runOptionLabels(selectedJob).map((label) => (
                            <Badge key={label} variant="outline" className="font-normal">
                              {label}
                            </Badge>
                          ))}
                        </dd>
                      </div>
                    )}
                    {coverageUnlockLabels(selectedJob).length > 0 && (
                      <div className="sm:col-span-2">
                        <dt className="inline font-medium">Coverage Unlock: </dt>
                        <dd className="inline-flex flex-wrap gap-1 align-middle">
                          {coverageUnlockLabels(selectedJob).map((label) => (
                            <Badge key={label} variant="outline" className="font-normal">
                              {label}
                            </Badge>
                          ))}
                        </dd>
                      </div>
                    )}
                    {serverOptionLabels(serverOptions).length > 0 && (
                      <div className="sm:col-span-2">
                        <dt className="inline font-medium">작업 서버 실행 방식: </dt>
                        <dd className="inline-flex flex-wrap gap-1 align-middle">
                          {serverOptionLabels(serverOptions).map((label) => (
                            <Badge key={label} variant="secondary" className="font-normal">
                              {label}
                            </Badge>
                          ))}
                        </dd>
                      </div>
                    )}
                    {verificationOptionLabels(selectedJob).length > 0 && (
                      <div className="sm:col-span-2">
                        <dt className="inline font-medium">검증 옵션: </dt>
                        <dd className="inline-flex flex-wrap gap-1 align-middle">
                          {verificationOptionLabels(selectedJob).map((label) => (
                            <Badge key={label} variant="outline" className="font-normal">
                              {label}
                            </Badge>
                          ))}
                        </dd>
                      </div>
                    )}
                    {selectedJob.checklist_pdf && (
                      <div className="sm:col-span-2">
                        <dt className="font-medium inline">점검 기준표 PDF: </dt>
                        <dd className="inline font-mono">
                          {selectedJob.checklist_pdf.path ?? selectedJob.checklist_pdf.file_name} ({selectedJob.checklist_pdf.target_kind})
                        </dd>
                      </div>
                    )}
                    {selectedJob.contract_checks && (
                      <div className="sm:col-span-2">
                        <dt className="font-medium inline">계약 점검 카탈로그: </dt>
                        <dd className="inline font-mono">
                          {selectedJob.contract_checks.catalog_id} ({selectedJob.contract_checks.items}개 · {selectedJob.contract_checks.planner_claim})
                        </dd>
                      </div>
                    )}
                    {selectedJob.auth_header && (
                      <div className="sm:col-span-2">
                        <dt className="font-medium inline">인증 헤더 선언: </dt>
                        <dd className="inline font-mono">
                          {selectedJob.auth_header.name} (환경변수 {selectedJob.auth_header.value_env} — 비밀값 비공개)
                        </dd>
                      </div>
                    )}
                  </dl>
                  {startRefusals.map((line) => (
                    <p key={line} role="alert" className="text-destructive text-xs">
                      {line}
                    </p>
                  ))}
                  {startNoticeLines(selectedJob).map((line) => (
                    <p key={line} className="text-muted-foreground text-xs">
                      {line}
                    </p>
                  ))}
                </div>
              )}

              <div className="grid gap-3 rounded-lg border border-primary/30 bg-primary/5 p-3">
                {selectedJob && (hasJudgeConfigured || selectedJob.xss_browser) && (
                  <div className="flex flex-wrap items-center gap-4 text-xs">
                    {hasJudgeConfigured && (
                      <label className="flex cursor-pointer items-center gap-1.5">
                        <Checkbox
                          checked={effectiveJudgeOnCancel}
                          disabled={!canEditAttachments}
                          onCheckedChange={(checked) => setStartJudgeOnCancel(checked === true)}
                        />
                        <span>취소 시 Judge 실행 (`judge_on_cancel`)</span>
                      </label>
                    )}
                    {selectedJob.xss_browser && (
                      <label className="flex cursor-pointer items-center gap-1.5">
                        <Checkbox
                          checked={effectiveXssBrowserEnabled}
                          disabled={!canEditAttachments}
                          onCheckedChange={(checked) => setStartXssBrowserEnabled(checked === true)}
                        />
                        <span>
                          XSS 브라우저 관찰 활성화 (`xss_browser_enabled`)
                          {!serverXssAvailable && effectiveXssBrowserEnabled ? " — 서버 비활성" : ""}
                        </span>
                      </label>
                    )}
                  </div>
                )}
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    type="button"
                    onClick={() => void handleStartNewRun()}
                    disabled={!canEditAttachments || startRefusals.length > 0}
                  >
                    <PlayIcon />
                    {flow.phase === "submitting" ? "시작 요청 전송 중…" : "선택한 설정으로 점검 시작"}
                  </Button>
                  <input ref={attachmentInput} type="file" multiple hidden onChange={handleAttachFiles} />
                  <Button
                    type="button"
                    variant="outline"
                    disabled={!canEditAttachments}
                    onClick={() => attachmentInput.current?.click()}
                  >
                    <PaperclipIcon />
                    {readingAttachments ? "첨부 파일 읽는 중…" : "텍스트 또는 PDF 첨부"}
                  </Button>
                  {flow.phase === "uncertain" && (
                    <span className="text-xs text-muted-foreground">
                      기존 요청의 생성 여부가 확정되기 전에는 새 실행을 시작할 수 없습니다.
                    </span>
                  )}
                </div>
              </div>
              {attachments.length > 0 && (
                <ul aria-label="선택한 첨부 파일" className="grid gap-1 text-sm">
                  {attachments.map(({ name, size_bytes }, index) => (
                    <li key={index} className="flex items-center gap-2">
                      <span className="min-w-0 break-all">{name}</span>
                      <span className="shrink-0 text-muted-foreground">{size_bytes}바이트</span>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={!canEditAttachments}
                        onClick={() => {
                          if (attachmentRead.current || submittingRef.current) return;
                          setAttachments((previous) => previous.filter((_, item) => item !== index));
                          setAttachmentError(null);
                        }}
                      >
                        제거
                      </Button>
                    </li>
                  ))}
                </ul>
              )}
              <PdfAnalysisControls
                documents={attachments.flatMap((file, index) => "media_type" in file ?
                  [{ id: documentIdAt(index), name: file.name, position: index + 1 }] : [])}
                disabled={!canEditAttachments || startRefusals.length > 0}
                onAnalyze={(selection) => void handleStartNewRun(selection)}
                start
              />
              {attachmentError && <p role="alert" className="text-sm text-destructive">{attachmentError}</p>}
            </div>
          )}

          {flow.phase === "uncertain" && (
            <Alert variant="destructive">
              <ShieldAlertIcon />
              <AlertTitle>시작 여부 확인 불가 — 자동 재시도하지 않습니다</AlertTitle>
              <AlertDescription className="grid gap-2">
                <p>
                  {flow.message} (요청 ID: <code>{flow.startRequestId}</code>)
                </p>
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => void handleLookupExistingRequest()}
                    disabled={lookingUp}
                  >
                    <SearchCheckIcon />
                    {lookingUp ? "확인 중…" : "기존 요청 상태 확인 (재조회)"}
                  </Button>
                </div>
              </AlertDescription>
            </Alert>
          )}

          {flow.phase === "confirmed_not_created" && (
            <Alert>
              <AlertTitle>실행 생성되지 않음 확인</AlertTitle>
              <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
                <span>{flow.reason}</span>
                <Button type="button" size="sm" variant="outline" onClick={handlePrepareSeparateRun}>
                  새 실행 준비
                </Button>
              </AlertDescription>
            </Alert>
          )}

          {flow.phase === "started" && (
            <Alert>
              <AlertTitle>{flow.replayed ? "기존 실행으로 복구됨" : "새 실행 시작됨"}</AlertTitle>
              <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  실행 ID: <code className="font-mono font-semibold">{flow.runId}</code>
                </span>
                <div className="flex flex-wrap gap-2">
                  <Button asChild size="sm" variant="default">
                    <Link href={`/function/tasks/detail?run_id=${encodeURIComponent(flow.runId)}`}>실행 상세 열기</Link>
                  </Button>
                  <Button type="button" size="sm" variant="outline" onClick={handlePrepareSeparateRun}>
                    별도 새 실행 준비
                  </Button>
                </div>
              </AlertDescription>
            </Alert>
          )}
          <PdfAnalysisResult analysis={analysis} />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>실행 목록</CardTitle>
          <CardDescription>각 실행은 하네스 실행 기록(`run_id`, `run.sqlite3`)을 기준으로 조회됩니다.</CardDescription>
        </CardHeader>
        <CardContent>
          {runs.length === 0 ? (
            <p className="rounded-lg border border-dashed p-8 text-center text-sm text-muted-foreground">
              아직 실행 기록이 없습니다.
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>실행 ID</TableHead>
                  <TableHead>작업</TableHead>
                  <TableHead>상태</TableHead>
                  <TableHead>목표 판정</TableHead>
                  <TableHead>제어</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {runs.map((run) => {
                  const outcome = classifyRunOutcome(run);
                  return (
                    <TableRow key={run.run_id}>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-2">
                          <Link
                            className="font-mono text-xs font-medium hover:underline"
                            href={`/function/tasks/detail?run_id=${encodeURIComponent(run.run_id)}`}
                          >
                            {run.run_id}
                          </Link>
                          <RunSourceBadge run={run} />
                        </div>
                      </TableCell>
                      <TableCell>{run.job_id}</TableCell>
                      <TableCell>
                        <Badge variant={run.read_error ? "destructive" : "outline"}>{statusLabel(run.status)}</Badge>
                      </TableCell>
                      <TableCell>{run.read_error ? "조회 오류" : outcome ? outcome.label : "진행 중"}</TableCell>
                      <TableCell>
                        <RunControlSlot
                          run={run}
                          busy={controlBusy}
                          onAction={(runId, action) => void runControl(runId, action)}
                        />
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

/** 선언된 실행 범위. "유형 제한 없음"은 worker_profiles 를 생략한 경우에만 표시한다. */
function WorkerScopeBadges({ workerProfiles, resolved }: { workerProfiles?: string[]; resolved?: string[] }) {
  const display = workerScopeDisplay(workerProfiles, resolved);
  return (
    <div
      className="flex flex-wrap items-center gap-1.5 text-xs"
      role="group"
      aria-label={display.kind === "scan" ? "선택한 취약점 점검 유형" : "선언된 워커 프로필"}
    >
      {display.badge && <Badge variant="secondary">{display.badge}</Badge>}
      {display.items.map((item) => (
        <Badge key={item.id} variant="outline" className={display.kind === "explicit" ? "font-mono" : undefined}>
          {item.label}
        </Badge>
      ))}
      {display.note && <span className="text-muted-foreground">{display.note}</span>}
      {display.expandedTo && display.expandedTo.length > 0 && (
        <span className="text-muted-foreground">
          실행 프로필: <span className="font-mono">{display.expandedTo.join(", ")}</span>
        </span>
      )}
    </div>
  );
}
