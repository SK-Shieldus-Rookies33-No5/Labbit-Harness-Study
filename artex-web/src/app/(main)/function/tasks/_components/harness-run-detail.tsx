"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowLeftIcon, DownloadIcon, ExternalLinkIcon, RefreshCwIcon } from "lucide-react";

import { PublishedReportView } from "@/components/harness-report/published-report";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { createInFlightGuard, isLiveRunStatus } from "@/lib/harness-intent-graph";
import {
  classifyPublication,
  classifyRunOutcome,
  formatPermissionStatus,
  type HarnessAttachmentSummary,
  type HarnessRunSnapshot,
  isHarnessRunSnapshot,
  isManagedRun,
  type PermissionRecord,
  type PublicationView,
  parseAttachmentSummaries,
  type RevisionEntry,
} from "@/lib/harness-jobs";

import { XssFiresTab } from "../detail/_tabs/xss-fires-tab";
import { HarnessIntentGraphCard } from "./harness-intent-graph";
import { PdfAnalysisControls, PdfAnalysisResult, usePdfAnalysis } from "./harness-pdf-analysis";
import { RunControlSlot, RunSourceBadge, statusLabel, useRunControl } from "./harness-run-controls";

interface PermissionActivityEvent {
  seq: number;
  ts: string;
  event: string;
  round_index: number;
  intent_id: string;
  worker_run_id: string;
}

export function HarnessRunDetail({ runId }: { runId: string }) {
  const [run, setRun] = React.useState<HarnessRunSnapshot | null>(null);
  const [attachments, setAttachments] = React.useState<HarnessAttachmentSummary[] | null>([]);
  const [error, setError] = React.useState<string | null>(null);
  const [permissions, setPermissions] = React.useState<PermissionRecord[]>([]);
  const [permissionEvents, setPermissionEvents] = React.useState<PermissionActivityEvent[]>([]);
  const [permissionsError, setPermissionsError] = React.useState<string | null>(null);
  const [permissionsTruncated, setPermissionsTruncated] = React.useState(false);
  const [revisions, setRevisions] = React.useState<RevisionEntry[]>([]);
  const [selectedRevision, setSelectedRevision] = React.useState<number | null>(null);
  const [revisionsVerifiedSeq, setRevisionsVerifiedSeq] = React.useState(0);
  const [publication, setPublication] = React.useState<PublicationView | null>(null);
  const [pollWarning, setPollWarning] = React.useState<string | null>(null);
  const [refreshToken, setRefreshToken] = React.useState(0);
  const guardRef = React.useRef(createInFlightGuard());
  const loadSeqRef = React.useRef(0);
  const analysis = usePdfAnalysis();
  const clearAnalysis = analysis.clear;

  const clearProtectedState = React.useCallback(() => {
    clearAnalysis();
    setRun(null);
    setAttachments([]);
    setPermissions([]);
    setPermissionEvents([]);
    setPermissionsError(null);
    setPermissionsTruncated(false);
    setRevisions([]);
    setSelectedRevision(null);
    setPublication(null);
  }, [clearAnalysis]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: Private output belongs to this run.
  React.useLayoutEffect(() => {
    clearAnalysis();
  }, [runId, clearAnalysis]);

  const loadRun = React.useCallback(
    async (options?: { background?: boolean }) => {
      const background = options?.background === true;
      const controller = guardRef.current.tryEnter(!background);
      if (!controller) return;

      const seq = ++loadSeqRef.current;

      if (!background) {
        setError(null);
        setPermissionsError(null);
      }
      try {
        const path = `/api/harness/runs/${encodeURIComponent(runId)}`;
        const request = { credentials: "omit" as const, signal: controller.signal };
        const supplemental = Promise.all([
          fetch(`${path}/permissions`, request).catch(() => null),
          fetch(`${path}/report/revisions`, request).catch(() => null),
        ]);
        const runRes = await fetch(path, request);
        if (controller.signal.aborted || seq !== loadSeqRef.current) return;
        if (runRes.status === 401 || runRes.status === 403) {
          clearProtectedState();
          setPollWarning(null);
          setError("이 실행 기록을 조회할 권한이 없습니다.");
          return;
        }
        if (runRes.status === 404) {
          clearProtectedState();
          setPollWarning(null);
          setError("해당 실행 기록을 찾을 수 없습니다.");
          return;
        }
        if (!runRes.ok) {
          if (background) {
            setPollWarning("실시간 상태 갱신에 일시적으로 실패했습니다. 다음 주기에 다시 시도합니다.");
          } else {
            clearProtectedState();
            setError("실행 상태를 조회할 수 없습니다.");
          }
          return;
        }
        const runJson = (await runRes.json()) as unknown;
        if (controller.signal.aborted || seq !== loadSeqRef.current) return;
        if (!isHarnessRunSnapshot(runJson) || runJson.run_id !== runId) {
          if (background) {
            setPollWarning("실시간 상태 응답을 검증하지 못해 이전 상태를 유지합니다.");
          } else {
            clearProtectedState();
            setError("실행 응답을 검증할 수 없습니다.");
          }
          return;
        }
        setRun(runJson);
        setAttachments(parseAttachmentSummaries("attachments" in runJson ? runJson.attachments : undefined));
        setPollWarning(null);

        const [permsRes, revRes] = await supplemental;
        if (controller.signal.aborted || seq !== loadSeqRef.current) return;
        if (permsRes?.ok) {
          const permsJson = (await permsRes.json()) as {
            records?: PermissionRecord[];
            events?: PermissionActivityEvent[];
            events_truncated?: boolean;
          };
          if (controller.signal.aborted || seq !== loadSeqRef.current) return;
          setPermissions(Array.isArray(permsJson.records) ? permsJson.records : []);
          setPermissionEvents(Array.isArray(permsJson.events) ? permsJson.events : []);
          setPermissionsTruncated(permsJson.events_truncated === true);
          setPermissionsError(null);
        } else {
          setPermissions([]);
          setPermissionEvents([]);
          setPermissionsTruncated(false);
          setPermissionsError("권한 및 활동 기록을 조회할 수 없습니다.");
        }

        const revData = (await revRes?.json().catch(() => null)) as {
          published?: boolean;
          revisions?: RevisionEntry[];
        } | null | undefined;
        if (controller.signal.aborted || seq !== loadSeqRef.current) return;
        if (!revRes?.ok || !revData || !Array.isArray(revData.revisions)) {
          setRevisions([]);
          setSelectedRevision(null);
          setPublication(classifyPublication(
            { status: revRes?.status ?? 0, data: revData ?? null }, null, null, runId, null,
          ));
          return;
        }
        setRevisions(revData.revisions);
        if (revData.published === false || revData.revisions.length === 0) {
          setSelectedRevision(null);
          setPublication({ state: "unpublished", label: "아직 게시되지 않음" });
          return;
        }
        setSelectedRevision((prev) =>
          prev !== null && revData.revisions!.some((r) => r.revision === prev) ? prev : revData.revisions![0].revision,
        );
        setRevisionsVerifiedSeq((s) => s + 1);
      } catch {
        if (!controller.signal.aborted && seq === loadSeqRef.current) {
          if (background) {
            setPollWarning("실시간 상태 갱신 중 일시적인 네트워크 오류가 발생했습니다. 다음 주기에 다시 시도합니다.");
          } else {
            clearProtectedState();
            setError("실행 조회 중 오류가 발생했습니다.");
          }
        }
      } finally {
        if (guardRef.current.leave(controller)) {
          void loadRun();
        }
      }
    },
    [runId, clearProtectedState],
  );
  const reloadRun = React.useCallback(() => loadRun(), [loadRun]);
  const applyRunSnapshot = React.useCallback((snapshot: HarnessRunSnapshot) => {
    setRun((previous) => (previous && previous.run_id === snapshot.run_id ? { ...previous, ...snapshot } : previous));
  }, []);
  const { busy: controlBusy, controlError, runControl } = useRunControl(reloadRun, applyRunSnapshot);

  React.useEffect(() => {
    const controller = new AbortController();
    guardRef.current.mount(controller);
    void loadRun();
    return () => {
      guardRef.current.unmount(controller);
      controller.abort();
    };
  }, [loadRun]);

  React.useEffect(() => {
    if (selectedRevision === null || revisionsVerifiedSeq === 0) return;
    const rev = selectedRevision;
    const controller = new AbortController();
    setPublication(null);
    async function loadPublished() {
      const base = `/api/harness/runs/${encodeURIComponent(runId)}/report/revisions/${rev}/published`;
      try {
        const [jsonRes, mdRes] = await Promise.all([
          fetch(`${base}/json`, { credentials: "omit", signal: controller.signal }),
          fetch(`${base}/markdown`, { credentials: "omit", signal: controller.signal }),
        ]);
        const jsonBody = jsonRes.ok
          ? ((await jsonRes.json().catch(() => null)) as Record<string, unknown> | null)
          : null;
        const mdText = mdRes.ok ? await mdRes.text() : null;
        if (controller.signal.aborted) return;
        setPublication(
          classifyPublication(
            { status: 200, data: { published: true, revisions: [{ revision: rev }] } },
            { status: jsonRes.status, data: jsonBody },
            { status: mdRes.status, text: mdText },
            runId,
            rev,
          ),
        );
      } catch {
        if (!controller.signal.aborted) setPublication({ state: "read_error", label: "조회 오류" });
      }
    }
    void loadPublished();
    return () => {
      controller.abort();
    };
  }, [runId, selectedRevision, revisionsVerifiedSeq]);

  const outcome = run ? classifyRunOutcome(run) : null;
  const isLive = Boolean(run && !run.is_terminal && isLiveRunStatus(run.status));

  React.useEffect(() => {
    if (!isLive) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const schedule = () => {
      timer = setTimeout(async () => {
        await loadRun({ background: true });
        if (!cancelled) schedule();
      }, 3000);
    };
    schedule();
    return () => {
      cancelled = true;
      if (timer !== null) clearTimeout(timer);
    };
  }, [isLive, loadRun]);

  const [htmlBusy, setHtmlBusy] = React.useState(false);

  const openHtmlReport = React.useCallback(
    async (revision: number) => {
      setHtmlBusy(true);
      try {
        const url = `/api/harness/runs/${encodeURIComponent(runId)}/report/revisions/${revision}/published/html`;
        const res = await fetch(url, { credentials: "omit" });
        if (!res.ok) return;
        const htmlText = await res.text();
        const blob = new Blob([htmlText], { type: "text/html; charset=utf-8" });
        const blobUrl = URL.createObjectURL(blob);
        window.open(blobUrl, "_blank", "noopener,noreferrer");
        window.setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
      } finally {
        setHtmlBusy(false);
      }
    },
    [runId],
  );

  return (
    <div className="flex flex-1 flex-col gap-4">
      <header className="sticky top-0 z-10 flex flex-wrap items-center gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <SidebarTrigger className="-ml-1" />
        <Button asChild variant="ghost" size="icon" className="size-7" aria-label="작업 목록으로 돌아가기">
          <Link href="/function/tasks">
            <ArrowLeftIcon />
          </Link>
        </Button>
        <h1 className="min-w-0 flex-1 truncate font-semibold text-sm">{run?.job_id ?? "하네스 실행 상세"}</h1>
        <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{runId}</code>
        {run?.run_id === runId && <RunSourceBadge run={run} />}
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => {
            setRefreshToken((t) => t + 1);
            void loadRun();
          }}
        >
          <RefreshCwIcon />
          새로 고침
        </Button>
      </header>

      <div className="grid gap-4 px-4 lg:px-6">
        {error && (
          <Alert variant="destructive">
            <AlertTitle>조회 불가</AlertTitle>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        {pollWarning && (
          <Alert>
            <AlertTitle>실시간 갱신 주의</AlertTitle>
            <AlertDescription>{pollWarning}</AlertDescription>
          </Alert>
        )}

        {run?.run_id === runId && (
          <>
            <Card>
              <CardHeader>
                <CardTitle>{run.objective}</CardTitle>
              </CardHeader>
              <CardContent className="grid gap-2 text-sm">
                {controlError && (
                  <Alert variant="destructive">
                    <AlertTitle>실행 제어 오류</AlertTitle>
                    <AlertDescription>{controlError}</AlertDescription>
                  </Alert>
                )}
                <div className="flex flex-wrap items-center gap-3">
                  <span>
                    상태: <Badge variant={run.read_error ? "destructive" : "outline"}>{statusLabel(run.status)}</Badge>
                  </span>
                  <RunControlSlot
                    run={run}
                    busy={controlBusy}
                    onAction={(id, action) => void runControl(id, action)}
                  />
                  {run.stop_reason && (
                    <span>
                      종료 사유: <code>{run.stop_reason}</code>
                    </span>
                  )}
                  {outcome && (
                    <span>
                      목표 판정:{" "}
                      <Badge variant={outcome.code === "achieved" ? "default" : "secondary"}>{outcome.label}</Badge>
                    </span>
                  )}
                </div>
              </CardContent>
            </Card>

            <Tabs defaultValue="activity" className="grid gap-4">
              <TabsList aria-label="실행 상세 보기">
                <TabsTrigger value="activity">실행 및 보고서</TabsTrigger>
                {/* Run-scoped XSS and PDF actions exist only for managed runs; CLI and unknown sources are read-only. */}
                {isManagedRun(run) && <TabsTrigger value="xss-fires">XSS 발화</TabsTrigger>}
              </TabsList>
              <TabsContent value="activity" className="grid gap-4">

            {(attachments === null || attachments.length > 0) && (
              <Card>
                <CardHeader><CardTitle>첨부 파일</CardTitle></CardHeader>
                <CardContent className="text-sm">
                  {attachments === null ? (
                    <p role="status">첨부 목록을 확인할 수 없습니다</p>
                  ) : (
                    <ul className="grid gap-2">
                      {attachments.map(({ name, size_bytes }, index) => (
                        <li key={index} className="flex gap-2">
                          <span className="min-w-0 break-all">{name}</span>
                          <span className="shrink-0 text-muted-foreground">{size_bytes}바이트</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </CardContent>
                {attachments && isManagedRun(run) && (
                  <CardContent className="grid gap-3 text-sm">
                    <PdfAnalysisControls
                      key={runId}
                      documents={attachments.flatMap((file, index) => file.id ?
                        [{ id: file.id, name: file.name, position: index + 1 }] : [])}
                      disabled={analysis.busy}
                      onChange={clearAnalysis}
                      onAnalyze={(selection) => void analysis.analyze(runId, selection)}
                    />
                    <PdfAnalysisResult analysis={analysis} />
                  </CardContent>
                )}
              </Card>
            )}

            <HarnessIntentGraphCard key={runId} runId={runId} isLive={isLive} refreshToken={refreshToken} />

            <Card>
              <CardHeader className="flex flex-wrap items-center justify-between gap-2">
                <CardTitle>권한 및 재신청 기록</CardTitle>
                {(permissions.length > 0 || permissionEvents.length > 0) && (
                  <Badge variant="secondary">
                    권한 {permissions.length} · 이벤트 {permissionEvents.length}
                  </Badge>
                )}
              </CardHeader>
              <CardContent className="grid gap-3">
                {permissionsError ? (
                  <Alert variant="destructive">
                    <AlertTitle>권한 기록 조회 오류</AlertTitle>
                    <AlertDescription>{permissionsError}</AlertDescription>
                  </Alert>
                ) : permissions.length === 0 ? (
                  <p className="text-sm text-muted-foreground">기록된 권한 거부 또는 재신청 이력이 없습니다.</p>
                ) : (
                  <ul
                    className="grid max-h-80 gap-2 overflow-y-auto overscroll-contain pr-1 text-sm"
                    aria-label="권한 기록"
                  >
                    {permissions.map((perm, idx) => {
                      const fmt = formatPermissionStatus(perm);
                      return (
                        <li
                          key={`${perm.status}-${perm.denial_seq ?? idx}`}
                          className="rounded border p-2.5 grid gap-1"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge variant={fmt.approved ? "default" : "secondary"}>{fmt.label}</Badge>
                            {perm.reason_code && <code>{perm.reason_code}</code>}
                            {perm.intent_ids.length > 0 && (
                              <span className="text-xs text-muted-foreground">
                                인텐트: {perm.intent_ids.join(", ")}
                              </span>
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
                {permissionEvents.length > 0 && (
                  <div className="grid gap-1.5 border-t pt-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="font-medium text-xs text-muted-foreground">독립 작업 및 권한 이벤트</h3>
                      {permissionsTruncated && <Badge variant="outline">일부만 조회됨</Badge>}
                    </div>
                    <ul
                      className="grid max-h-60 gap-1 overflow-y-auto overscroll-contain rounded border bg-muted/20 p-2 text-xs"
                      aria-label="독립 작업 및 권한 이벤트"
                    >
                      {permissionEvents.map((ev) => (
                        <li key={ev.seq} className="flex flex-wrap items-center gap-2 font-mono">
                          <span>#{ev.seq}</span>
                          <Badge variant="outline">{ev.event}</Badge>
                          {ev.intent_id && <span>intent={ev.intent_id}</span>}
                          {ev.worker_run_id && <span>worker={ev.worker_run_id}</span>}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="flex flex-wrap items-center justify-between gap-2">
                <CardTitle>게시 보고서</CardTitle>
                {revisions.length > 0 && selectedRevision !== null && (
                  <NativeSelect
                    value={String(selectedRevision)}
                    onChange={(event) => {
                      setPublication(null);
                      setSelectedRevision(Number(event.currentTarget.value));
                    }}
                  >
                    {revisions.map((rev) => (
                      <NativeSelectOption key={rev.revision} value={String(rev.revision)}>
                        리비전 {rev.revision}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                )}
              </CardHeader>
              <CardContent className="grid gap-3">
                {publication === null && <p className="text-sm text-muted-foreground">게시 보고서 불러오는 중…</p>}
                {publication?.state === "unpublished" && (
                  <p className="text-sm text-muted-foreground">{publication.label}</p>
                )}
                {publication?.state === "read_error" && (
                  <Alert variant="destructive">
                    <AlertTitle>{publication.label}</AlertTitle>
                    <AlertDescription>게시 리비전의 판정 또는 보고서를 검증할 수 없습니다.</AlertDescription>
                  </Alert>
                )}
                {publication?.state === "published" && (
                  <div className="grid gap-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge>리비전 {publication.revision}</Badge>
                        <Badge variant="outline">{publication.outcomeLabel}</Badge>
                        <code className="text-xs">{String(publication.settlement.id)}</code>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={htmlBusy}
                          onClick={() => void openHtmlReport(publication.revision)}
                        >
                          <ExternalLinkIcon className="mr-1.5 size-3.5" />
                          {htmlBusy ? "생성 중…" : "HTML 보고서 보기"}
                        </Button>
                        <Button asChild variant="outline" size="sm">
                          <a
                            href={`/api/harness/runs/${encodeURIComponent(runId)}/report/revisions/${publication.revision}/published/html`}
                            download={`${runId}.rev-${String(publication.revision).padStart(4, "0")}.html`}
                          >
                            <DownloadIcon className="mr-1.5 size-3.5" />
                            HTML 다운로드
                          </a>
                        </Button>
                        <Button asChild variant="outline" size="sm">
                          <a
                            href={`/api/harness/runs/${encodeURIComponent(runId)}/report/revisions/${publication.revision}/published/docx`}
                            download={`${runId}.rev-${String(publication.revision).padStart(4, "0")}.docx`}
                          >
                            <DownloadIcon className="mr-1.5 size-3.5" />
                            DOCX 다운로드
                          </a>
                        </Button>
                      </div>
                    </div>
                    <PublishedReportView report={publication.report} markdown={publication.markdown} runId={runId} />
                  </div>
                )}
              </CardContent>
            </Card>
              </TabsContent>
              {isManagedRun(run) && (
                <TabsContent value="xss-fires">
                  <XssFiresTab runId={runId} refreshToken={refreshToken} />
                </TabsContent>
              )}
            </Tabs>
          </>
        )}
      </div>
    </div>
  );
}
