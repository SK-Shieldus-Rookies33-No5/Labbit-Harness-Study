"use client";

/*
 * Archive run detail. Adapted from the archive viewer detail page (itself from Artex KO Plus
 * TaskDetailInner/TaskDetailPage, web/src/app/(main)/function/tasks/detail/page.tsx at
 * 556495c, AGPL-3.0, see LICENSE-ARTEX). The current lifecycle and the published verdict of a
 * revision are read separately; the published report uses the unified report view.
 */

import * as React from "react";

import Link from "next/link";

import { ArrowLeftIcon } from "lucide-react";

import { ArchiveActivityTab, useRunActivity } from "@/components/harness-archive/activity-tab";
import { ArchiveIntentGraph } from "@/components/harness-archive/intent-graph";
import { ArchiveReportTab } from "@/components/harness-archive/report-tab";
import { RunIdForm } from "@/components/harness-archive/run-id-form";
import { ArchiveTrafficTab } from "@/components/harness-archive/traffic-tab";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ARCHIVE_PAGE, isRunId, readApiPath, runDetailHref, runIdFromQuery } from "@/lib/harness-read/run-routes.mjs";
import { currentOutcomeLabel, getRunJSON, isRunSnapshot, lifecycleLabel } from "@/lib/harness-read/run-view.mjs";

type RunSnapshot = {
  run_id: string;
  status: string;
  stop_reason?: string | null;
  objective: { objective: string };
  is_terminal: boolean;
  objective_outcome?: string | null;
};
type SnapshotState = { run?: RunSnapshot; error?: string; message?: string };

function ActivityPanel({ runId, graph = false }: { runId: string; graph?: boolean }) {
  const activity = useRunActivity(runId, { stream: !graph });
  return graph ? <ArchiveIntentGraph runId={runId} activity={activity} /> : <ArchiveActivityTab activity={activity} />;
}

function RunInspection({ runId }: { runId: string }) {
  const [tab, setTab] = React.useState("report");
  return (
    <Tabs value={tab} onValueChange={setTab} className="grid gap-4">
      <TabsList aria-label="실행 기록">
        <TabsTrigger value="report">보고서</TabsTrigger>
        <TabsTrigger value="activity">활동</TabsTrigger>
        <TabsTrigger value="traffic">트래픽</TabsTrigger>
        <TabsTrigger value="graph">인텐트 그래프</TabsTrigger>
      </TabsList>
      {/* Only the active tab mounts, so leaving the activity tab closes its event stream. */}
      <TabsContent value="report">{tab === "report" && <ArchiveReportTab runId={runId} />}</TabsContent>
      <TabsContent value="activity">{tab === "activity" && <ActivityPanel runId={runId} />}</TabsContent>
      <TabsContent value="traffic">{tab === "traffic" && <ArchiveTrafficTab runId={runId} />}</TabsContent>
      <TabsContent value="graph">{tab === "graph" && <ActivityPanel runId={runId} graph />}</TabsContent>
    </Tabs>
  );
}

function RunSnapshotCard({ runId }: { runId: string }) {
  const [state, setState] = React.useState<SnapshotState>({});

  React.useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const { status, data } = (await getRunJSON(readApiPath(`/runs/${runId}`), controller.signal)) as {
          status: number;
          data?: RunSnapshot;
        };
        if (controller.signal.aborted) return;
        if (status === 404) return setState({ error: "해당 실행 ID의 현재 상태를 찾을 수 없습니다." });
        if (status === 409) {
          return setState({ message: "현재 상태는 아직 게시되지 않았습니다. 보관된 활동 기록을 열 수 있습니다." });
        }
        if (status === 502) return setState({ error: "조회 서버에 연결할 수 없습니다." });
        if (status === 503) {
          return setState({ error: "보관본을 지금 읽을 수 없습니다. 닫힌 DB 또는 일관된 백업으로 다시 조회하세요." });
        }
        if (!isRunSnapshot(data) || data?.run_id !== runId) throw new Error("Invalid run snapshot");
        setState({ run: data });
      } catch {
        if (!controller.signal.aborted) setState({ error: "실행 상세 조회 중 오류가 발생했습니다." });
      }
    }
    void load();
    return () => controller.abort();
  }, [runId]);

  if (!state.run) {
    return state.error ? (
      <Alert variant="destructive">
        <AlertDescription>{state.error}</AlertDescription>
      </Alert>
    ) : (
      <p className="text-muted-foreground text-sm" role="status">
        {state.message ?? "실행 상세 불러오는 중…"}
      </p>
    );
  }

  const { run } = state;
  const outcome = currentOutcomeLabel(run) as string | null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{run.objective.objective}</CardTitle>
      </CardHeader>
      <CardContent>
        <dl className="run-fields flex flex-wrap gap-x-6 gap-y-2 text-sm">
          <div className="flex items-center gap-2">
            <dt className="text-muted-foreground">현재 상태</dt>
            <dd>
              <Badge variant="outline">{lifecycleLabel(run.status)}</Badge>
            </dd>
          </div>
          {typeof run.stop_reason === "string" && run.stop_reason && (
            <div className="flex items-center gap-2">
              <dt className="text-muted-foreground">종료 사유</dt>
              <dd>
                <code>{run.stop_reason}</code>
              </dd>
            </div>
          )}
          {outcome && (
            <div className="flex items-center gap-2">
              <dt className="text-muted-foreground">현재 목표 판정</dt>
              <dd>
                <Badge variant={run.objective_outcome === "achieved" ? "default" : "secondary"}>{outcome}</Badge>
              </dd>
            </div>
          )}
        </dl>
      </CardContent>
    </Card>
  );
}

export default function ArchiveDetailPage() {
  const [runId, setRunId] = React.useState<string | null>(null);
  const [ready, setReady] = React.useState(false);

  React.useEffect(() => {
    function readLocation() {
      setRunId(runIdFromQuery(window.location.search.slice(1)) as string | null);
      setReady(true);
    }
    readLocation();
    window.addEventListener("popstate", readLocation);
    return () => window.removeEventListener("popstate", readLocation);
  }, []);

  function open(nextId: string) {
    if (!isRunId(nextId) || nextId === runId) return;
    window.history.pushState(null, "", runDetailHref(nextId));
    setRunId(nextId);
  }

  return (
    <div className="flex flex-1 flex-col gap-4">
      <header className="sticky top-0 z-10 flex flex-wrap items-center gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <SidebarTrigger className="-ml-1" />
        <Button asChild variant="ghost" size="icon" className="size-7" aria-label="실행 목록으로 돌아가기">
          <Link href={ARCHIVE_PAGE}>
            <ArrowLeftIcon />
          </Link>
        </Button>
        <h1 className="min-w-0 flex-1 truncate font-semibold text-sm">실행 상세</h1>
        {runId && <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{runId}</code>}
      </header>
      <div className="grid gap-4 px-4 lg:px-6">
        {ready && runId === null && (
          <Alert variant="destructive">
            <AlertDescription>주소에 올바른 실행 ID가 하나 있어야 합니다.</AlertDescription>
          </Alert>
        )}
        {ready && <RunIdForm key={`form:${runId ?? ""}`} initialId={runId ?? ""} onOpen={open} />}
        {runId && (
          <>
            <RunSnapshotCard key={runId} runId={runId} />
            <RunInspection key={`inspection:${runId}`} runId={runId} />
          </>
        )}
      </div>
    </div>
  );
}
