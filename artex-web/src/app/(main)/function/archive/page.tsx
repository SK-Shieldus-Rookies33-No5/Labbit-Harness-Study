"use client";

/*
 * Archive run list. Adapted from the archive viewer run list (itself from Artex KO Plus
 * TasksPage/TaskRow, web/src/app/(main)/function/tasks/page.tsx at 556495c, AGPL-3.0, see
 * LICENSE-ARTEX). Reads the run-read-server through /api/harness-read.
 */

import * as React from "react";

import Link from "next/link";

import { RefreshCwIcon } from "lucide-react";

import { RunIdForm } from "@/components/harness-archive/run-id-form";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { readApiPath, runDetailHref } from "@/lib/harness-read/run-routes.mjs";
import { getRunJSON, isRunSnapshot, lifecycleLabel } from "@/lib/harness-read/run-view.mjs";

type RunSnapshot = { run_id: string; status: string; objective: { objective: string } };
type ListState = { loading: true } | { error: string } | { runs: RunSnapshot[] };

export default function ArchivePage() {
  const [state, setState] = React.useState<ListState>({ loading: true });
  const [request, setRequest] = React.useState(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: request re-reads the list.
  React.useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const { status, data } = (await getRunJSON(readApiPath("/runs"), controller.signal)) as {
          status: number;
          data?: { runs?: unknown; total?: unknown };
        };
        if (controller.signal.aborted) return;
        if (status === 502) {
          setState({ error: "조회 서버에 연결할 수 없습니다. run-read-server와 HARNESS_READ_PORT를 확인하세요." });
          return;
        }
        const runs = data?.runs;
        if (!Array.isArray(runs) || data?.total !== runs.length || !runs.every(isRunSnapshot)) {
          throw new Error("Invalid run list");
        }
        setState({ runs: runs as RunSnapshot[] });
      } catch {
        if (!controller.signal.aborted) setState({ error: "실행 목록 조회 중 오류가 발생했습니다." });
      }
    }
    void load();
    return () => controller.abort();
  }, [request]);

  const loading = "loading" in state;
  return (
    <div className="flex flex-1 flex-col gap-4">
      <header className="flex flex-wrap items-center gap-2 border-b px-4 py-2.5 lg:px-6">
        <SidebarTrigger className="-ml-1" />
        <h1 className="min-w-0 flex-1 truncate font-semibold text-sm">하네스 실행 조회</h1>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={loading}
          onClick={() => {
            setState({ loading: true });
            setRequest((previous) => previous + 1);
          }}
        >
          <RefreshCwIcon />
          새로 고침
        </Button>
      </header>
      <div className="grid gap-4 px-4 lg:px-6">
        <Card>
          <CardHeader>
            <CardTitle>보관된 실행 목록</CardTitle>
            <CardDescription>
              조회 서버(run-read-server)에 마운트한 기록이 목록에 표시됩니다. 출력 루트의 다른 기록은 알려진 ID로 열 수
              있습니다. 작업 서버에서 시작한 실행은{" "}
              <Link href="/function/tasks/" className="underline">
                하네스 작업
              </Link>
              에서 확인합니다.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            {"error" in state ? (
              <Alert variant="destructive">
                <AlertTitle>조회 불가</AlertTitle>
                <AlertDescription>{state.error}</AlertDescription>
              </Alert>
            ) : (
              <p className="text-muted-foreground text-sm" role="status">
                {loading ? "실행 목록 불러오는 중…" : `등록·마운트된 실행 ${state.runs.length}건`}
              </p>
            )}
            {"runs" in state && state.runs.length > 0 && (
              <div className="overflow-x-auto rounded-md border">
                <Table aria-label="등록·마운트된 실행">
                  <TableHeader>
                    <TableRow>
                      <TableHead>실행 ID</TableHead>
                      <TableHead>실행 목표</TableHead>
                      <TableHead>현재 상태</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {state.runs.map((run) => (
                      <TableRow key={run.run_id}>
                        <TableCell>
                          <code className="text-xs">{run.run_id}</code>
                        </TableCell>
                        <TableCell className="max-w-xl whitespace-normal">
                          <Link
                            href={runDetailHref(run.run_id)}
                            className="font-medium underline-offset-2 hover:underline"
                          >
                            {run.objective.objective}
                          </Link>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline">{lifecycleLabel(run.status)}</Badge>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
            <RunIdForm />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
