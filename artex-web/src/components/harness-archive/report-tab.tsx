"use client";

/*
 * Adapted from the archive viewer ReportTab (itself from Artex KO Plus
 * web/src/app/(main)/function/tasks/detail/_tabs/report-tab.tsx at 556495c, AGPL-3.0, see
 * LICENSE-ARTEX). One revision's JSON and Markdown are read together and shown in the
 * unified published report view.
 */

import * as React from "react";

import { PublishedReportView } from "@/components/harness-report/published-report";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import {
  legacySummary,
  publishedConclusion,
  readReportResource,
  reportError,
  revisionNumbers,
} from "@/lib/harness-read/report-view.mjs";
import { readApiPath } from "@/lib/harness-read/run-routes.mjs";

const INVALID_REPORT = "공개 보고서를 검증할 수 없습니다.";

type Resource = { status: number; code: string | undefined; data?: unknown };
type Conclusion = { label: string; settlement: Record<string, unknown> };
type Legacy = { note: string | null; items: { id: string; evidence: string }[] };
type Selected = { error: string } | { legacy: Legacy } | { conclusion: Conclusion; report: unknown; markdown: string };

function Status({ children }: { children: React.ReactNode }) {
  return (
    <p className="text-muted-foreground text-sm" role="status">
      {children}
    </p>
  );
}

function read(path: string, kind: "json" | "markdown", signal: AbortSignal, filename?: string) {
  return readReportResource(path, kind, signal, filename) as Promise<Resource>;
}

function SelectedReport({ runId, path, revision }: { runId: string; path: string; revision: number }) {
  const [result, setResult] = React.useState<Selected | null>(null);

  React.useEffect(() => {
    const controller = new AbortController();
    const signal = controller.signal;
    const revisionPath = `${path}/${revision}`;
    const filename = `${runId}.rev-${String(revision).padStart(4, "0")}`;
    const update = (next: Selected) => {
      if (!signal.aborted) setResult(next);
    };

    async function load() {
      try {
        const [json, markdown] = await Promise.all([
          read(`${revisionPath}/published/json`, "json", signal, `${filename}.json`),
          read(`${revisionPath}/published/markdown`, "markdown", signal, `${filename}.md`),
        ]);
        if (signal.aborted) return;
        if ([json, markdown].every((part) => part.status === 404 && part.code === "run_not_found")) {
          const stored = await read(revisionPath, "json", signal);
          const legacy = stored.status === 200 ? (legacySummary(stored.data, runId, revision) as Legacy | null) : null;
          update(legacy ? { legacy } : { error: stored.status === 200 ? INVALID_REPORT : reportError(stored) });
          return;
        }
        if (json.status !== 200 || markdown.status !== 200) {
          update({ error: reportError(json.status !== 200 ? json : markdown) });
          return;
        }
        const conclusion = publishedConclusion(json.data, runId, revision) as Conclusion | null;
        const text = typeof markdown.data === "string" ? markdown.data : "";
        if (!conclusion || !text.trim()) {
          update({ error: INVALID_REPORT });
          return;
        }
        update({ conclusion, report: json.data, markdown: text });
      } catch {
        update({ error: INVALID_REPORT });
      }
    }

    void load();
    return () => controller.abort();
  }, [path, revision, runId]);

  if (!result) return <Status>리비전 {revision} 보고서 불러오는 중…</Status>;
  if ("error" in result) {
    return (
      <Alert variant="destructive">
        <AlertTitle>보고서 조회 불가</AlertTitle>
        <AlertDescription>{result.error}</AlertDescription>
      </Alert>
    );
  }
  if ("legacy" in result) {
    return (
      <div className="grid gap-2 text-sm">
        <Status>옛 구조화 기록입니다. 게시된 Markdown이 없습니다.</Status>
        {result.legacy.note && <p>{result.legacy.note}</p>}
        {result.legacy.items.length > 0 && (
          <ul className="grid gap-1">
            {result.legacy.items.map(({ id, evidence }) => (
              <li key={id}>
                <code>{id}</code> · {evidence}
              </li>
            ))}
          </ul>
        )}
      </div>
    );
  }

  const { settlement, label } = result.conclusion;
  return (
    <div className="grid gap-4">
      <dl className="report-fields grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-muted-foreground">리비전 목표 판정</dt>
        <dd>
          <Badge variant={settlement.objective_outcome === "achieved" ? "default" : "secondary"}>{label}</Badge>
        </dd>
        <dt className="text-muted-foreground">정산 ID</dt>
        <dd className="break-all">
          <code className="text-xs">{String(settlement.id)}</code>
        </dd>
        {typeof settlement.reason === "string" && settlement.reason && (
          <>
            <dt className="text-muted-foreground">정산 사유</dt>
            <dd>{settlement.reason}</dd>
          </>
        )}
      </dl>
      <PublishedReportView report={result.report} markdown={result.markdown} runId={runId} />
    </div>
  );
}

type History = { error: string } | { numbers: number[]; latestOnly: boolean };

export function ArchiveReportTab({ runId }: { runId: string }) {
  // Reset history and selection in the same render that switches the Judge's run.
  return <RunReportHistory key={runId} runId={runId} />;
}

function RunReportHistory({ runId }: { runId: string }) {
  const [history, setHistory] = React.useState<History | null>(null);
  const [selected, setSelected] = React.useState<number | null>(null);
  const path = readApiPath(`/runs/${runId}/report/revisions`);
  const selectId = React.useId();

  React.useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await read(path, "json", controller.signal);
        if (controller.signal.aborted) return;
        if (response.status !== 200) {
          setHistory({ error: reportError(response) });
          return;
        }
        const numbers = revisionNumbers(response.data, runId) as number[] | null;
        if (numbers === null) {
          setHistory({ error: "게시 리비전 목록을 검증할 수 없습니다." });
          return;
        }
        const latestOnly = (response.data as { latest_only?: unknown } | null)?.latest_only === true;
        setHistory({ numbers, latestOnly });
        setSelected(numbers[0] ?? null);
      } catch {
        if (!controller.signal.aborted) setHistory({ error: "게시 리비전 목록을 읽을 수 없습니다." });
      }
    }
    void load();
    return () => controller.abort();
  }, [path, runId]);

  const numbers = history && "numbers" in history ? history.numbers : null;
  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <CardTitle>게시 보고서</CardTitle>
        {numbers && selected !== null && !(history && "latestOnly" in history && history.latestOnly) && (
          <div className="revision-picker flex items-center gap-2 text-sm">
            <label htmlFor={selectId}>게시 리비전</label>
            <NativeSelect
              id={selectId}
              value={String(selected)}
              onChange={(event) => {
                const number = Number(event.currentTarget.value);
                if (numbers.includes(number)) setSelected(number);
              }}
            >
              {numbers.map((number, i) => (
                <NativeSelectOption key={number} value={String(number)}>
                  리비전 {number}
                  {i === 0 ? " (조회 시점 최신)" : ""}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
        )}
      </CardHeader>
      <CardContent className="grid gap-3">
        {!history && <Status>게시 리비전 목록 불러오는 중…</Status>}
        {history && "error" in history && <Status>{history.error}</Status>}
        {numbers?.length === 0 && <Status>아직 보고서가 게시되지 않았습니다.</Status>}
        {selected !== null && numbers?.includes(selected) && (
          <SelectedReport key={`${runId}:${selected}`} runId={runId} path={path} revision={selected} />
        )}
      </CardContent>
    </Card>
  );
}
