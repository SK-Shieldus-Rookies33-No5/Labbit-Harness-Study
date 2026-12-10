"use client";

import * as React from "react";

import { BrainIcon, ChevronRightIcon, WrenchIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import {
  EXCHANGE_STATUS_LABELS,
  type NodeTraceTarget,
  type NodeTraceView,
  nodeTraceError,
  nodeTraceUrl,
  parseNodeTrace,
  TRACE_SOURCE_LABELS,
  type TraceTurn,
  type TraceWorker,
} from "@/lib/harness-node-trace";
import { cn } from "@/lib/utils";

export const NODE_TRACE_HINT = "더블클릭: 생각·툴콜 보기";

type LoadState =
  | { status: "loading" }
  | { status: "ready"; view: NodeTraceView }
  | { status: "error"; message: string };

function useNodeTrace(runId: string, target: NodeTraceTarget | null, attempt: number): LoadState | null {
  const [state, setState] = React.useState<LoadState | null>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: attempt is the explicit retry trigger.
  React.useEffect(() => {
    if (target === null) {
      setState(null);
      return;
    }
    const url = nodeTraceUrl(runId, target);
    if (url === null) {
      setState({ status: "error", message: "실행 식별자가 올바르지 않습니다." });
      return;
    }
    const controller = new AbortController();
    setState({ status: "loading" });
    void (async () => {
      try {
        const res = await fetch(url, { credentials: "omit", signal: controller.signal });
        const body = (await res.json().catch(() => null)) as unknown;
        if (controller.signal.aborted) return;
        if (!res.ok) {
          setState({ status: "error", message: nodeTraceError(res.status, body) });
          return;
        }
        const view = parseNodeTrace(body, runId);
        setState(
          view === null
            ? { status: "error", message: "추적 응답의 형식을 확인하지 못했습니다." }
            : { status: "ready", view },
        );
      } catch {
        if (!controller.signal.aborted) setState({ status: "error", message: "작업 서버에 연결하지 못했습니다." });
      }
    })();
    return () => controller.abort();
  }, [runId, target, attempt]);
  return state;
}

function Meta({ turn }: { turn: TraceTurn }) {
  const parts = [
    turn.step !== null ? `단계 ${turn.step}` : "",
    turn.roundIndex !== null ? `라운드 ${turn.roundIndex}` : "",
    turn.phase,
    turn.attempt !== null && turn.attempt > 1 ? `재시도 ${turn.attempt}` : "",
    turn.disposition,
    turn.finishReason ? `finish=${turn.finishReason}` : "",
    turn.latencyS !== null ? `${turn.latencyS.toFixed(2)}s` : "",
    turn.usage?.totalTokens != null
      ? `토큰 ${turn.usage.promptTokens ?? "?"}→${turn.usage.completionTokens ?? "?"} (${turn.usage.totalTokens})`
      : "",
    turn.model,
  ].filter(Boolean);
  return (
    <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11px] text-muted-foreground">
      <Badge variant="outline" className="font-normal">
        {TRACE_SOURCE_LABELS[turn.source] ?? turn.source}
      </Badge>
      {parts.map((part) => (
        <span key={part}>{part}</span>
      ))}
      {turn.truncated && <Badge variant="outline">일부 생략</Badge>}
    </p>
  );
}

function TurnCard({ turn, index }: { turn: TraceTurn; index: number }) {
  return (
    <li className="grid gap-2 rounded-lg border bg-card p-3" data-trace-turn={index}>
      <div className="flex items-center gap-2 font-medium text-xs">
        <span className="rounded bg-muted px-1.5 py-0.5 tabular-nums">#{index + 1}</span>
        <Meta turn={turn} />
      </div>
      <details open={turn.reasoning.length > 0 && turn.reasoning.length < 2000} className="group">
        <summary className="flex cursor-pointer list-none items-center gap-1.5 text-xs font-medium">
          <ChevronRightIcon className="size-3.5 transition-transform group-open:rotate-90" aria-hidden="true" />
          <BrainIcon className="size-3.5 text-violet-600" aria-hidden="true" />
          생각 (Reasoning)
          <span className="font-normal text-muted-foreground">
            {turn.reasoning ? `${turn.reasoning.length.toLocaleString()}자` : "기록 없음"}
          </span>
        </summary>
        {turn.reasoning && (
          <pre className="mt-1.5 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-md bg-violet-500/5 p-2.5 font-mono text-xs leading-5 [overflow-wrap:anywhere]">
            {turn.reasoning}
          </pre>
        )}
      </details>
      {turn.content && (
        <div className="grid gap-1">
          <span className="font-medium text-xs">응답 텍스트</span>
          <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted/50 p-2.5 text-xs leading-5 [overflow-wrap:anywhere]">
            {turn.content}
          </pre>
        </div>
      )}
      {turn.toolCalls.length > 0 && (
        <div className="grid gap-1">
          <span className="flex items-center gap-1.5 font-medium text-xs">
            <WrenchIcon className="size-3.5 text-sky-600" aria-hidden="true" />
            툴콜 {turn.toolCalls.length}건
            {turn.omittedToolCalls > 0 && (
              <span className="text-muted-foreground">외 {turn.omittedToolCalls}건 생략</span>
            )}
          </span>
          <ul className="grid gap-1.5">
            {turn.toolCalls.map((call, callIndex) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: call ids may be empty in older logs.
              <li key={`${call.id}:${callIndex}`} className="grid gap-1 rounded-md border bg-sky-500/5 p-2">
                <span className="flex flex-wrap items-center gap-1.5 text-xs">
                  <code className="font-semibold">{call.name}</code>
                  {call.status && (
                    <Badge
                      variant="outline"
                      className={cn(
                        "font-mono font-normal",
                        call.status === "ok"
                          ? "text-emerald-700 dark:text-emerald-300"
                          : "text-amber-700 dark:text-amber-300",
                      )}
                    >
                      {call.status}
                    </Badge>
                  )}
                  {call.durationMs !== null && <span className="text-muted-foreground">{call.durationMs}ms</span>}
                  {call.resultTruncated && <span className="text-muted-foreground">결과 잘림</span>}
                  {call.id && <code className="text-[10px] text-muted-foreground">{call.id}</code>}
                </span>
                {call.arguments && (
                  <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded bg-background/70 p-2 font-mono text-[11px] leading-4 [overflow-wrap:anywhere]">
                    {call.arguments}
                    {call.argumentsTruncated && "\n…(생략)"}
                  </pre>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
    </li>
  );
}

function WorkerSection({ worker }: { worker: TraceWorker }) {
  const counts = worker.publicCounts;
  return (
    <section className="grid gap-2" aria-label={`워커 ${worker.workerRunId}`}>
      <div className="sticky top-0 z-10 flex flex-wrap items-center gap-2 border-b bg-popover/95 py-1.5 text-xs backdrop-blur">
        <Badge variant="secondary">워커</Badge>
        <code className="break-all">{worker.workerRunId}</code>
        <span className="text-muted-foreground">
          intent <code>{worker.intentId}</code>
          {worker.roundIndex !== null && ` · 라운드 ${worker.roundIndex}`}
          {worker.stopReason && (
            <>
              {" "}
              · 종료 <code>{worker.stopReason}</code>
            </>
          )}
        </span>
      </div>
      {worker.turns.length === 0 ? (
        <div className="grid gap-1 rounded-md border border-dashed p-3 text-xs text-muted-foreground">
          <p>
            {worker.workerLog === "unreadable"
              ? "워커 로그를 안전하게 읽을 수 없어 공개 이벤트만 표시합니다."
              : "이 워커의 생각·툴콜 원문 기록이 없습니다(보관본에 워커 로그·모델 교환 기록이 없음). 공개 이벤트 개수만 표시합니다."}
          </p>
          <p className="font-mono">
            모델 요청 {counts.modelRequest} · 모델 응답 {counts.modelResponse} · 툴콜 {counts.toolCall} · 툴 결과{" "}
            {counts.toolResult}
            {worker.firstTs && ` · ${worker.firstTs} ~ ${worker.lastTs}`}
          </p>
        </div>
      ) : (
        <ol className="grid gap-2">
          {worker.turns.map((turn, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: turns are an ordered, immutable list.
            <TurnCard key={index} turn={turn} index={index} />
          ))}
        </ol>
      )}
      {worker.omittedTurns > 0 && (
        <p className="text-muted-foreground text-xs">상한을 넘어 이후 {worker.omittedTurns}개 턴은 생략했습니다.</p>
      )}
    </section>
  );
}

function TraceBody({ view }: { view: NodeTraceView }) {
  const plannerTurns = view.planner ? view.planner.turns : [];
  return (
    <div className="grid gap-4">
      <p className="text-muted-foreground text-xs">
        {EXCHANGE_STATUS_LABELS[view.modelExchanges] ?? "모델 교환 기록 상태를 알 수 없습니다."} 표시되는 문자열은
        서버에서 자격 증명·경로를 가린 뒤 길이를 제한한 값이며, 툴 실행 결과 본문은 포함하지 않습니다.
      </p>
      {view.truncated && (
        <Alert>
          <AlertTitle>일부만 표시</AlertTitle>
          <AlertDescription>응답 크기 상한 때문에 일부 텍스트나 턴이 생략되었습니다.</AlertDescription>
        </Alert>
      )}
      {view.planner && (
        <section className="grid gap-2" aria-label="계획기 라운드">
          {view.planner.rounds.length > 0 && (
            <ul className="grid gap-1.5 text-xs">
              {view.planner.rounds.map((round, index) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: rounds are ordered public events.
                <li key={index} className="rounded-md border p-2">
                  <span className="font-medium">
                    라운드 {round.roundIndex ?? "?"} · <code>{round.action || "—"}</code>
                  </span>
                  {round.intentIds.length > 0 && (
                    <span className="ml-2 text-muted-foreground">인텐트: {round.intentIds.join(", ")}</span>
                  )}
                  {round.summary && <p className="mt-1 whitespace-pre-wrap text-muted-foreground">{round.summary}</p>}
                </li>
              ))}
            </ul>
          )}
          {plannerTurns.length === 0 ? (
            <p className="rounded-md border border-dashed p-3 text-muted-foreground text-xs">
              계획기 모델 응답 기록이 없습니다(모델 교환 기록이 없는 실행). 위 공개 결정 요약만 표시합니다.
            </p>
          ) : (
            <ol className="grid gap-2">
              {plannerTurns.map((turn, index) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: turns are an ordered, immutable list.
                <TurnCard key={index} turn={turn} index={index} />
              ))}
            </ol>
          )}
        </section>
      )}
      {view.workers.map((worker) => (
        <WorkerSection key={worker.workerRunId} worker={worker} />
      ))}
      {view.scope === "worker" && view.workers.length === 0 && (
        <p className="rounded-md border border-dashed p-3 text-center text-muted-foreground text-xs">
          이 인텐트에는 아직 시작된 워커가 없습니다.
        </p>
      )}
    </div>
  );
}

/** Scrollable modal with the reasoning and tool calls of one Intent Graph node. */
export function NodeTraceDialog({
  runId,
  target,
  onOpenChange,
}: {
  runId: string;
  target: NodeTraceTarget | null;
  onOpenChange: (open: boolean) => void;
}) {
  const [attempt, setAttempt] = React.useState(0);
  const state = useNodeTrace(runId, target, attempt);
  return (
    <Dialog open={target !== null} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[88dvh] flex-col gap-3 overflow-hidden sm:max-w-4xl">
        <DialogHeader className="shrink-0 pr-8">
          <DialogTitle className="flex flex-wrap items-center gap-2">
            생각 · 툴콜 기록
            {target && <code className="break-all font-normal text-muted-foreground text-xs">{target.title}</code>}
          </DialogTitle>
          <DialogDescription>
            {target?.scope === "planner"
              ? "계획기 라운드별 결정과 모델 응답(생각·텍스트)을 순서대로 표시합니다."
              : "이 노드 워커의 턴별 생각, 응답 텍스트, 요청한 툴콜과 실행 상태를 순서대로 표시합니다."}
          </DialogDescription>
        </DialogHeader>
        <div
          className="-mx-4 min-h-0 flex-1 overflow-y-auto overscroll-contain px-4 pb-1"
          data-testid="node-trace-scroll"
        >
          {state === null || state.status === "loading" ? (
            <div className="grid gap-2" role="status" aria-busy="true" aria-label="추적 기록을 불러오는 중">
              <Skeleton className="h-6 w-1/2" />
              <Skeleton className="h-24 w-full" />
              <Skeleton className="h-24 w-full" />
            </div>
          ) : state.status === "error" ? (
            <Alert variant="destructive">
              <AlertTitle>추적 기록 조회 실패</AlertTitle>
              <AlertDescription className="grid gap-2">
                <span>{state.message}</span>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="w-fit"
                  onClick={() => setAttempt((n) => n + 1)}
                >
                  다시 시도
                </Button>
              </AlertDescription>
            </Alert>
          ) : (
            <TraceBody view={state.view} />
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
