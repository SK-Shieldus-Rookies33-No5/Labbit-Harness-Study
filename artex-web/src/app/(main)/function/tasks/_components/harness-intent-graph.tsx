"use client";

/*
 * Adapted on 2026-11-28 from web/components/intent-graph.js and Artex KO Plus
 * GraphTab / ExplorationGraph (556495c, AGPL-3.0).
 */

import * as React from "react";

import { RefreshCwIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  buildIntentGraph,
  computeIntentLayout,
  createInFlightGuard,
  GRAPH_NODE_WIDTH,
  INTENT_EVENT_LABELS,
  type IntentEdgeRelation,
  type IntentEvidenceKind,
  type IntentGraphData,
  type IntentGraphEvent,
  type IntentGraphNode,
  type IntentGraphState,
  type IntentNodeKind,
  isIntentGraphState,
  mergeIntentEventBatch,
} from "@/lib/harness-intent-graph";

const KIND_LABELS: Record<IntentNodeKind, string> = {
  objective: "목표",
  intent: "인텐트",
  worker: "워커",
};

const KIND_COLORS: Record<IntentNodeKind, string> = {
  objective: "#10b981",
  intent: "#3b82f6",
  worker: "#8b5cf6",
};

const RELATION_LABELS: Record<IntentEdgeRelation, string> = {
  scheduled: "예약됨",
  worker: "워커 연결",
};

const EVIDENCE_LABELS: Record<IntentEvidenceKind, string> = {
  state: "상태 간선",
  summary: "워커 요약",
  event: "공개 이벤트",
};

type StateLoadStatus = "loading" | "ready" | "unpublished" | "missing" | "error";

const STATE_STATUS_MESSAGES: Record<StateLoadStatus, string> = {
  loading: "인텐트 그래프 상태를 불러오는 중…",
  ready: "실행 상태에 기록된 그래프를 표시합니다.",
  unpublished: "상태 스냅샷이 아직 게시되지 않았습니다. 공개 이벤트 기반으로 그래프를 표시합니다.",
  missing: "해당 실행의 상태 기록을 찾을 수 없습니다.",
  error: "인텐트 그래프 상태 조회에 실패했습니다.",
};

function GraphNodeCard({ node, x, y }: { node: IntentGraphNode; x: number; y: number }) {
  const { lastEvent, summary, eventPair } = node;
  return (
    <li
      className="absolute grid gap-1 rounded-xl border bg-card p-3 text-card-foreground shadow-sm"
      style={{ left: x, top: y, width: GRAPH_NODE_WIDTH }}
    >
      <span className="flex items-center gap-1.5 text-xs font-semibold">
        <span
          className="inline-block size-2.5 rounded-xs"
          style={{ backgroundColor: KIND_COLORS[node.kind] }}
          aria-hidden="true"
        />
        {KIND_LABELS[node.kind]}
      </span>
      <code className="break-all text-xs font-mono">{node.label}</code>
      {lastEvent && (
        <small className="text-xs text-muted-foreground">
          {INTENT_EVENT_LABELS[lastEvent.kind]} · 이벤트 #{lastEvent.seq}
        </small>
      )}
      {summary && (
        <small className="grid gap-0.5 text-xs text-muted-foreground">
          <span>요약{summary.roundIndex !== null ? ` · 라운드 ${summary.roundIndex}` : ""}</span>
          {summary.stopReason && (
            <span>
              종료 사유 <code className="font-mono">{summary.stopReason}</code>
              {summary.stopReason === "output_truncated" && " · 출력 한도 도달 · 부분 응답"}
            </span>
          )}
        </small>
      )}
      {summary === null && <small className="text-xs text-muted-foreground">요약 기록 값이 일치하지 않습니다.</small>}
      {summary === undefined && eventPair && (
        <small className="text-xs text-muted-foreground">공개 이벤트에서 확인</small>
      )}
      {!node.connected && <small className="text-xs text-muted-foreground">미연결</small>}
    </li>
  );
}

function GraphCanvas({ graph }: { graph: IntentGraphData }) {
  const arrowId = React.useId();
  const { positions, width, height } = React.useMemo(
    () => computeIntentLayout(graph.nodes, graph.edges),
    [graph.nodes, graph.edges],
  );
  const labels = React.useMemo(() => new Map(graph.nodes.map(({ id, label }) => [id, label])), [graph.nodes]);

  return (
    <div className="grid gap-3">
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs font-medium" aria-label="그래프 범례">
        {(Object.entries(KIND_LABELS) as [IntentNodeKind, string][]).map(([kind, label]) => (
          <li key={kind} className="flex items-center gap-1.5">
            <span
              className="inline-block size-2.5 rounded-xs"
              style={{ backgroundColor: KIND_COLORS[kind] }}
              aria-hidden="true"
            />
            {label}
          </li>
        ))}
      </ul>

      <section
        className="max-h-[30rem] overflow-auto rounded-md border bg-muted/40"
        style={{
          backgroundImage: "radial-gradient(var(--border) 1px, transparent 1px)",
          backgroundSize: "16px 16px",
        }}
        aria-label="인텐트 그래프 노드"
      >
        <div className="relative" style={{ width, height }}>
          <svg width={width} height={height} className="pointer-events-none absolute inset-0" aria-hidden="true">
            <defs>
              <marker id={arrowId} markerWidth="9" markerHeight="9" refX="8" refY="4.5" orient="auto">
                <path d="M 0,0 L 9,4.5 L 0,9 Z" className="fill-muted-foreground" />
              </marker>
            </defs>
            {graph.edges.map(({ key, source, target, relation }) => {
              const from = positions.get(source);
              const to = positions.get(target);
              if (!from || !to) return null;
              const startX = from.x + GRAPH_NODE_WIDTH;
              const midX = (startX + to.x) / 2;
              const startY = from.y + 28;
              const endY = to.y + 28;
              return (
                <path
                  key={key}
                  d={`M ${startX},${startY} C ${midX},${startY} ${midX},${endY} ${to.x},${endY}`}
                  fill="none"
                  className="stroke-muted-foreground"
                  strokeWidth={2}
                  strokeDasharray={relation === "worker" ? "5 3" : undefined}
                  markerEnd={`url(#${arrowId})`}
                />
              );
            })}
          </svg>
          <ul className="m-0 list-none p-0">
            {graph.nodes.map((node) => {
              const pos = positions.get(node.id);
              if (!pos) return null;
              return <GraphNodeCard key={node.id} node={node} x={pos.x} y={pos.y} />;
            })}
          </ul>
        </div>
      </section>

      {graph.edges.length > 0 && (
        <div className="max-h-60 overflow-auto rounded-md border bg-muted/20 p-3 text-xs">
          <h3 className="mb-2 font-semibold">기록된 연결</h3>
          <ul className="grid gap-1.5">
            {graph.edges.map(({ key, source, target, relation, evidence }) => (
              <li key={key} className="flex flex-wrap items-center gap-1.5">
                <code className="font-mono">{labels.get(source)}</code>
                <span className="text-muted-foreground">→ {RELATION_LABELS[relation]} →</span>
                <code className="font-mono">{labels.get(target)}</code>
                <span className="text-muted-foreground">
                  ({evidence.map((item) => EVIDENCE_LABELS[item]).join(" · ")})
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export function HarnessIntentGraphCard({
  runId,
  isLive,
  refreshToken,
}: {
  runId: string;
  isLive: boolean;
  refreshToken: number;
}) {
  const [stateStatus, setStateStatus] = React.useState<StateLoadStatus>("loading");
  const [stateData, setStateData] = React.useState<IntentGraphState | null>(null);
  const [events, setEvents] = React.useState<IntentGraphEvent[]>([]);
  const [eventsError, setEventsError] = React.useState<string | null>(null);
  const [pollError, setPollError] = React.useState<string | null>(null);
  const [refreshing, setRefreshing] = React.useState(false);
  const [snapshotComplete, setSnapshotComplete] = React.useState(false);

  const cursorRef = React.useRef(0);
  const eventsRef = React.useRef<IntentGraphEvent[]>([]);
  const stateDataRef = React.useRef<IntentGraphState | null>(null);
  const guardRef = React.useRef(createInFlightGuard());
  const isLiveRef = React.useRef(isLive);
  const didMountLiveRef = React.useRef(false);

  const pollTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const clearPollTimer = React.useCallback(() => {
    if (pollTimerRef.current !== null) {
      clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const fetchGraph = React.useCallback(async () => {
    const controller = guardRef.current.tryEnter(true);
    if (!controller) return;
    const { signal } = controller;
    const isLiveAtStart = isLiveRef.current;

    clearPollTimer();
    setRefreshing(true);
    setSnapshotComplete(false);

    try {
      const statePromise = fetch(`/api/harness/runs/${encodeURIComponent(runId)}/state`, {
        credentials: "omit",
        signal,
      }).catch(() => null);

      const collected: IntentGraphEvent[] = [];
      let pageCursor = cursorRef.current;
      let eventFetchFailed = false;
      let eventsComplete = false;
      for (let page = 0; page < 10; page++) {
        const evRes = await fetch(
          `/api/harness/runs/${encodeURIComponent(runId)}/events?after_seq=${pageCursor}&limit=500`,
          { credentials: "omit", signal },
        ).catch(() => null);
        if (signal.aborted) return;
        if (!evRes?.ok) {
          eventFetchFailed = true;
          break;
        }
        const evJson = (await evRes.json().catch(() => null)) as {
          run_id?: unknown;
          events?: unknown[];
          next_cursor?: unknown;
          has_more?: unknown;
        } | null;
        if (signal.aborted) return;
        if (
          !evJson ||
          evJson.run_id !== runId ||
          !Array.isArray(evJson.events) ||
          typeof evJson.has_more !== "boolean" ||
          typeof evJson.next_cursor !== "number" ||
          !Number.isSafeInteger(evJson.next_cursor) ||
          evJson.next_cursor < pageCursor ||
          (evJson.next_cursor === pageCursor && (evJson.has_more || evJson.events.length > 0))
        ) {
          eventFetchFailed = true;
          break;
        }
        for (const item of evJson.events) {
          if (item && typeof item === "object") {
            collected.push(item as IntentGraphEvent);
          }
        }
        pageCursor = evJson.next_cursor;
        if (!evJson.has_more) {
          eventsComplete = true;
          break;
        }
      }

      const stateRes = await statePromise;
      if (signal.aborted) return;

      let stateReady = false;
      if (stateRes?.status === 200) {
        const rawState = (await stateRes.json().catch(() => null)) as unknown;
        if (signal.aborted) return;
        if (isIntentGraphState(rawState, runId)) {
          stateReady = true;
          stateDataRef.current = rawState;
          setStateData(rawState);
          setStateStatus("ready");
          setPollError(null);
        } else if (stateDataRef.current !== null) {
          setPollError("최신 인텐트 그래프 상태를 검증하지 못해 이전 상태를 유지합니다.");
        } else {
          setStateStatus("error");
        }
      } else if (stateRes?.status === 409) {
        setStateStatus("unpublished");
        setPollError(null);
      } else if (stateRes?.status === 404) {
        setStateStatus("missing");
        setPollError(null);
      } else if (stateDataRef.current !== null) {
        setPollError("최신 인텐트 그래프 상태 조회에 일시적으로 실패해 이전 상태를 유지합니다.");
      } else {
        setStateStatus("error");
      }

      const merged = mergeIntentEventBatch(eventsRef.current, cursorRef.current, collected, pageCursor, runId);
      if (merged.cursor !== cursorRef.current || merged.added > 0) {
        cursorRef.current = merged.cursor;
        eventsRef.current = merged.events;
        if (merged.added > 0) {
          setEvents(merged.events);
        }
      }
      setEventsError(eventFetchFailed ? "공개 활동 이벤트를 일부 불러오지 못했습니다." : null);
      setSnapshotComplete(!isLiveAtStart && stateReady && eventsComplete);
    } catch {
      if (!signal.aborted) {
        if (stateDataRef.current !== null) {
          setPollError("인텐트 그래프 갱신 중 일시적인 오류가 발생해 이전 상태를 유지합니다.");
        } else {
          setStateStatus("error");
        }
      }
    } finally {
      const shouldFollowUp = guardRef.current.leave(controller);
      if (!signal.aborted) {
        setRefreshing(false);
        if (shouldFollowUp) {
          void fetchGraph();
        } else if (isLiveRef.current) {
          pollTimerRef.current = setTimeout(() => {
            void fetchGraph();
          }, 2500);
        }
      }
    }
  }, [runId, clearPollTimer]);

  React.useEffect(() => {
    const controller = new AbortController();
    guardRef.current.mount(controller);
    void fetchGraph();
    return () => {
      clearPollTimer();
      guardRef.current.unmount(controller);
      controller.abort();
      didMountLiveRef.current = false;
    };
  }, [fetchGraph, clearPollTimer]);

  React.useEffect(() => {
    isLiveRef.current = isLive;
    if (!isLive) {
      clearPollTimer();
    }
    if (!didMountLiveRef.current) {
      didMountLiveRef.current = true;
      return;
    }
    void fetchGraph();
  }, [isLive, fetchGraph, clearPollTimer]);

  React.useEffect(() => {
    if (refreshToken > 0) {
      void fetchGraph();
    }
  }, [fetchGraph, refreshToken]);

  const graph = React.useMemo(() => buildIntentGraph(runId, stateData, events), [runId, stateData, events]);
  let snapshotLabel = "일부 조회됨";
  if (isLive) {
    snapshotLabel = "실시간 갱신 중";
  } else if (snapshotComplete) {
    snapshotLabel = "최종 스냅샷";
  } else if (refreshing || stateStatus === "loading") {
    snapshotLabel = "조회 중";
  }

  return (
    <Card>
      <CardHeader className="flex flex-wrap items-start justify-between gap-2">
        <div className="grid gap-1">
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle>인텐트 그래프</CardTitle>
            <Badge variant={isLive ? "default" : "outline"}>{snapshotLabel}</Badge>
            <Badge variant="secondary">
              노드 {graph.nodes.length} · 연결 {graph.edges.length}
            </Badge>
          </div>
          <CardDescription>{STATE_STATUS_MESSAGES[stateStatus]}</CardDescription>
        </div>
        <Button type="button" size="sm" variant="outline" onClick={() => void fetchGraph()} disabled={refreshing}>
          <RefreshCwIcon />
          그래프 새로 고침
        </Button>
      </CardHeader>
      <CardContent className="grid gap-3">
        {pollError && (
          <Alert>
            <AlertTitle>그래프 갱신 주의</AlertTitle>
            <AlertDescription>{pollError}</AlertDescription>
          </Alert>
        )}
        {eventsError && (
          <Alert variant="destructive">
            <AlertTitle>이벤트 조회 주의</AlertTitle>
            <AlertDescription>{eventsError}</AlertDescription>
          </Alert>
        )}
        {graph.nodes.length === 0 ? (
          stateStatus !== "loading" && (
            <p className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
              아직 예약된 인텐트가 없습니다.
            </p>
          )
        ) : (
          <GraphCanvas graph={graph} />
        )}
      </CardContent>
    </Card>
  );
}
