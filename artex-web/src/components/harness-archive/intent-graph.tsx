"use client";

/*
 * Adapted from the archive viewer intent graph (itself from Artex KO Plus at 556495c,
 * AGPL-3.0, see LICENSE-ARTEX): web/src/app/(main)/function/tasks/detail/_tabs/graph-tab.tsx
 * (GraphTab, Git blob 538baf5f9a3bb659476e6f9f441a6494ad76b97c) and
 * web/src/components/exploration-graph.tsx (ExploreNode, ExplorationGraphInner,
 * Git blob 326edc9ece7963b1a2f7d44e45b4472d80361a58).
 */

import * as React from "react";

import { GraphViewControls, useGraphView } from "@/components/harness-graph-view-controls";
import { NODE_TRACE_HINT, NodeTraceDialog } from "@/components/harness-node-trace-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { type NodeTraceTarget, nodeTraceTarget } from "@/lib/harness-node-trace";
import {
  buildIntentGraph,
  collectLineage,
  computeIntentLayout,
  GRAPH_NODE_WIDTH,
  INTENT_EVENT_LABELS,
  intentEdgePath,
  isGraphState,
  lineageSummary,
} from "@/lib/harness-read/intent-graph.mjs";
import { isRunId, readApiPath } from "@/lib/harness-read/run-routes.mjs";
import { getRunJSON } from "@/lib/harness-read/run-view.mjs";
import { cn } from "@/lib/utils";

import type { RunActivity } from "./activity-tab";

type Kind = "objective" | "intent" | "worker";
type GraphNode = {
  id: string;
  kind: Kind;
  label: string;
  connected: boolean;
  lastEvent?: { kind: string; seq: number } | null;
  summary?: { roundIndex: number | null; stopReason: string | null } | null;
  eventPair?: boolean;
};
type GraphEdge = { key: string; source: string; target: string; relation: string; evidence: string[] };
type GraphState = { nodes: unknown[]; summaries: unknown[] };

const kindLabels: Record<Kind, string> = { objective: "목표", intent: "인텐트", worker: "워커" };
const kindColors: Record<Kind, string> = {
  objective: "bg-emerald-500",
  intent: "bg-blue-500",
  worker: "bg-violet-500",
};
type Relation = "scheduled" | "followed_by" | "worker";
const relationLabels: Record<string, string> = { scheduled: "예약됨", followed_by: "후속 의도", worker: "워커 연결" };
const relationLegend: Record<Relation, string> = {
  scheduled: "예약 (목표 → 루트 인텐트)",
  followed_by: "후속 의도 (followed_by · 리니지)",
  worker: "워커 연결",
};
// followed_by gets its own accent so the lineage chain reads apart from objective and worker edges.
const relationStyles: Record<Relation, { stroke: string; width: number; dash?: string }> = {
  scheduled: { stroke: "var(--muted-foreground)", width: 1.75 },
  followed_by: { stroke: "#d97706", width: 2.5 },
  worker: { stroke: "var(--muted-foreground)", width: 1.75, dash: "5 3" },
};
const relations = Object.keys(relationStyles) as Relation[];
const styleOf = (relation: string) => relationStyles[relation as Relation] ?? relationStyles.scheduled;
type Lineage = { nodes: Set<string>; edges: Set<string> };
const evidenceLabels: Record<string, string> = {
  state: "게시 상태 간선",
  summary: "게시 워커 요약",
  event: "공개 이벤트",
};
const eventLabels = INTENT_EVENT_LABELS as Record<string, string>;
const stateMessages: Record<string, string> = {
  loading: "게시 상태를 불러오는 중…",
  pending: "아직 게시된 상태가 없습니다.",
  missing: "이 실행의 보관본을 찾을 수 없습니다.",
  busy: "보관본이 사용 중이어서 게시 상태를 읽을 수 없습니다.",
  error: "게시 상태 조회에 실패했습니다.",
  ready: "게시 상태에 보존된 그래프 기록을 표시합니다.",
  empty: "보관된 게시 상태에 공개 그래프 기록이 없습니다.",
};
const activityMessages: Record<string, string> = {
  loading: "공개 활동 기록을 불러오는 중…",
  partial: "공개 활동 기록의 일부를 표시합니다.",
  complete: "조회 시점의 공개 활동 기록을 마지막 페이지까지 읽었습니다.",
  unavailable: "공개 활동 기록을 읽을 수 없습니다.",
};

function KindMarker({ kind }: { kind: Kind }) {
  return (
    <span className="flex items-center gap-1.5 font-semibold text-[0.8125rem]">
      <span className={cn("size-2.5 rounded-sm", kindColors[kind])} aria-hidden="true" />
      {kindLabels[kind]}
    </span>
  );
}

function ExploreNode({
  node,
  position,
  selected,
  dimmed,
  onSelect,
  onOpenTrace,
}: {
  node: GraphNode;
  position: { x: number; y: number };
  selected: boolean;
  dimmed: boolean;
  onSelect: (id: string) => void;
  onOpenTrace: (node: GraphNode) => void;
}) {
  const { lastEvent, summary, eventPair } = node;
  return (
    <li
      className="absolute"
      data-kind={node.kind}
      style={{ left: position.x, top: position.y, width: GRAPH_NODE_WIDTH }}
    >
      <button
        type="button"
        aria-pressed={selected}
        title={NODE_TRACE_HINT}
        onClick={() => onSelect(node.id)}
        onDoubleClick={() => onOpenTrace(node)}
        className={cn(
          "grid w-full gap-1 rounded-xl border bg-card p-2.5 text-left text-card-foreground text-xs shadow-sm transition-opacity focus-visible:outline-2 focus-visible:outline-ring",
          selected && "ring-2 ring-amber-500",
          dimmed && "opacity-40",
        )}
      >
        <KindMarker kind={node.kind} />
        <code className="[overflow-wrap:anywhere]">{node.label}</code>
        {lastEvent && (
          <small className="text-muted-foreground">
            {eventLabels[lastEvent.kind]} · 이벤트 #{lastEvent.seq}
          </small>
        )}
        {summary && (
          <small className="grid text-muted-foreground">
            <span>게시 요약{summary.roundIndex !== null && ` · 라운드 ${summary.roundIndex}`}</span>
            {summary.stopReason && (
              <span>
                종료 사유 <code>{summary.stopReason}</code>
                {summary.stopReason === "output_truncated" && " · 출력 한도 도달 · 부분 응답"}
              </span>
            )}
          </small>
        )}
        {summary === null && <small className="text-muted-foreground">게시 요약의 기록 값이 일치하지 않습니다.</small>}
        {summary === undefined && eventPair && <small className="text-muted-foreground">공개 이벤트에서 확인</small>}
        {!node.connected && <small className="text-muted-foreground">미연결</small>}
      </button>
    </li>
  );
}

function ExplorationGraph({ runId, nodes, edges }: { runId: string; nodes: GraphNode[]; edges: GraphEdge[] }) {
  const marker = React.useId();
  const relationHeading = React.useId();
  const [selected, setSelected] = React.useState<string | null>(null);
  const layout = React.useMemo(
    () =>
      computeIntentLayout(nodes, edges) as {
        positions: Map<string, { x: number; y: number }>;
        width: number;
        height: number;
        columns: { x: number; kind: "objective" | "intent" | "worker"; depth: number; label: string }[];
      },
    [nodes, edges],
  );
  const { positions, width, height, columns } = layout;
  const cards = React.useMemo(() => Array.from(positions.values()), [positions]);
  const view = useGraphView({ runId, nodes, edges, layout });
  const labels = new Map(nodes.map(({ id, label }) => [id, label]));
  const selectedId = selected !== null && labels.has(selected) ? selected : null;
  const focus = React.useMemo(
    () => (selectedId === null ? null : (collectLineage(edges, selectedId) as Lineage)),
    [edges, selectedId],
  );
  // Lineage edges paint last so a highlighted chain is never hidden under dimmed edges.
  const orderedEdges =
    focus === null ? edges : [...edges].sort((a, b) => Number(focus.edges.has(a.key)) - Number(focus.edges.has(b.key)));
  const lineageNote = lineageSummary(edges);
  const toggle = React.useCallback((id: string) => setSelected((current) => (current === id ? null : id)), []);
  const [traceTarget, setTraceTarget] = React.useState<NodeTraceTarget | null>(null);
  // The two clicks of a double-click toggle the selection off and on; the trace keeps it selected.
  const openTrace = React.useCallback(
    (node: GraphNode) => {
      setSelected(node.id);
      setTraceTarget(nodeTraceTarget(node, edges));
    },
    [edges],
  );

  return (
    <>
      <NodeTraceDialog
        runId={runId}
        target={traceTarget}
        onOpenChange={(open) => {
          if (!open) setTraceTarget(null);
        }}
      />
      <div className="mt-4 mb-2 flex flex-wrap items-center gap-x-6 gap-y-2">
        <ul className="flex flex-wrap gap-x-4 gap-y-2" aria-label="그래프 범례">
          {(Object.keys(kindLabels) as Kind[]).map((kind) => (
            <li key={kind}>
              <KindMarker kind={kind} />
            </li>
          ))}
        </ul>
        <ul className="flex flex-wrap gap-x-4 gap-y-2 text-[0.8125rem]" aria-label="연결 범례">
          {relations.map((relation) => (
            <li key={relation} className="flex items-center gap-1.5">
              <svg width="28" height="8" aria-hidden="true">
                <line
                  x1="0"
                  y1="4"
                  x2="28"
                  y2="4"
                  stroke={relationStyles[relation].stroke}
                  strokeWidth={relationStyles[relation].width}
                  strokeDasharray={relationStyles[relation].dash}
                />
              </svg>
              {relationLegend[relation]}
            </li>
          ))}
        </ul>
      </div>
      <p className="mb-2 text-muted-foreground text-xs">
        {lineageNote} <span className="whitespace-nowrap">· 노드 {NODE_TRACE_HINT} (작업 서버에 등록된 실행만)</span>
        {selectedId !== null && (
          <Button
            type="button"
            size="sm"
            variant="link"
            className="h-auto px-2 py-0 text-xs"
            onClick={() => {
              const node = nodes.find((item) => item.id === selectedId);
              if (node) openTrace(node);
            }}
          >
            선택 노드의 생각·툴콜 보기
          </Button>
        )}
        {selectedId !== null && (
          <Button
            type="button"
            size="sm"
            variant="link"
            className="h-auto px-2 py-0 text-xs"
            onClick={() => setSelected(null)}
          >
            선택 해제
          </Button>
        )}
      </p>
      <GraphViewControls view={view} />
      <section
        ref={view.viewportRef}
        className="mt-2 max-h-[34rem] overflow-auto rounded-md border bg-[radial-gradient(var(--border)_1px,transparent_1px)] bg-muted bg-size-[16px_16px] focus-visible:outline-2 focus-visible:outline-ring"
        aria-label="인텐트 그래프 노드"
        // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be keyboard reachable.
        tabIndex={0}
      >
        <div style={{ width: width * view.zoom, height: height * view.zoom }}>
          <div className="relative" style={{ width, height, transform: `scale(${view.zoom})`, transformOrigin: "0 0" }}>
            <svg
              width={width}
              height={height}
              overflow="visible"
              className="pointer-events-none absolute inset-0"
              aria-hidden="true"
            >
              <defs>
                {relations.map((relation) => (
                  <marker
                    key={relation}
                    id={`${marker}-${relation}`}
                    markerWidth="9"
                    markerHeight="9"
                    refX="8"
                    refY="4.5"
                    orient="auto"
                  >
                    <path d="M 0,0 L 9,4.5 L 0,9 Z" fill={relationStyles[relation].stroke} />
                  </marker>
                ))}
              </defs>
              {columns.map((column) =>
                column.kind === "worker" ? (
                  <rect
                    key={`strip-${column.x}`}
                    x={column.x - 12}
                    y={8}
                    width={GRAPH_NODE_WIDTH + 24}
                    height={height - 16}
                    rx={10}
                    fill="var(--muted-foreground)"
                    fillOpacity={0.06}
                  />
                ) : null,
              )}
              {orderedEdges.map(({ key, source, target, relation }) => {
                const from = positions.get(source);
                const to = positions.get(target);
                if (!from || !to) return null;
                const style = styleOf(relation);
                const inFocus = focus?.edges.has(key);
                return (
                  <path
                    key={key}
                    data-relation={relation}
                    fill="none"
                    stroke={style.stroke}
                    strokeWidth={inFocus ? style.width + 1 : style.width}
                    strokeDasharray={style.dash}
                    strokeOpacity={focus === null || inFocus ? 1 : 0.15}
                    d={intentEdgePath(from, to, relation, cards)}
                    markerEnd={`url(#${marker}-${relationStyles[relation as Relation] ? relation : "scheduled"})`}
                  />
                );
              })}
            </svg>
            {columns.map((column) => (
              <span
                key={`head-${column.x}`}
                className="pointer-events-none absolute truncate border-b pb-1 font-semibold text-[0.6875rem] text-muted-foreground"
                style={{ left: column.x, top: 28, width: GRAPH_NODE_WIDTH }}
              >
                {column.label}
              </span>
            ))}
            <ul>
              {nodes.map((node) => {
                const position = positions.get(node.id);
                return position ? (
                  <ExploreNode
                    key={node.id}
                    node={node}
                    position={position}
                    selected={node.id === selectedId}
                    dimmed={focus !== null && !focus.nodes.has(node.id)}
                    onSelect={toggle}
                    onOpenTrace={openTrace}
                  />
                ) : null;
              })}
            </ul>
          </div>
        </div>
      </section>
      {edges.length > 0 && (
        <section
          className="mt-3 max-h-72 overflow-auto border-t px-2.5 py-2 text-sm"
          aria-labelledby={relationHeading}
          // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be keyboard reachable.
          tabIndex={0}
        >
          <h3 id={relationHeading} className="mb-1.5 font-semibold">
            기록된 연결
          </h3>
          <ul className="grid list-disc gap-1.5 pl-4">
            {edges.map(({ key, source, target, relation, evidence }) => (
              <li key={key} data-relation={relation} className="[overflow-wrap:anywhere]">
                <code>{labels.get(source)}</code>{" "}
                <span
                  className={relation === "followed_by" ? "font-semibold" : "text-muted-foreground"}
                  style={relation === "followed_by" ? { color: relationStyles.followed_by.stroke } : undefined}
                >
                  → {relationLabels[relation]} →
                </span>{" "}
                <code>{labels.get(target)}</code>{" "}
                <small className="text-muted-foreground">
                  근거 {evidence.map((item) => evidenceLabels[item]).join(" · ")}
                </small>
              </li>
            ))}
          </ul>
        </section>
      )}
    </>
  );
}

type StateResult = { status: string; data?: GraphState };

function GraphTab({ runId, activity }: { runId: string; activity?: RunActivity }) {
  const [result, setResult] = React.useState<StateResult>({ status: "loading" });
  const [attempt, retryState] = React.useReducer((value: number) => value + 1, 0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: attempt re-reads the same run's state.
  React.useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const { status, data } = (await getRunJSON(readApiPath(`/runs/${runId}/state`), controller.signal)) as {
          status: number;
          data?: GraphState;
        };
        if (controller.signal.aborted) return;
        if (status === 200 && isGraphState(data, runId)) setResult({ status: "ready", data });
        else {
          const failure: Record<number, string> = { 404: "missing", 409: "pending", 503: "busy" };
          setResult({ status: failure[status] ?? "error" });
        }
      } catch {
        if (!controller.signal.aborted) setResult({ status: "error" });
      }
    }
    void load();
    return () => controller.abort();
  }, [runId, attempt]);

  const events = activity?.events;
  const { nodes, edges } = React.useMemo(
    () => buildIntentGraph(runId, result.data, events) as { nodes: GraphNode[]; edges: GraphEdge[] },
    [runId, result.data, events],
  );
  const stateStatus =
    result.status === "ready" && result.data?.nodes.length === 0 && result.data.summaries.length === 0
      ? "empty"
      : result.status;
  const foreignActivity = events?.some((event) => event?.run_id !== runId);
  let coverage = activity?.coverage ?? "loading";
  if (foreignActivity) {
    coverage = events?.some((event) => event?.run_id === runId) ? "partial" : "unavailable";
  }

  return (
    <Card>
      <CardContent className="grid gap-2 text-sm">
        <div className="grid gap-1 text-muted-foreground" role="status">
          <p>{stateMessages[stateStatus]}</p>
          <p>{activityMessages[coverage]}</p>
          {activity?.error && coverage !== "unavailable" && <p>추가 공개 활동 기록 조회에 실패했습니다.</p>}
          {nodes.length === 0 && stateStatus !== "loading" && coverage !== "loading" && (
            <p>표시할 공개 그래프 노드가 없습니다.</p>
          )}
          {nodes.length > 0 && edges.length === 0 && <p>확인된 연결 기록이 부족합니다.</p>}
        </div>
        <div className="flex flex-wrap gap-2 empty:hidden">
          {["pending", "missing", "busy", "error"].includes(stateStatus) && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => {
                setResult({ status: "loading" });
                retryState();
              }}
            >
              게시 상태 다시 조회
            </Button>
          )}
          {!foreignActivity && coverage === "partial" && !activity?.error && activity?.loadMore && (
            <Button type="button" size="sm" variant="outline" onClick={activity.loadMore}>
              공개 활동 더 보기
            </Button>
          )}
          {!foreignActivity && (coverage === "unavailable" || activity?.error) && activity?.retry && (
            <Button type="button" size="sm" variant="outline" onClick={activity.retry}>
              공개 활동 다시 조회
            </Button>
          )}
        </div>
        {nodes.length > 0 && <ExplorationGraph runId={runId} nodes={nodes} edges={edges} />}
      </CardContent>
    </Card>
  );
}

export function ArchiveIntentGraph({ runId, activity }: { runId: string; activity?: RunActivity }) {
  if (!isRunId(runId)) return null;
  return <GraphTab key={runId} runId={runId} activity={activity} />;
}
