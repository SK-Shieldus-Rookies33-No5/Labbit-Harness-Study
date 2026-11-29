"use client";

/*
 * Adapted on 2026-11-26 from Artex KO Plus at 556495c (AGPL-3.0, see web/LICENSE).
 * web/src/app/(main)/function/tasks/detail/_tabs/graph-tab.tsx (GraphTab)
 * Git blob 538baf5f9a3bb659476e6f9f441a6494ad76b97c.
 * web/src/components/exploration-graph.tsx (ExploreNode, ExplorationGraphInner)
 * Git blob 326edc9ece7963b1a2f7d44e45b4472d80361a58.
 */

import * as React from "react";

import {
  buildIntentGraph,
  computeIntentLayout,
  GRAPH_NODE_WIDTH,
  INTENT_EVENT_LABELS,
  isGraphState,
} from "../lib/intent-graph.mjs";
import { isRunId, viewerPath } from "../lib/run-routes.mjs";
import { getRunJSON } from "../lib/run-view.mjs";
import { Card, CardContent } from "./card";
import "./intent-graph.css";

const kindLabels = { objective: "목표", intent: "인텐트", worker: "워커" };
const relationLabels = { scheduled: "예약됨", worker: "워커 연결" };
const evidenceLabels = { state: "게시 상태 간선", summary: "게시 워커 요약", event: "공개 이벤트" };
const stateMessages = {
  loading: "게시 상태를 불러오는 중…",
  pending: "아직 게시된 상태가 없습니다.",
  missing: "이 실행의 보관본을 찾을 수 없습니다.",
  busy: "보관본이 사용 중이어서 게시 상태를 읽을 수 없습니다.",
  error: "게시 상태 조회에 실패했습니다.",
  ready: "게시 상태에 보존된 그래프 기록을 표시합니다.",
  empty: "보관된 게시 상태에 공개 그래프 기록이 없습니다.",
};
const activityMessages = {
  loading: "공개 활동 기록을 불러오는 중…",
  partial: "공개 활동 기록의 일부를 표시합니다.",
  complete: "조회 시점의 공개 활동 기록을 마지막 페이지까지 읽었습니다.",
  unavailable: "공개 활동 기록을 읽을 수 없습니다.",
};

function ExploreNode({ node, position }) {
  const { lastEvent, summary, eventPair } = node;
  return (
    <li
      className="intent-graph-node"
      data-kind={node.kind}
      style={{ left: position.x, top: position.y, width: GRAPH_NODE_WIDTH }}
    >
      <span className="intent-graph-node-kind">{kindLabels[node.kind]}</span>
      <code>{node.label}</code>
      {lastEvent && (
        <small>{INTENT_EVENT_LABELS[lastEvent.kind]} · 이벤트 #{lastEvent.seq}</small>
      )}
      {summary && (
        <small className="intent-graph-record">
          <span>게시 요약{summary.roundIndex !== null && ` · 라운드 ${summary.roundIndex}`}</span>
          {summary.stopReason && (
            <span>
              종료 사유 <code>{summary.stopReason}</code>
              {summary.stopReason === "output_truncated" && " · 출력 한도 도달 · 부분 응답"}
            </span>
          )}
        </small>
      )}
      {summary === null && <small>게시 요약의 기록 값이 일치하지 않습니다.</small>}
      {summary === undefined && eventPair && <small>공개 이벤트에서 확인</small>}
      {!node.connected && <small>미연결</small>}
    </li>
  );
}

function ExplorationGraph({ nodes, edges }) {
  const arrow = React.useId();
  const relationHeading = React.useId();
  const { positions, width, height } = React.useMemo(() => computeIntentLayout(nodes, edges), [nodes, edges]);
  const labels = new Map(nodes.map(({ id, label }) => [id, label]));

  return (
    <>
      <ul className="intent-graph-legend" aria-label="그래프 범례">
        {Object.entries(kindLabels).map(([kind, label]) => (
          <li key={kind} className="intent-graph-node-kind" data-kind={kind}>{label}</li>
        ))}
      </ul>
      <div className="intent-graph-scroll" role="region" aria-label="인텐트 그래프 노드" tabIndex={0}>
        <div className="intent-graph-canvas" style={{ width, height }}>
          <svg width={width} height={height} className="intent-graph-lines" aria-hidden="true">
            <defs>
              <marker id={arrow} markerWidth="9" markerHeight="9" refX="8" refY="4.5" orient="auto">
                <path d="M 0,0 L 9,4.5 L 0,9 Z" fill="var(--muted-foreground)" />
              </marker>
            </defs>
            {edges.map(({ key, source, target, relation }) => {
              const from = positions.get(source);
              const to = positions.get(target);
              const startX = from.x + GRAPH_NODE_WIDTH;
              const midX = (startX + to.x) / 2;
              const startY = from.y + 28;
              const endY = to.y + 28;
              return (
                <path
                  key={key}
                  data-relation={relation}
                  d={`M ${startX},${startY} C ${midX},${startY} ${midX},${endY} ${to.x},${endY}`}
                  markerEnd={`url(#${arrow})`}
                />
              );
            })}
          </svg>
          <ul className="intent-graph-nodes" role="list">
            {nodes.map((node) => <ExploreNode key={node.id} node={node} position={positions.get(node.id)} />)}
          </ul>
        </div>
      </div>
      {edges.length > 0 && (
        <div className="intent-graph-relations" role="region" aria-labelledby={relationHeading} tabIndex={0}>
          <h3 id={relationHeading}>기록된 연결</h3>
          <ul>
            {edges.map(({ key, source, target, relation, evidence }) => (
              <li key={key} data-relation={relation}>
                <code>{labels.get(source)}</code>{" "}
                <span>→ {relationLabels[relation]} →</span>{" "}
                <code>{labels.get(target)}</code>{" "}
                <small className="intent-graph-evidence">근거 {evidence.map((item) => evidenceLabels[item]).join(" · ")}</small>
              </li>
            ))}
          </ul>
        </div>
      )}
    </>
  );
}

function GraphTab({ runId, activity }) {
  const [result, setResult] = React.useState({ status: "loading" });
  const [attempt, retryState] = React.useReducer((value) => value + 1, 0);

  React.useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const { status, data } = await getRunJSON(viewerPath(`/api/runs/${runId}/state`), controller.signal);
        if (controller.signal.aborted) return;
        if (status === 200 && isGraphState(data, runId)) setResult({ status: "ready", data });
        else {
          const failure = { 404: "missing", 409: "pending", 503: "busy" };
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
    () => buildIntentGraph(runId, result.data, events),
    [runId, result.data, events],
  );
  const stateStatus = result.status === "ready" &&
    result.data.nodes.length === 0 && result.data.summaries.length === 0 ? "empty" : result.status;
  const foreignActivity = events?.some((event) => event?.run_id !== runId);
  let coverage = activity?.coverage ?? "loading";
  if (foreignActivity) {
    coverage = events.some((event) => event?.run_id === runId) ? "partial" : "unavailable";
  }

  return (
    <Card className="intent-graph">
      <CardContent>
        <div className="intent-graph-status" role="status">
          <p>{stateMessages[stateStatus]}</p>
          <p>{activityMessages[coverage]}</p>
          {activity?.error && coverage !== "unavailable" && <p>추가 공개 활동 기록 조회에 실패했습니다.</p>}
          {nodes.length === 0 && stateStatus !== "loading" && coverage !== "loading" && (
            <p>표시할 공개 그래프 노드가 없습니다.</p>
          )}
          {nodes.length > 0 && edges.length === 0 && <p>확인된 연결 기록이 부족합니다.</p>}
        </div>
        <div className="intent-graph-actions">
          {["pending", "missing", "busy", "error"].includes(stateStatus) && (
            <button type="button" onClick={() => {
              setResult({ status: "loading" });
              retryState();
            }}>게시 상태 다시 조회</button>
          )}
          {!foreignActivity && coverage === "partial" && !activity.error && activity.loadMore && (
            <button type="button" onClick={activity.loadMore}>공개 활동 더 보기</button>
          )}
          {!foreignActivity && (coverage === "unavailable" || activity?.error) && activity?.retry && (
            <button type="button" onClick={activity.retry}>공개 활동 다시 조회</button>
          )}
        </div>
        {nodes.length > 0 && <ExplorationGraph nodes={nodes} edges={edges} />}
      </CardContent>
    </Card>
  );
}

export function IntentGraph({ runId, activity }) {
  if (!isRunId(runId)) return null;
  return <GraphTab key={runId} runId={runId} activity={activity} />;
}
