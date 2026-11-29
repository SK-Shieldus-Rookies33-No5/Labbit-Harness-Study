"use client";

/*
 * Adapted on 2026-11-26 from Artex KO Plus TaskDetailInner and TaskDetailPage,
 * web/src/app/(main)/function/tasks/detail/page.tsx at 556495c. AGPL-3.0, see web/LICENSE.
 */

import * as React from "react";

import { ActivityTab, useRunActivity } from "../../../components/activity-tab";
import { Card, CardContent, CardHeader, CardTitle } from "../../../components/card";
import { IntentGraph } from "../../../components/intent-graph";
import { ReportTab } from "../../../components/report-tab";
import { RunIdForm } from "../../../components/run-id-form";
import { TrafficTab } from "../../../components/traffic-tab";
import { isRunId, runDetailHref, runIdFromQuery, viewerPath } from "../../../lib/run-routes.mjs";
import {
  currentOutcomeLabel,
  getRunJSON,
  isRunSnapshot,
  lifecycleLabel,
} from "../../../lib/run-view.mjs";

const inspectionTabs = [
  ["report", "보고서"],
  ["activity", "활동"],
  ["traffic", "트래픽"],
  ["graph", "인텐트 그래프"],
];

function ActivityPanel({ runId, graph = false }) {
  const activity = useRunActivity(runId, { stream: !graph });
  return graph
    ? <IntentGraph runId={runId} activity={activity} />
    : <ActivityTab activity={activity} />;
}

function RunInspection({ runId }) {
  const [selected, setSelected] = React.useState(0);
  const active = inspectionTabs[selected][0];
  const buttons = React.useRef([]);

  function move(event, index) {
    const count = inspectionTabs.length;
    const positions = {
      ArrowLeft: (count + index - 1) % count,
      ArrowRight: (index + 1) % count,
      Home: 0,
      End: count - 1,
    };
    if (!Object.hasOwn(positions, event.key)) return;
    const next = positions[event.key];
    event.preventDefault();
    setSelected(next);
    buttons.current[next]?.focus();
  }

  return (
    <div className="run-inspection">
      <div className="run-tabs" role="tablist" aria-label="실행 기록">
        {inspectionTabs.map(([id, label], index) => (
          <button
            key={id}
            ref={(button) => { buttons.current[index] = button; }}
            type="button"
            role="tab"
            id={`run-tab-${id}`}
            aria-controls={`run-panel-${id}`}
            aria-selected={index === selected}
            tabIndex={index === selected ? 0 : -1}
            onKeyDown={(event) => move(event, index)}
            onClick={() => setSelected(index)}
          >
            {label}
          </button>
        ))}
      </div>
      {inspectionTabs.map(([id]) => (
        <section
          key={id}
          id={`run-panel-${id}`}
          role="tabpanel"
          aria-labelledby={`run-tab-${id}`}
          hidden={id !== active}
          tabIndex={0}
        >
          {id === active && (
            <>
              {id === "report" && <ReportTab runId={runId} />}
              {id === "activity" && <ActivityPanel runId={runId} />}
              {id === "traffic" && <TrafficTab runId={runId} />}
              {id === "graph" && <ActivityPanel runId={runId} graph />}
            </>
          )}
        </section>
      ))}
    </div>
  );
}

function RunSnapshot({ runId }) {
  const [state, setState] = React.useState({});

  React.useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const { status, data } = await getRunJSON(
          viewerPath(`/api/runs/${runId}`), controller.signal,
        );
        if (controller.signal.aborted) return;
        if (status === 404) {
          setState({ error: "해당 실행 ID의 현재 상태를 찾을 수 없습니다." });
          return;
        }
        if (status === 409) {
          setState({ message: "현재 상태는 아직 게시되지 않았습니다. 보관된 활동 기록을 열 수 있습니다." });
          return;
        }
        if (status === 502) {
          setState({ error: "조회 서버에 연결할 수 없습니다." });
          return;
        }
        if (status === 503) {
          setState({ error: "보관본을 지금 읽을 수 없습니다. 닫힌 DB 또는 일관된 백업으로 다시 조회하세요." });
          return;
        }
        if (!isRunSnapshot(data) || data.run_id !== runId) throw new Error("Invalid run snapshot");
        setState({ run: data });
      } catch {
        if (!controller.signal.aborted) {
          setState({ error: "실행 상세 조회 중 오류가 발생했습니다." });
        }
      }
    }
    void load();
    return () => controller.abort();
  }, [runId]);

  if (!state.run) {
    return (
      <p className="run-status" role="status" data-error={Boolean(state.error)}>
        {state.error ?? state.message ?? "실행 상세 불러오는 중…"}
      </p>
    );
  }

  const { run } = state;
  const outcome = currentOutcomeLabel(run);
  return (
    <Card>
      <CardHeader><CardTitle>{run.objective.objective}</CardTitle></CardHeader>
      <CardContent>
        <dl className="run-fields">
          <dt>현재 상태</dt>
          <dd><span className="lifecycle-label">{lifecycleLabel(run.status)}</span></dd>
          {typeof run.stop_reason === "string" && run.stop_reason && (
            <>
              <dt>종료 사유</dt>
              <dd><code>{run.stop_reason}</code></dd>
            </>
          )}
          {outcome && (
            <>
              <dt>현재 목표 판정</dt>
              <dd>{outcome}</dd>
            </>
          )}
        </dl>
      </CardContent>
    </Card>
  );
}

export default function RunDetailPage() {
  const [runId, setRunId] = React.useState(null);

  React.useEffect(() => {
    function readLocation() {
      setRunId(runIdFromQuery(window.location.search.slice(1)));
    }
    readLocation();
    window.addEventListener("popstate", readLocation);
    return () => window.removeEventListener("popstate", readLocation);
  }, []);

  function open(nextId) {
    if (!isRunId(nextId) || nextId === runId) return;
    window.history.pushState(null, "", runDetailHref(nextId));
    setRunId(nextId);
  }

  return (
    <main className="dashboard">
      <a href={viewerPath("/")}>← 실행 목록</a>
      <header className="dashboard-header">
        <h1>실행 상세</h1>
        {runId && <code className="detail-id">{runId}</code>}
      </header>
      {runId && (
        <>
          <RunIdForm key={`form:${runId}`} initialId={runId} onOpen={open} />
          <RunSnapshot key={runId} runId={runId} />
          <RunInspection key={`inspection:${runId}`} runId={runId} />
        </>
      )}
      <footer className="source-credit">Artex KO Plus 기반 · AGPL-3.0</footer>
    </main>
  );
}
