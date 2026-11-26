"use client";

/*
 * Adapted on 2026-11-26 from Artex KO Plus TaskDetailInner and TaskDetailPage,
 * web/src/app/(main)/function/tasks/detail/page.tsx at 556495c. AGPL-3.0, see web/LICENSE.
 */

import * as React from "react";

import { Card, CardContent, CardHeader, CardTitle } from "../../../components/card";
import { ReportTab } from "../../../components/report-tab";
import { RunIdForm } from "../../../components/run-id-form";
import { isRunId, runDetailHref, runIdFromQuery } from "../../../lib/run-routes.mjs";
import {
  currentOutcomeLabel,
  getRunJSON,
  isRunSnapshot,
  lifecycleLabel,
} from "../../../lib/run-view.mjs";

function RunSnapshot({ runId }) {
  const [state, setState] = React.useState({});

  React.useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const { status, data } = await getRunJSON(
          `/api/runs/${runId}`, controller.signal,
        );
        if (controller.signal.aborted) return;
        if (status === 404) {
          setState({ error: "해당 실행 ID의 현재 상태를 찾을 수 없습니다." });
          return;
        }
        if (status === 502) {
          setState({ error: "조회 서버에 연결할 수 없습니다." });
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
        {state.error ?? "실행 상세 불러오는 중…"}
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
      <a href="/">← 실행 목록</a>
      <header className="dashboard-header">
        <h1>실행 상세</h1>
        {runId && <code className="detail-id">{runId}</code>}
      </header>
      {runId && (
        <>
          <RunIdForm key={`form:${runId}`} initialId={runId} onOpen={open} />
          <RunSnapshot key={runId} runId={runId} />
          <ReportTab key={`report:${runId}`} runId={runId} />
        </>
      )}
      <footer className="source-credit">Artex KO Plus 기반 · AGPL-3.0</footer>
    </main>
  );
}
