"use client";

/*
 * Adapted on 2026-11-26 from Artex KO Plus TasksPage and TaskRow,
 * web/src/app/(main)/function/tasks/page.tsx at 556495c. AGPL-3.0, see web/LICENSE.
 */

import * as React from "react";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "../components/card";
import { RunIdForm } from "../components/run-id-form";
import { runDetailHref, viewerPath } from "../lib/run-routes.mjs";
import { getRunJSON, isRunSnapshot, lifecycleLabel } from "../lib/run-view.mjs";

function RunRow({ run }) {
  return (
    <tr>
      <td><code>{run.run_id}</code></td>
      <th scope="row">
        <a href={runDetailHref(run.run_id)}>{run.objective.objective}</a>
      </th>
      <td><span className="lifecycle-label">{lifecycleLabel(run.status)}</span></td>
    </tr>
  );
}

export default function RunsPage() {
  const [state, setState] = React.useState({ loading: true });
  const [request, setRequest] = React.useState(0);

  React.useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const { status, data } = await getRunJSON(viewerPath("/api/runs"), controller.signal);
        if (controller.signal.aborted) return;
        if (status === 502) {
          setState({ error: "조회 서버에 연결할 수 없습니다." });
          return;
        }
        if (!Array.isArray(data?.runs) || data.total !== data.runs.length ||
            !data.runs.every(isRunSnapshot)) {
          throw new Error("Invalid run list");
        }
        setState({ runs: data.runs });
      } catch {
        if (!controller.signal.aborted) {
          setState({ error: "실행 목록 조회 중 오류가 발생했습니다." });
        }
      }
    }
    void load();
    return () => controller.abort();
  }, [request]);

  function refresh() {
    setState({ loading: true });
    setRequest((previous) => previous + 1);
  }

  return (
    <main className="dashboard">
      <header className="dashboard-header">
        <h1>하네스 실행 조회</h1>
        <button type="button" onClick={refresh} disabled={state.loading}>새로 고침</button>
      </header>
      <Card>
        <CardHeader>
          <CardTitle>실행 목록</CardTitle>
          <CardDescription>
            마운트한 기록은 목록에 표시됩니다. 출력 루트의 다른 기록은 알려진 ID로 열 수 있습니다.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <p className="run-status" role="status" data-error={Boolean(state.error)}>
            {state.loading
              ? "실행 목록 불러오는 중…"
              : state.error || `등록·마운트된 실행 ${state.runs.length}건`}
          </p>
          {state.runs?.length > 0 && (
            <div className="run-table-scroll">
              <table className="run-table" aria-label="등록·마운트된 실행">
                <thead><tr>
                  <th scope="col">실행 ID</th>
                  <th scope="col">실행 목표</th>
                  <th scope="col">현재 상태</th>
                </tr></thead>
                <tbody>
                  {state.runs.map((run) => <RunRow key={run.run_id} run={run} />)}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
      <RunIdForm />
      <footer className="source-credit">Artex KO Plus 기반 · AGPL-3.0</footer>
    </main>
  );
}
