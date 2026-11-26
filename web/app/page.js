"use client";

/*
 * Adapted on 2026-11-26 from Artex KO Plus (AegisLoop) DashboardPage,
 * web/src/app/(main)/dashboard/page.tsx at 556495c. AGPL-3.0, see web/LICENSE.
 */

import * as React from "react";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "../components/card";

export default function DashboardPage() {
  const [state, setState] = React.useState({ loading: true });
  const [request, setRequest] = React.useState(0);

  const refresh = React.useCallback(() => {
    setState({ loading: true });
    setRequest((previous) => previous + 1);
  }, []);

  React.useEffect(() => {
    const controller = new AbortController();

    async function load() {
      try {
        const response = await fetch("/api/runs", {
          signal: controller.signal,
          credentials: "omit",
        });
        if (controller.signal.aborted) return;
        if (response.status === 502) {
          setState({ error: "조회 서버에 연결할 수 없습니다." });
          return;
        }
        if (!response.ok) throw new Error("Run list request failed");
        const data = await response.json();
        if (!Array.isArray(data.runs) || data.total !== data.runs.length) {
          throw new Error("Invalid run list");
        }
        if (!controller.signal.aborted) setState({ total: data.total });
      } catch {
        if (!controller.signal.aborted) {
          setState({ error: "실행 목록 조회 중 오류가 발생했습니다." });
        }
      }
    }

    void load();
    return () => controller.abort();
  }, [request]);

  return (
    <main className="dashboard">
      <header className="dashboard-header">
        <h1>하네스 실행 조회</h1>
        <button type="button" onClick={refresh} disabled={state.loading}>
          새로 고침
        </button>
      </header>
      <Card className="results-card">
        <CardHeader>
          <CardTitle>공개 실행 기록</CardTitle>
          <CardDescription>
            시작할 때 마운트한 기록을 집계합니다. 출력 루트의 다른 기록은 알려진 ID로 조회할 수 있습니다.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <p className="run-status" role="status" data-error={Boolean(state.error)}>
            {state.loading
              ? "조회 서버 연결 확인 중…"
              : state.error || `등록·마운트된 실행 ${state.total}건`}
          </p>
        </CardContent>
      </Card>
      <footer className="source-credit">Artex KO Plus 기반 · AGPL-3.0</footer>
    </main>
  );
}
