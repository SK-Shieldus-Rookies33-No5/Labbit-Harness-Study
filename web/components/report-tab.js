"use client";

/*
 * Adapted on 2026-11-26 from Artex KO Plus ReportTab,
 * web/src/app/(main)/function/tasks/detail/_tabs/report-tab.tsx at 556495c.
 * AGPL-3.0, see web/LICENSE.
 */

import * as React from "react";

import { Card, CardContent, CardHeader, CardTitle } from "./card";
import { Markdown } from "./markdown";
import {
  legacySummary, publishedConclusion, readReportResource, reportError, revisionNumbers,
} from "../lib/report-view.mjs";

import { viewerPath } from "../lib/run-routes.mjs";

const INVALID_REPORT = "공개 보고서를 검증할 수 없습니다.";

function ReportStatus({ children }) {
  return <p className="report-status" role="status">{children}</p>;
}

function SelectedReport({ runId, path, revision }) {
  const [result, setResult] = React.useState(null);

  React.useEffect(() => {
    const controller = new AbortController();
    const signal = controller.signal;
    const revisionPath = `${path}/${revision}`;
    const filename = `${runId}.rev-${String(revision).padStart(4, "0")}`;
    const update = (next) => { if (!signal.aborted) setResult(next); };

    async function load() {
      try {
        const [json, markdown] = await Promise.all([
          readReportResource(`${revisionPath}/published/json`, "json", signal, `${filename}.json`),
          readReportResource(`${revisionPath}/published/markdown`, "markdown", signal, `${filename}.md`),
        ]);
        if (signal.aborted) return;
        if ([json, markdown].every((part) => part.status === 404 && part.code === "run_not_found")) {
          const stored = await readReportResource(revisionPath, "json", signal);
          const legacy = stored.status === 200 && legacySummary(stored.data, runId, revision);
          update(legacy ? { legacy } : {
            error: stored.status === 200 ? INVALID_REPORT : reportError(stored),
          });
          return;
        }
        if (json.status !== 200 || markdown.status !== 200) {
          update({ error: reportError(json.status !== 200 ? json : markdown) });
          return;
        }
        const conclusion = publishedConclusion(json.data, runId, revision);
        if (!conclusion || !markdown.data.trim()) {
          update({ error: INVALID_REPORT });
          return;
        }
        update({ conclusion, markdown: markdown.data });
      } catch {
        update({ error: INVALID_REPORT });
      }
    }

    void load();
    return () => controller.abort();
  }, [path, revision, runId]);

  if (!result) return <ReportStatus>리비전 {revision} 보고서 불러오는 중…</ReportStatus>;
  if (result.error) return <ReportStatus>{result.error}</ReportStatus>;
  if (result.legacy) {
    return (
      <>
        <ReportStatus>옛 구조화 기록입니다. 게시된 Markdown이 없습니다.</ReportStatus>
        {result.legacy.note && <p>{result.legacy.note}</p>}
        {result.legacy.items.length > 0 && (
          <ul>
            {result.legacy.items.map(({ id, evidence }) => (
              <li key={id}><code>{id}</code> · {evidence}</li>
            ))}
          </ul>
        )}
      </>
    );
  }

  const { settlement, label } = result.conclusion;
  return (
    <>
      <dl className="run-fields report-fields">
        <dt>리비전 목표 판정</dt>
        <dd>{label}</dd>
        <dt>정산 ID</dt>
        <dd><code>{settlement.id}</code></dd>
        {typeof settlement.reason === "string" && settlement.reason && (
          <>
            <dt>정산 사유</dt>
            <dd>{settlement.reason}</dd>
          </>
        )}
      </dl>
      <Markdown text={result.markdown} />
    </>
  );
}

export function ReportTab({ runId }) {
  const [history, setHistory] = React.useState(null);
  const [selected, setSelected] = React.useState(null);
  const path = viewerPath(`/api/runs/${runId}/report/revisions`);

  React.useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await readReportResource(path, "json", controller.signal);
        if (controller.signal.aborted) return;
        if (response.status !== 200) {
          setHistory({ error: reportError(response) });
          return;
        }
        const numbers = revisionNumbers(response.data, runId);
        if (numbers === null) {
          setHistory({ error: "게시 리비전 목록을 검증할 수 없습니다." });
          return;
        }
        setHistory({ numbers, latestOnly: response.data.latest_only === true });
        setSelected(numbers[0] ?? null);
      } catch {
        if (!controller.signal.aborted) setHistory({ error: "게시 리비전 목록을 읽을 수 없습니다." });
      }
    }
    void load();
    return () => controller.abort();
  }, [path, runId]);

  return (
    <Card>
      <CardHeader><CardTitle>게시 보고서</CardTitle></CardHeader>
      <CardContent>
        {!history && <ReportStatus>게시 리비전 목록 불러오는 중…</ReportStatus>}
        {history?.error && <ReportStatus>{history.error}</ReportStatus>}
        {history?.numbers?.length === 0 && <ReportStatus>아직 보고서가 게시되지 않았습니다.</ReportStatus>}
        {selected !== null && (
          <>
            {!history?.latestOnly && <label className="revision-picker">
              게시 리비전
              <select value={selected} onChange={(event) => {
                const number = Number(event.target.value);
                if (history.numbers.includes(number)) setSelected(number);
              }}>
                {history.numbers.map((number, i) => (
                  <option key={number} value={number}>리비전 {number}{i === 0 ? " (조회 시점 최신)" : ""}</option>
                ))}
              </select>
            </label>}
            <SelectedReport key={selected} runId={runId} path={path} revision={selected} />
          </>
        )}
      </CardContent>
    </Card>
  );
}
