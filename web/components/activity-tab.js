"use client";

/*
 * Adapted on 2026-11-26 from Artex KO Plus SessionsTab,
 * web/src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx at 556495c.
 * Git blob 1bd0353ae2871a18638e885b625cc485f3ec73f5. AGPL-3.0, see web/LICENSE.
 */

import * as React from "react";

import { createActivityReader, initialActivity } from "../lib/activity-view.mjs";
import "./activity-traffic.css";

const streamStatus = {
  connecting: "보관 이벤트 스트림을 여는 중…",
  reading: "보관 이벤트 스트림을 읽는 중…",
  ended: "보관 이벤트 스트림 종료",
  unpublished: "게시 전 보관본의 이벤트 페이지를 표시합니다. 게시 후 스트림을 열 수 있습니다.",
  recovering: "마지막으로 확인한 순서부터 활동 기록을 다시 읽는 중…",
};

export function useRunActivity(runId, { stream = false } = {}) {
  const session = React.useMemo(() => ({ runId, stream }), [runId, stream]);
  const [snapshot, setSnapshot] = React.useState(null);
  const readerRef = React.useRef(null);

  React.useEffect(() => {
    const controller = new AbortController();
    const reader = createActivityReader(session.runId, {
      stream: session.stream,
      onChange: (activity) => setSnapshot({ session, activity }),
      signal: controller.signal,
    });
    readerRef.current = { session, reader };
    void reader.advance();
    return () => {
      controller.abort();
      readerRef.current = null;
    };
  }, [session]);

  const advance = React.useCallback(() => {
    const current = readerRef.current;
    if (current?.session === session) void current.reader.advance();
  }, [session]);
  const activity = snapshot?.session === session ? snapshot.activity : initialActivity;
  return { ...activity, loadMore: activity.hasMore ? advance : undefined, retry: advance };
}

export function ActivityTab({ activity }) {
  const { events, coverage, error, stream, hasMore, loadingMore, loadMore, retry } = activity;
  const status = streamStatus[stream];
  return (
    <section className="inspection-panel" aria-label="활동 기록">
      <header className="inspection-header">
        <h2>활동 기록</h2>
        {status && <p role="status" className="inspection-muted">{status}</p>}
        {coverage === "partial" && <p className="inspection-muted">일부 활동 기록을 표시합니다.</p>}
      </header>
      <div className="inspection-scroll activity-transcript">
        {coverage === "loading" && <p role="status">활동 기록을 불러오는 중…</p>}
        {error && (
          <div className="inspection-feedback">
            <p role="status">{error}</p>
            {stream !== "recovering" && (
              <button type="button" onClick={retry} disabled={loadingMore || stream === "connecting" || stream === "reading"}>
                다시 시도
              </button>
            )}
          </div>
        )}
        {events.length > 0 ? (
          <ol className="activity-entries">
            {events.map(({ seq, ts, event, intent_id, worker_run_id }) => (
              <li key={seq} className="activity-entry">
                <span className="activity-sequence">#{seq}</span>
                <div>
                  <div className="activity-event-header">
                    <code>{event}</code>
                    {ts && <time dateTime={ts}>{ts}</time>}
                  </div>
                  {(intent_id || worker_run_id) && (
                    <dl className="activity-ids">
                      {intent_id && <div><dt>인텐트</dt><dd><code>{intent_id}</code></dd></div>}
                      {worker_run_id && <div><dt>워커</dt><dd><code>{worker_run_id}</code></dd></div>}
                    </dl>
                  )}
                </div>
              </li>
            ))}
          </ol>
        ) : coverage === "complete" && <p role="status">기록된 활동이 없습니다.</p>}
        {hasMore && !error && (
          <button type="button" onClick={loadMore} disabled={loadingMore}>
            {loadingMore ? "불러오는 중…" : "다음 활동 불러오기"}
          </button>
        )}
        {stream === "unpublished" && <button type="button" onClick={retry}>다시 조회</button>}
      </div>
    </section>
  );
}
