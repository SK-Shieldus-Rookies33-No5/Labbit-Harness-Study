"use client";

/*
 * Adapted from the archive viewer activity tab (itself from Artex KO Plus SessionsTab,
 * web/src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx at 556495c,
 * Git blob 1bd0353ae2871a18638e885b625cc485f3ec73f5, AGPL-3.0, see LICENSE-ARTEX).
 */

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { createActivityReader, initialActivity } from "@/lib/harness-read/activity-view.mjs";

const streamStatus: Record<string, string> = {
  connecting: "보관 이벤트 스트림을 여는 중…",
  reading: "보관 이벤트 스트림을 읽는 중…",
  ended: "보관 이벤트 스트림 종료",
  unpublished: "게시 전 보관본의 이벤트 페이지를 표시합니다. 게시 후 스트림을 열 수 있습니다.",
  recovering: "마지막으로 확인한 순서부터 활동 기록을 다시 읽는 중…",
};

export interface ActivityEvent {
  seq: number;
  ts?: string;
  run_id?: string;
  event: string;
  intent_id?: string;
  worker_run_id?: string;
}

export interface RunActivity {
  events: ActivityEvent[];
  coverage: string;
  error: string | null;
  stream: string;
  hasMore: boolean;
  loadingMore: boolean;
  loadMore?: () => void;
  retry: () => void;
}

type Reader = { advance: () => Promise<void> };
type Session = { runId: string; stream: boolean };

export function useRunActivity(runId: string, { stream = false }: { stream?: boolean } = {}): RunActivity {
  const session = React.useMemo<Session>(() => ({ runId, stream }), [runId, stream]);
  const [snapshot, setSnapshot] = React.useState<{ session: Session; activity: RunActivity } | null>(null);
  const readerRef = React.useRef<{ session: Session; reader: Reader } | null>(null);

  React.useEffect(() => {
    const controller = new AbortController();
    const reader = createActivityReader(session.runId, {
      stream: session.stream,
      onChange: (activity: RunActivity) => setSnapshot({ session, activity }),
      signal: controller.signal,
    }) as Reader;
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
  const activity = (snapshot?.session === session ? snapshot.activity : initialActivity) as RunActivity;
  return { ...activity, loadMore: activity.hasMore ? advance : undefined, retry: advance };
}

export function ArchiveActivityTab({ activity }: { activity: RunActivity }) {
  const { events, coverage, error, stream, hasMore, loadingMore, loadMore, retry } = activity;
  const status = streamStatus[stream];
  return (
    <Card aria-label="활동 기록">
      <CardHeader className="gap-1">
        <CardTitle>활동 기록</CardTitle>
        {status && (
          <p role="status" className="text-muted-foreground text-sm">
            {status}
          </p>
        )}
        {coverage === "partial" && <p className="text-muted-foreground text-sm">일부 활동 기록을 표시합니다.</p>}
      </CardHeader>
      <CardContent className="grid max-h-[34rem] gap-2 overflow-auto text-sm">
        {coverage === "loading" && <p role="status">활동 기록을 불러오는 중…</p>}
        {error && (
          <div className="grid justify-items-start gap-2">
            <p role="status">{error}</p>
            {stream !== "recovering" && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={retry}
                disabled={loadingMore || stream === "connecting" || stream === "reading"}
              >
                다시 시도
              </Button>
            )}
          </div>
        )}
        {events.length > 0 ? (
          <ol className="divide-y">
            {events.map(({ seq, ts, event, intent_id, worker_run_id }) => (
              <li
                key={seq}
                className="grid grid-cols-[minmax(3ch,auto)_minmax(0,1fr)] gap-3 py-2 [overflow-wrap:anywhere]"
              >
                <span className="text-muted-foreground tabular-nums">#{seq}</span>
                <div className="grid gap-0.5">
                  <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
                    <code>{event}</code>
                    {ts && (
                      <time className="text-muted-foreground tabular-nums" dateTime={ts}>
                        {ts}
                      </time>
                    )}
                  </div>
                  {(intent_id || worker_run_id) && (
                    <dl className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
                      {intent_id && (
                        <div className="flex gap-1">
                          <dt className="text-muted-foreground">인텐트</dt>
                          <dd>
                            <code>{intent_id}</code>
                          </dd>
                        </div>
                      )}
                      {worker_run_id && (
                        <div className="flex gap-1">
                          <dt className="text-muted-foreground">워커</dt>
                          <dd>
                            <code>{worker_run_id}</code>
                          </dd>
                        </div>
                      )}
                    </dl>
                  )}
                </div>
              </li>
            ))}
          </ol>
        ) : (
          coverage === "complete" && <p role="status">기록된 활동이 없습니다.</p>
        )}
        <div className="flex gap-2">
          {hasMore && !error && (
            <Button type="button" size="sm" variant="outline" onClick={loadMore} disabled={loadingMore}>
              {loadingMore ? "불러오는 중…" : "다음 활동 불러오기"}
            </Button>
          )}
          {stream === "unpublished" && (
            <Button type="button" size="sm" variant="outline" onClick={retry}>
              다시 조회
            </Button>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
