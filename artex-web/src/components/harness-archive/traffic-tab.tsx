"use client";

/*
 * Adapted from the archive viewer traffic tab (itself from Artex KO Plus TrafficPage,
 * web/src/app/(main)/function/traffic/page.tsx at 556495c,
 * Git blob 164f3e3b9e29dbca3f16669045d50ccb3c95e904, AGPL-3.0, see LICENSE-ARTEX).
 */

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { readTrafficPage, TRAFFIC_LIMIT, trafficQuery } from "@/lib/harness-read/traffic-view.mjs";
import { cn } from "@/lib/utils";

type Message = { headers: { name: string; value: string }[]; body: string; truncated: boolean; bytes?: number };
type Entry = {
  seq: number;
  time: string;
  host: string;
  method: string;
  url: string;
  status: number | null;
  contentType: string;
  request: Message | null;
  response: Message | null;
};
type Page = {
  storage: string;
  coverage: string;
  entries: Entry[];
  snapshot: number;
  matched: number | null;
  hasMore: boolean | null;
  scanLimit: number;
};
type Request = { offset: number; asOf: number | null; query: string };
type Result = { request: Request; page?: Page; error?: string };

function fmtTime(ts: string) {
  const time = new Date(ts);
  if (Number.isNaN(time.getTime())) return ts || "—";
  return time.toLocaleString("ko-KR", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function fmtBytes(n: number | null | undefined) {
  if (n === null || n === undefined) return "—";
  if (n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  const v = n / 1024 ** i;
  return `${i === 0 ? v : v.toFixed(1)} ${units[i]}`;
}

function statusTone(status: number | null) {
  if (status === null) return "text-muted-foreground";
  if (status >= 500) return "text-red-600 dark:text-red-400";
  if (status >= 400) return "text-amber-700 dark:text-amber-300";
  if (status >= 300) return "text-sky-700 dark:text-sky-300";
  if (status >= 200) return "text-emerald-700 dark:text-emerald-300";
  return "text-muted-foreground";
}

function TrafficDetails({ selected, close }: { selected: Entry; close: () => void }) {
  const [side, setSide] = React.useState<"request" | "response">("request");
  const heading = React.useRef<HTMLHeadingElement>(null);
  React.useEffect(() => {
    heading.current?.focus();
  }, []);
  const message = selected[side];
  return (
    <Card aria-label="마스킹 교환 상세">
      <CardHeader className="gap-2">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <code className="rounded bg-muted px-1.5">{selected.method || "—"}</code>
          <span className={cn("font-mono", statusTone(selected.status))}>{selected.status ?? "—"}</span>
          <time dateTime={selected.time || undefined}>{fmtTime(selected.time)}</time>
          <Button type="button" size="sm" variant="ghost" className="ml-auto" onClick={close}>
            닫기
          </Button>
        </div>
        <h3 tabIndex={-1} ref={heading} className="font-medium">
          {selected.host || "마스킹 교환 상세"}
        </h3>
        <code className="break-all text-xs">{selected.url}</code>
      </CardHeader>
      <CardContent className="grid gap-2">
        <fieldset className="flex gap-1" aria-label="마스킹 HTTP 메시지">
          <Button
            type="button"
            size="sm"
            variant={side === "request" ? "secondary" : "outline"}
            aria-pressed={side === "request"}
            onClick={() => setSide("request")}
          >
            요청
          </Button>
          <Button
            type="button"
            size="sm"
            variant={side === "response" ? "secondary" : "outline"}
            aria-pressed={side === "response"}
            onClick={() => setSide("response")}
          >
            응답
          </Button>
        </fieldset>
        <div className="grid max-h-[28rem] gap-2 overflow-auto text-xs">
          {message ? (
            <>
              {message.headers.length > 0 && (
                <pre className="whitespace-pre-wrap break-all rounded bg-muted/50 p-2">
                  {message.headers.map(({ name, value }) => `${name}: ${value}`).join("\n")}
                </pre>
              )}
              {message.body && (
                <pre className="whitespace-pre-wrap break-all rounded bg-muted/50 p-2">{message.body}</pre>
              )}
              {!message.headers.length && !message.body && <p>표시할 헤더나 본문이 없습니다.</p>}
              {message.truncated && <p>저장된 본문은 일부만 포함합니다.</p>}
            </>
          ) : (
            <p>저장된 메시지가 없습니다.</p>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

function RunTraffic({ runId }: { runId: string }) {
  const [draft, setDraft] = React.useState("");
  const [queryError, setQueryError] = React.useState<string | null>(null);
  const [request, setRequest] = React.useState<Request>({ offset: 0, asOf: null, query: "" });
  const [result, setResult] = React.useState<Result | null>(null);
  const [selected, setSelected] = React.useState<Entry | null>(null);
  const opener = React.useRef<HTMLButtonElement | null>(null);
  const inputId = React.useId();
  const errorId = React.useId();

  React.useEffect(() => {
    const controller = new AbortController();
    void (readTrafficPage(runId, request, controller.signal) as Promise<Omit<Result, "request">>).then((value) => {
      if (!controller.signal.aborted) setResult({ request, ...value });
    });
    return () => controller.abort();
  }, [runId, request]);

  const current = result?.request === request ? result : null;
  const page = current?.page;

  function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const query = trafficQuery(draft) as string | null;
    if (query === null) {
      setQueryError("제어 문자 없이 공백이 아닌 검색어를 200자 이내로 입력하세요.");
      return;
    }
    setQueryError(null);
    setSelected(null);
    setRequest({ offset: 0, asOf: page?.snapshot ?? request.asOf, query });
  }

  function openPage(offset: number) {
    if (!page) return;
    setSelected(null);
    setRequest({ ...request, offset, asOf: page.snapshot });
  }

  const limited = page?.coverage === "scan_limited";
  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,28rem)]">
      <Card aria-label="마스킹 트래픽" className="min-w-0">
        <CardHeader className="gap-2">
          <CardTitle>마스킹 트래픽</CardTitle>
          <form className="grid gap-1" onSubmit={submit}>
            <label htmlFor={inputId} className="text-sm">
              마스킹 기록 검색
            </label>
            <div className="flex max-w-xl gap-2">
              <Input
                id={inputId}
                type="text"
                value={draft}
                aria-invalid={Boolean(queryError)}
                aria-describedby={queryError ? errorId : undefined}
                onChange={(event) => {
                  setDraft(event.target.value);
                  setQueryError(null);
                }}
              />
              <Button type="submit" variant="outline">
                검색
              </Button>
            </div>
            {queryError && (
              <p id={errorId} role="status" className="text-destructive text-xs">
                {queryError}
              </p>
            )}
          </form>
        </CardHeader>
        <CardContent className="grid gap-2 text-sm">
          {!current && <p role="status">트래픽을 불러오는 중…</p>}
          {current?.error && (
            <div className="grid justify-items-start gap-2">
              <p role="status">{current.error}</p>
              <Button type="button" size="sm" variant="outline" onClick={() => setRequest({ ...request })}>
                다시 시도
              </Button>
            </div>
          )}
          {page?.storage === "not_configured" && <p role="status">이 실행은 트래픽 저장소가 설정되지 않았습니다.</p>}
          {page?.storage === "available" && (
            <>
              {limited && (
                <p role="status">
                  검색 한도 {page.scanLimit.toLocaleString("ko-KR")}건에 도달했습니다. 전체 일치 건수는 확인할 수
                  없습니다.
                  {page.hasMore === null && " 다음 페이지가 있는지 확인할 수 없습니다."}
                </p>
              )}
              {page.entries.length > 0 ? (
                <div className="max-h-[34rem] overflow-auto rounded-md border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>시각</TableHead>
                        <TableHead>호스트</TableHead>
                        <TableHead>메서드</TableHead>
                        <TableHead>URL</TableHead>
                        <TableHead>상태</TableHead>
                        <TableHead>Content-Type</TableHead>
                        <TableHead>응답 크기</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {page.entries.map((entry) => (
                        <TableRow key={entry.seq} data-state={selected?.seq === entry.seq ? "selected" : undefined}>
                          <TableCell>
                            <time dateTime={entry.time || undefined}>{fmtTime(entry.time)}</time>
                          </TableCell>
                          <TableCell>
                            <code>{entry.host || "—"}</code>
                          </TableCell>
                          <TableCell>
                            <code>{entry.method || "—"}</code>
                          </TableCell>
                          <TableCell className="max-w-80">
                            <button
                              type="button"
                              title={entry.url}
                              className="max-w-full truncate text-left underline-offset-2 hover:underline"
                              aria-pressed={selected?.seq === entry.seq}
                              onClick={(event) => {
                                opener.current = event.currentTarget;
                                setSelected(entry);
                              }}
                            >
                              {entry.url || `교환 #${entry.seq}`}
                            </button>
                          </TableCell>
                          <TableCell className={cn("font-mono", statusTone(entry.status))}>
                            {entry.status ?? "—"}
                          </TableCell>
                          <TableCell className="text-muted-foreground">{entry.contentType || "—"}</TableCell>
                          <TableCell>{fmtBytes(entry.response?.bytes)}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              ) : (
                <p role="status">
                  {limited
                    ? "검색한 범위에서 일치하는 트래픽이 없습니다."
                    : request.query
                      ? "일치하는 트래픽이 없습니다."
                      : "저장된 트래픽이 없습니다."}
                </p>
              )}
              <footer className="flex flex-wrap items-center justify-between gap-2 text-muted-foreground">
                <span>
                  스냅샷 #{page.snapshot} ·{" "}
                  {limited ? `현재 페이지 ${page.entries.length}건` : `전체 ${page.matched}건`}
                </span>
                {(request.offset > 0 || page.hasMore === true) && (
                  <div className="flex gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={request.offset === 0}
                      onClick={() => openPage(Math.max(0, request.offset - TRAFFIC_LIMIT))}
                    >
                      이전 페이지
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={page.hasMore !== true}
                      onClick={() => openPage(request.offset + TRAFFIC_LIMIT)}
                    >
                      다음 페이지
                    </Button>
                  </div>
                )}
              </footer>
            </>
          )}
        </CardContent>
      </Card>
      {selected && (
        <TrafficDetails
          key={selected.seq}
          selected={selected}
          close={() => {
            setSelected(null);
            opener.current?.focus();
          }}
        />
      )}
    </div>
  );
}

export function ArchiveTrafficTab({ runId }: { runId: string }) {
  return <RunTraffic key={runId} runId={runId} />;
}
