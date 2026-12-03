"use client";

import { PlayIcon, RefreshCwIcon } from "lucide-react";
import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";

import { HarnessArchiveLink } from "@/components/harness-archive-link";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { type DashboardResult, type DashboardSource, readDashboardSource } from "@/lib/dashboard-read-model";

const sources = ["files", "jobs", "providers", "runs"] as const;

const runStatusLabel = {
  queued: "대기 중",
  running: "실행 중",
  cancel_requested: "취소 요청됨",
  completed: "실행 종료",
  cancelled: "취소됨",
  failed: "실행 실패",
  unclassified: "미분류",
  read_error: "조회 오류",
};

function Count({ label, count, suffix = "" }: { label: string; count: number; suffix?: string }) {
  return count > 0 ? (
    <li className="tabular-nums">
      {label} {count}
      {suffix}
    </li>
  ) : null;
}

function SourceResult({ source, result }: { source: DashboardSource; result?: DashboardResult }) {
  if (!result) return <p>불러오는 중…</p>;
  if (result.state === "unavailable") {
    if (source === "files") return <p>파일 목록 조회 불가</p>;
    if (result.reason === "authentication") return <p>이 화면에서 소유자 범위를 확인할 수 없음(인증 필요)</p>;
    if (result.reason === "connection") return <p>작업 서버 연결 불가</p>;
    return <p>조회 불가</p>;
  }

  const { summary, state, rowErrors, totalMismatch } = result;
  if (state === "empty") {
    const emptyLabel = {
      files: "일반 파일 0건",
      jobs: "일반 작업 0건",
      providers: "유효한 구성 0건",
      runs: "활성 0건",
    };
    return <p>빈 목록 · {emptyLabel[summary.source]}</p>;
  }

  return (
    <div className="space-y-2">
      <p className="text-muted-foreground">{state === "partial" ? "일부 조회" : "조회 완료"}</p>
      <ul className="space-y-1">
        {summary.source === "files" && (
          <>
            <Count label="일반 파일" count={summary.regular} suffix="건" />
            <Count label="예시 설정" count={summary.examples} />
            <Count label="일반 파일 중 제공자 미확인" count={summary.unknownProvider} suffix="건" />
          </>
        )}
        {summary.source === "jobs" && (
          <>
            <Count label="일반 작업" count={summary.regular} suffix="건" />
            <Count label="예시 설정" count={summary.examples} />
          </>
        )}
        {summary.source === "providers" && <Count label="유효한 구성" count={summary.configured} suffix="건" />}
        {summary.source === "runs" && (
          <>
            <Count label={state === "partial" ? "확인된 활성" : "활성"} count={summary.active} suffix="건" />
            <Count label="종료" count={summary.terminal} suffix="건" />
            <Count label="미분류" count={summary.unclassified} suffix="건" />
            <Count label="조회 오류" count={summary.readErrors} suffix="건" />
          </>
        )}
        <Count
          label={summary.source === "files" ? "파일 오류" : "응답 행 중 형식 오류"}
          count={rowErrors}
          suffix="건"
        />
        {totalMismatch && <li>응답의 전체 건수가 목록의 행 수와 일치하지 않습니다.</li>}
      </ul>
      {summary.source === "runs" && summary.runs.length > 0 && (
        <ul aria-label="실행 상세" className="divide-y border-t">
          {summary.runs.map(({ id, status }) => (
            <li key={id} className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 py-2">
              <a
                className="break-all underline underline-offset-4"
                href={`/function/tasks/detail/?run_id=${encodeURIComponent(id)}`}
              >
                {id}
              </a>
              <span className="text-muted-foreground">{runStatusLabel[status]}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function SourceCard({
  title,
  description,
  source,
  result,
  footer,
  className,
}: {
  title: string;
  description?: string;
  source: DashboardSource;
  result?: DashboardResult;
  footer?: ReactNode;
  className?: string;
}) {
  return (
    <Card className={className} role="region" aria-labelledby={`dashboard-${source}`}>
      <CardHeader>
        <CardTitle>
          <h2 id={`dashboard-${source}`}>{title}</h2>
        </CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
      </CardHeader>
      <CardContent aria-live="polite" className="grow text-sm">
        <SourceResult source={source} result={result} />
      </CardContent>
      {footer && <CardFooter>{footer}</CardFooter>}
    </Card>
  );
}

function ListLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <Button asChild variant="outline" size="sm">
      <a href={href}>{children}</a>
    </Button>
  );
}

export default function DashboardPage() {
  const [results, setResults] = useState<Partial<Record<DashboardSource, DashboardResult>>>({});
  const request = useRef<AbortController | null>(null);
  const loading = sources.some((source) => results[source] === undefined);

  const refresh = useCallback(() => {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setResults({});

    for (const source of sources) {
      void readDashboardSource(source, controller.signal).then((result) => {
        if (controller.signal.aborted) return;
        setResults((current) => ({ ...current, [source]: result }));
      });
    }
  }, []);

  useEffect(() => {
    refresh();
    return () => request.current?.abort();
  }, [refresh]);

  return (
    <div className="mx-auto flex w-full max-w-7xl flex-col gap-6 p-4 md:p-6">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="font-semibold text-2xl tracking-tight">대시보드</h1>
        <Button variant="outline" size="sm" onClick={refresh}>
          <RefreshCwIcon aria-hidden="true" className={loading ? "motion-safe:animate-spin" : undefined} />
          새로고침
        </Button>
      </header>
      <Card className="border-primary/30 bg-primary/5">
        <CardContent className="flex flex-wrap items-center justify-between gap-4">
          <div className="grid gap-1">
            <h2 className="font-semibold text-lg">새 취약점 점검</h2>
            <p className="text-muted-foreground text-sm">대상 URL과 점검할 유형을 고른 후 실행할 수 있습니다.</p>
          </div>
          <Button asChild>
            <a href="/function/tasks/?create=1"><PlayIcon />새 점검 시작</a>
          </Button>
        </CardContent>
      </Card>
      <div className="grid items-start gap-4 lg:grid-cols-3">
        <SourceCard
          title="파일 작업"
          source="files"
          result={results.files}
          className="h-full"
          footer={<ListLink href="/function/tasks/?tab=files">파일 작업 목록</ListLink>}
        />
        <SourceCard
          title="현재 서버 작업"
          description="서버가 공개 목록에 포함한 작업을 집계합니다."
          source="jobs"
          result={results.jobs}
          className="h-full"
          footer={<ListLink href="/function/tasks/">작업 목록</ListLink>}
        />
        <SourceCard
          title="현재 서버 제공자"
          source="providers"
          result={results.providers}
          className="h-full"
          footer={<ListLink href="/system/llm/">제공자 목록</ListLink>}
        />
        <SourceCard
          title="현재 서버 실행"
          description="이 작업 서버에서 시작·등록된 현재 소유자의 실행만 표시합니다. CLI 직접 실행과 다른 소유자의 실행은 제외됩니다."
          source="runs"
          result={results.runs}
          className="lg:col-span-2"
        />
        <Card role="region" aria-labelledby="dashboard-archive">
          <CardHeader>
            <CardTitle>
              <h2 id="dashboard-archive">게시 보관본</h2>
            </CardTitle>
            <CardDescription>별도로 마운트된 게시 보관본을 엽니다.</CardDescription>
          </CardHeader>
          <CardFooter>
            <HarnessArchiveLink />
          </CardFooter>
        </Card>
      </div>
    </div>
  );
}
