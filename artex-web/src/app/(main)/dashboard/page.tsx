"use client";

import { ActivityIcon, ArrowRightIcon, ArrowUpRightIcon, FileTextIcon, KeyRoundIcon, PlayIcon, RefreshCwIcon, ScanSearchIcon, ShieldCheckIcon } from "lucide-react";
import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";

import { HarnessArchiveLink } from "@/components/harness-archive-link";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { type DashboardResult, type DashboardSource, readDashboardSource } from "@/lib/dashboard-read-model";

const sources = ["files", "jobs", "providers", "runs"] as const;

const runStatusLabel = {
  queued: "대기 중",
  running: "실행 중",
  pause_requested: "일시정지 요청됨",
  paused: "일시정지",
  cancel_requested: "취소 요청됨",
  completed: "실행 종료",
  cancelled: "취소됨",
  failed: "실행 실패",
  interrupted: "중단됨",
  unclassified: "미분류",
  read_error: "조회 오류",
};

function Count({ label, count, suffix = "" }: { label: string; count: number; suffix?: string }) {
  return count > 0 ? (
    <li className="flex items-baseline justify-between gap-3 text-muted-foreground">
      <span>{label}</span>
      <span className="font-medium tabular-nums text-foreground">{count}{suffix}</span>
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

  const headline =
    summary.source === "files" ? { value: summary.regular, label: "일반 파일" } :
    summary.source === "jobs" ? { value: summary.regular, label: "일반 작업" } :
    summary.source === "providers" ? { value: summary.configured, label: "유효한 구성" } :
    { value: summary.runs.length, label: "기록된 실행" };

  return (
    <div className="space-y-4">
      <div className="flex items-end gap-2">
        <strong className="text-3xl leading-none font-semibold tracking-tight tabular-nums">{headline.value}</strong>
        <span className="pb-0.5 text-xs text-muted-foreground">{headline.label}</span>
      </div>
      <p className="text-xs text-muted-foreground">{state === "partial" ? "일부 조회" : "조회 완료"}</p>
      <ul className="space-y-2 border-t border-border/70 pt-3 text-xs">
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
        <ul aria-label="실행 상세" className="max-h-72 divide-y divide-border/60 overflow-y-auto border-t border-border/70 pr-1">
          {summary.runs.map(({ id, status }) => (
            <li key={id} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2.5 text-xs">
              <a
                className="min-w-0 break-all font-medium hover:text-primary hover:underline hover:underline-offset-4"
                href={`/function/tasks/detail/?run_id=${encodeURIComponent(id)}`}
              >
                {id}
              </a>
              <span className="shrink-0 rounded-full bg-muted px-2 py-0.5 text-muted-foreground">{runStatusLabel[status]}</span>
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
  const Icon = {
    files: FileTextIcon,
    jobs: ScanSearchIcon,
    providers: KeyRoundIcon,
    runs: ActivityIcon,
  }[source];

  return (
    <Card className={`gap-0 rounded-2xl bg-card py-0 shadow-[0_16px_40px_-32px_rgba(25,48,120,0.35)] ring-border/70 transition-shadow hover:shadow-[0_20px_48px_-30px_rgba(25,48,120,0.3)] ${className ?? ""}`} role="region" aria-labelledby={`dashboard-${source}`}>
      <CardHeader className="flex flex-row items-start gap-3 px-5 pt-5 pb-4">
        <span className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-primary/10 text-primary">
          <Icon aria-hidden="true" className="size-5" />
        </span>
        <div className="min-w-0 space-y-1">
          <CardTitle className="font-semibold">
            <h2 id={`dashboard-${source}`}>{title}</h2>
          </CardTitle>
          {description && <CardDescription className="text-xs leading-relaxed">{description}</CardDescription>}
        </div>
      </CardHeader>
      <CardContent aria-live="polite" className="grow px-5 pb-5 text-sm">
        <SourceResult source={source} result={result} />
      </CardContent>
      {footer && <CardFooter className="border-border/60 bg-transparent px-5 py-3.5">{footer}</CardFooter>}
    </Card>
  );
}

function ListLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} className="inline-flex items-center gap-1.5 text-xs font-semibold text-primary hover:underline hover:underline-offset-4">
      {children}<ArrowUpRightIcon aria-hidden="true" className="size-3.5" />
    </a>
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
    <div className="mx-auto flex w-full max-w-7xl flex-col gap-7 py-2 md:py-4">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div className="space-y-1.5">
          <p className="text-[11px] font-semibold tracking-[0.18em] text-primary uppercase">Labbit workspace</p>
          <h1 className="text-3xl font-semibold tracking-tight">대시보드</h1>
          <p className="text-sm text-muted-foreground">점검 작업과 실행 상태를 한곳에서 확인하세요.</p>
        </div>
        <Button variant="outline" size="sm" className="rounded-full bg-card px-4" onClick={refresh}>
          <RefreshCwIcon aria-hidden="true" className={loading ? "motion-safe:animate-spin" : undefined} />
          새로고침
        </Button>
      </header>
      <section className="relative overflow-hidden rounded-[28px] bg-[linear-gradient(115deg,#182a7a_0%,#2848b4_65%,#1b72ad_125%)] px-6 py-7 text-white shadow-[0_24px_50px_-28px_rgba(31,60,154,0.6)] md:px-9 md:py-8" aria-labelledby="dashboard-start">
        <div aria-hidden="true" className="pointer-events-none absolute -top-24 right-8 size-64 rounded-full bg-cyan-300/20 blur-3xl" />
        <div aria-hidden="true" className="pointer-events-none absolute -bottom-36 right-64 size-72 rounded-full bg-blue-300/15 blur-3xl" />
        <div className="relative grid gap-7 lg:grid-cols-[minmax(0,1fr)_250px] lg:items-center">
          <div className="max-w-xl">
            <p className="mb-3 inline-flex items-center gap-2 rounded-full border border-white/20 bg-white/10 px-3 py-1 text-[11px] font-medium tracking-wide text-blue-50">
              <ShieldCheckIcon aria-hidden="true" className="size-3.5" /> 취약점 점검
            </p>
            <h2 id="dashboard-start" className="text-2xl leading-tight font-semibold tracking-tight md:text-3xl">새 점검을 시작해보세요</h2>
            <p className="mt-2 max-w-lg text-sm leading-relaxed text-blue-100">대상 URL과 점검 유형을 선택하고, 필요한 설정만 입력하면 됩니다.</p>
            <Button asChild className="mt-5 rounded-full bg-white px-5 font-semibold text-blue-900 shadow-lg shadow-blue-950/15 hover:bg-blue-50 hover:text-blue-900">
              <a href="/function/tasks/?create=1"><PlayIcon aria-hidden="true" className="size-4 fill-current" />새 점검 시작<ArrowRightIcon aria-hidden="true" className="size-4" /></a>
            </Button>
          </div>
          <div className="hidden rounded-2xl border border-white/15 bg-white/10 p-5 backdrop-blur-sm lg:block">
            <p className="mb-4 text-xs font-semibold tracking-wide text-blue-100">점검 흐름</p>
            <ol className="space-y-3 text-sm">
              <li className="flex items-center gap-3"><span className="font-mono text-xs text-cyan-200">01</span> 대상 URL 입력</li>
              <li className="flex items-center gap-3"><span className="font-mono text-xs text-cyan-200">02</span> 점검 유형 선택</li>
              <li className="flex items-center gap-3"><span className="font-mono text-xs text-cyan-200">03</span> 실행 및 결과 확인</li>
            </ol>
          </div>
        </div>
      </section>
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
        <Card className="gap-0 rounded-2xl bg-card py-0 shadow-[0_16px_40px_-32px_rgba(25,48,120,0.35)] ring-border/70" role="region" aria-labelledby="dashboard-archive">
          <CardHeader className="flex flex-row items-start gap-3 px-5 pt-5 pb-4">
            <span className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-primary/10 text-primary"><FileTextIcon aria-hidden="true" className="size-5" /></span>
            <div className="space-y-1">
              <CardTitle className="font-semibold"><h2 id="dashboard-archive">게시 보관본</h2></CardTitle>
              <CardDescription className="text-xs leading-relaxed">별도로 마운트된 게시 보관본을 엽니다.</CardDescription>
            </div>
          </CardHeader>
          <CardFooter className="mt-auto border-border/60 bg-transparent px-5 py-3.5">
            <HarnessArchiveLink />
          </CardFooter>
        </Card>
      </div>
    </div>
  );
}
