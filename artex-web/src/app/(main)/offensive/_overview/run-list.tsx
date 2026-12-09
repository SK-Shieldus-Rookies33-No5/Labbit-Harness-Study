"use client";

import { useEffect, useRef, useState } from "react";

import { RefreshCwIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { type OverviewRun, overviewJobs, overviewRuns, readOverview } from "@/lib/diagnostic-overview";

import { overviewCopy } from "./copy";

type Locale = keyof typeof overviewCopy;
type Jobs = ReturnType<typeof overviewJobs>;

const badgeColors = {
  queued: "bg-muted text-muted-foreground",
  running: "bg-primary text-primary-foreground",
  pause_requested: "border border-amber-500",
  paused: "border border-amber-500 bg-amber-500/10",
  cancel_requested: "border border-amber-600",
  completed: "bg-secondary text-secondary-foreground",
  cancelled: "bg-muted text-muted-foreground",
  failed: "border border-destructive",
  interrupted: "border border-amber-600 bg-muted text-muted-foreground",
};

function RunGroup({
  rows,
  jobs,
  recent,
  partial,
  locale,
}: {
  rows: OverviewRun[];
  jobs?: Jobs;
  recent?: boolean;
  partial: boolean;
  locale: Locale;
}) {
  const copy = overviewCopy[locale];
  const formatter = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" });
  const heading = recent ? "overview-recent" : "overview-active";
  const emptyLabel = recent ? copy.noneRecent : copy.noneActive;
  return (
    <section aria-labelledby={heading} className="rounded-lg border bg-card px-4 py-3">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id={heading} className="font-semibold text-lg">
          {recent ? copy.recent : copy.active}
        </h2>
        {recent && <span className="text-muted-foreground text-sm">{copy.recentHint}</span>}
      </div>
      {rows.length === 0 ? (
        <p className="mt-2 text-muted-foreground text-sm">{partial ? copy.unverified : emptyLabel}</p>
      ) : (
        <ul className="mt-2 divide-y border-t">
          {rows.map((row) => {
            const name = jobs?.names.get(row.job);
            return (
              <li key={row.id} className="flex flex-wrap items-center justify-between gap-3 py-3 text-sm">
                <div className="min-w-0 space-y-1">
                  <a
                    href={`/function/tasks/detail/?run_id=${encodeURIComponent(row.id)}`}
                    className="break-all font-medium underline underline-offset-4 focus-visible:outline-ring"
                  >
                    {row.id}
                  </a>
                  <p className="break-all text-muted-foreground">
                    {copy.job} · {name && name !== row.job && `${name} · `}
                    {row.job}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-full px-2 py-1 font-medium text-xs ${badgeColors[row.status]}`}>
                    {copy.status[row.status]}
                  </span>
                  <span className="text-muted-foreground">
                    {recent ? copy.end : copy.start} ·{" "}
                    {row.time === null ? (
                      copy.unknown
                    ) : (
                      <time dateTime={new Date(row.time).toISOString()}>{formatter.format(row.time)}</time>
                    )}
                  </span>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

export function RunList({ locale }: { locale: Locale }) {
  const copy = overviewCopy[locale];
  const [runs, setRuns] = useState<ReturnType<typeof overviewRuns>>();
  const [jobs, setJobs] = useState<Jobs>();
  const [busy, setBusy] = useState(true);
  const refresh = useRef<(() => void) | null>(null);

  useEffect(() => {
    let current: AbortController | null = null;
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      if (current) return;
      clearTimeout(timer);
      const controller = new AbortController();
      current = controller;
      setBusy(true);
      const { signal } = controller;
      timer = setTimeout(() => controller.abort(), 15000);
      await Promise.all([
        readOverview("runs", signal).then((value) => {
          if (current === controller) setRuns(overviewRuns(value));
        }),
        readOverview("jobs", signal).then((value) => {
          if (current === controller) setJobs(overviewJobs(value));
        }),
      ]);
      if (current === controller) {
        clearTimeout(timer);
        current = null;
        setBusy(false);
        timer = setTimeout(load, 5000);
      }
    }
    refresh.current = load;
    void load();
    return () => {
      refresh.current = null;
      current?.abort();
      current = null;
      clearTimeout(timer);
    };
  }, []);

  const empty = runs && !runs.partial && !runs.active.length && !runs.recent.length;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-muted-foreground text-sm">{copy.scope}</p>
        <Button size="sm" variant="outline" aria-busy={busy} onClick={() => refresh.current?.()}>
          <RefreshCwIcon aria-hidden="true" />
          {busy ? copy.refreshing : copy.refresh}
        </Button>
      </div>
      <div role="status" className="space-y-1 text-sm">
        {runs === undefined && <p>{copy.loading}</p>}
        {runs === null && <p>{copy.unavailable}</p>}
        {runs?.partial && <p>{copy.partial}</p>}
        {empty && <p>{copy.empty}</p>}
        {runs && (runs.active.length > 0 || runs.recent.length > 0) && jobs?.partial && <p>{copy.jobsError}</p>}
      </div>
      {runs && !empty && (
        <>
          <RunGroup rows={runs.active} jobs={jobs} partial={runs.partial} locale={locale} />
          <RunGroup rows={runs.recent} jobs={jobs} partial={runs.partial} locale={locale} recent />
        </>
      )}
    </div>
  );
}
