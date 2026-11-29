"use client";

import Link from "next/link";

import { ArrowLeftIcon } from "lucide-react";
import { useFormatter, useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { useLocalTrackingSnapshot } from "@/hooks/use-local-tracking";
import { currentTrackingStatus, type TrackingStatus } from "@/lib/local-tracking";

function TrackingStatusBadge({ status }: { status: TrackingStatus }) {
  const t = useTranslations("localTracking");
  return <Badge variant={status === "in_progress" ? "default" : "secondary"}>{t(`status.${status}`)}</Badge>;
}

export function LocalTaskDetail({ id }: { id: string }) {
  const t = useTranslations("localTracking");
  const detail = useTranslations("taskDetail");
  const format = useFormatter();
  const { state, records } = useLocalTrackingSnapshot();
  const task = records.tasks.find((item) => item.id === id);
  const current = task && currentTrackingStatus(task);

  return (
    <div className="flex flex-1 flex-col gap-4">
      <header className="sticky top-0 z-10 flex flex-wrap items-center gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <SidebarTrigger className="-ml-1" />
        <Button asChild variant="ghost" size="icon" className="size-7" aria-label={detail("header.backToList")}>
          <Link href="/function/tasks/">
            <ArrowLeftIcon />
          </Link>
        </Button>
        <h1 className="min-w-0 flex-1 break-words font-semibold text-sm">{task?.name ?? t("local")}</h1>
        <Badge variant="outline">{t("local")}</Badge>
        {current && <TrackingStatusBadge status={current.status} />}
      </header>
      <div className="grid gap-4 px-4 lg:px-6">
        {state === "loading" && <p role="status">{t("loading")}</p>}
        {state === "unavailable" && <p role="alert">{t("storageAccessError")}</p>}
        {state === "invalid" && <p role="alert">{t("storageFormatError")}</p>}
        {state === "ready" && !task && <p role="status">{t("missingRecord")}</p>}
        {task && current && (
          <>
            <Card>
              <CardHeader>
                <CardTitle>{t("goal")}</CardTitle>
              </CardHeader>
              <CardContent className="grid gap-4">
                <p className="whitespace-pre-wrap break-words text-sm">{task.goal}</p>
                {task.description && (
                  <div>
                    <h2 className="font-medium text-sm">{t("description")}</h2>
                    <p className="whitespace-pre-wrap break-words text-muted-foreground text-sm">{task.description}</p>
                  </div>
                )}
                <div>
                  <h2 className="font-medium text-sm">{t("profile")}</h2>
                  <p className="break-words text-muted-foreground text-sm">
                    {task.profile ? `${task.profile.name} · ${task.profile.model}` : t("noProfile")}
                  </p>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>{t("history")}</CardTitle>
              </CardHeader>
              <CardContent>
                <ol className="grid gap-2">
                  {[...task.history].reverse().map((entry, index) => (
                    <li
                      // biome-ignore lint/suspicious/noArrayIndexKey: history is append-only, so its original position is stable.
                      key={`${task.history.length - index}-${entry.at}`}
                      className="flex flex-wrap items-center gap-3 text-sm"
                    >
                      <TrackingStatusBadge status={entry.status} />
                      <time className="text-muted-foreground" dateTime={entry.at}>
                        {format.dateTime(new Date(entry.at), { dateStyle: "medium", timeStyle: "medium" })}
                      </time>
                    </li>
                  ))}
                </ol>
              </CardContent>
            </Card>
          </>
        )}
      </div>
    </div>
  );
}
