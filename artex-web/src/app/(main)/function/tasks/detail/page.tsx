"use client";

import { Suspense } from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { SidebarTrigger } from "@/components/ui/sidebar";

import { HarnessRunDetail } from "../_components/harness-jobs";
import { LocalTaskDetail } from "../_components/local-tasks";

function MissingTaskDetail() {
  const t = useTranslations("localTracking");
  const detail = useTranslations("taskDetail");
  return (
    <div className="flex flex-1 flex-col gap-4">
      <header className="flex items-center gap-2 border-b px-4 py-2.5 lg:px-6">
        <SidebarTrigger className="-ml-1" />
        <Button asChild variant="ghost" size="sm">
          <Link href="/function/tasks/">{detail("header.backToList")}</Link>
        </Button>
      </header>
      <p className="px-4 text-muted-foreground lg:px-6" role="status">
        {t("missingTask")}
      </p>
    </div>
  );
}

function TaskDetailInner() {
  const params = useSearchParams();
  const runId = params.get("run_id");
  const id = params.get("id");

  if (runId) return <HarnessRunDetail key={runId} runId={runId} />;
  if (id?.startsWith("local-")) return <LocalTaskDetail id={id} />;
  return <MissingTaskDetail />;
}

export default function TaskDetailPage() {
  return (
    <Suspense fallback={null}>
      <TaskDetailInner />
    </Suspense>
  );
}
