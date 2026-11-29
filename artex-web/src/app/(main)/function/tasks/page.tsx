"use client";

import { Suspense } from "react";

import { useSearchParams } from "next/navigation";

import { useTranslations } from "next-intl";

import { HarnessArchiveLink } from "@/components/harness-archive-link";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

import { FileTasks } from "./_components/file-tasks";
import { HarnessJobsPanel } from "./_components/harness-jobs";

function TasksTabs() {
  const t = useTranslations("localTracking");
  const params = useSearchParams();
  const tab = params.get("tab") === "files" ? "files" : "harness";

  return (
    <Tabs
      value={tab}
      onValueChange={(value) => {
        if (value !== tab) {
          window.history.pushState(null, "", value === "files" ? "/function/tasks/?tab=files" : "/function/tasks/");
        }
      }}
      className="gap-4"
    >
      <div className="mx-4 flex flex-wrap items-center justify-between gap-2 lg:mx-6">
        <TabsList>
          <TabsTrigger value="harness">{t("harness")}</TabsTrigger>
          <TabsTrigger value="files">{t("files")}</TabsTrigger>
        </TabsList>
        <HarnessArchiveLink />
      </div>
      <TabsContent value="harness">
        <HarnessJobsPanel />
      </TabsContent>
      <TabsContent value="files">
        <FileTasks />
      </TabsContent>
    </Tabs>
  );
}

export default function TasksPage() {
  return (
    <Suspense fallback={null}>
      <TasksTabs />
    </Suspense>
  );
}
