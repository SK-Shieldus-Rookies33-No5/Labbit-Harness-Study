"use client";

import { useEffect, useState } from "react";

import { Button } from "@/components/ui/button";
import { harnessJobIdFromFile } from "@/lib/file-task-import";

type Task = { file: string; error: true } | {
  file: string; name: string; objective: string; target: string;
  provider: { file: string; model: string } | null;
  planner_provider?: { file: string; model: string } | null;
  worker_provider?: { file: string; model: string } | null;
  worker_profile_providers?: Record<string, { file: string; model: string } | null>;
};

function providerLabels(task: Extract<Task, { name: string }>) {
  const { planner_provider: p, worker_provider: w } = task;
  if (p && w && p.file !== w.file) {
    return { model: `플래너 ${p.model} / 워커 ${w.model}`, file: `플래너 ${p.file} / 워커 ${w.file}` };
  }
  return { model: task.provider?.model ?? "제공자 미확인", file: task.provider?.file ?? "연결된 providers 파일 없음" };
}

function profileProviderEntries(task: Extract<Task, { name: string }>) {
  return Object.entries(task.worker_profile_providers ?? {});
}

export function FileTasks({ onImport }: { onImport: (jobId: string) => void }) {
  const [tasks, setTasks] = useState<Task[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [importing, setImporting] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    setFailed(false);
    setTasks(null);
    async function load() {
      const response = await fetch("/api/task-catalog", { signal: controller.signal, cache: "no-store" });
      if (!response.ok) throw new Error("Catalog unavailable");
      const rows: Task[] = await response.json();
      if (!controller.signal.aborted) setTasks(rows);
    }
    load().catch(() => { if (!controller.signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [refresh]);

  async function importTask(file: string) {
    const jobId = harnessJobIdFromFile(file);
    if (!jobId || importing) return;
    setImporting(file);
    setImportError(null);
    try {
      const response = await fetch(`/api/harness/jobs/${encodeURIComponent(jobId)}`, {
        credentials: "omit",
        cache: "no-store",
      });
      if (!response.ok) throw new Error("invalid job");
      const job = await response.json();
      if (job?.job_id !== jobId || job?.schema_version !== "experiment-1") throw new Error("invalid job");
      onImport(jobId);
    } catch {
      setImportError(`${file}: 하네스 작업으로 불러올 수 없습니다. 작업 설정이나 서버 연결을 확인하세요.`);
    } finally {
      setImporting(null);
    }
  }

  return (
    <section className="mx-4 grid gap-3 lg:mx-6">
      <div className="flex items-center justify-between">
        <h2 className="font-semibold">파일에서 읽은 작업</h2>
        <Button variant="outline" onClick={() => setRefresh(refresh + 1)}>새로고침</Button>
      </div>
      <p className="text-sm text-muted-foreground">작업을 펼쳐 대상과 모델을 확인하세요. 조회만으로 실행되지는 않습니다.</p>
      {failed ? <p role="alert">파일 목록을 읽지 못했습니다. 로컬 Artex 서버 연결을 확인하세요.</p>
        : tasks === null ? <p role="status">불러오는 중…</p>
        : tasks.length === 0 ? <p>experiments 폴더에 작업 파일이 없습니다.</p> : null}
      {importError && <p role="alert" className="text-destructive text-sm">{importError}</p>}
      {tasks?.map((task) => "error" in task
        ? <p key={task.file}>{task.file} · 실험 설정을 읽을 수 없습니다.</p>
        : <details key={task.file} className="rounded-md border p-3">
            <summary className="cursor-pointer">{task.name} · {providerLabels(task).model}
              {profileProviderEntries(task).length > 0 && ` (+프로필 ${profileProviderEntries(task).length}개)`}
            </summary>
            <dl className="mt-3 grid gap-1 text-sm">
              <dt>작업 파일</dt><dd>{task.file}</dd>
              <dt>목표</dt><dd>{task.objective}</dd>
              <dt>대상 서버</dt><dd>{task.target}</dd>
              <dt>모델 제공자 파일</dt><dd>{providerLabels(task).file}</dd>
              {profileProviderEntries(task).length > 0 && <>
                <dt>프로필별 제공자</dt>
                <dd>{profileProviderEntries(task).map(([id, p]) =>
                  <div key={id}>{id}: {p ? `${p.model} (${p.file})` : "제공자 미확인"}</div>)}</dd>
              </>}
            </dl>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="mt-3"
              disabled={!harnessJobIdFromFile(task.file) || Boolean(importing)}
              onClick={() => void importTask(task.file)}
            >
              {importing === task.file ? "확인 중…" : "하네스 작업으로 불러오기"}
            </Button>
          </details>)}
    </section>
  );
}
