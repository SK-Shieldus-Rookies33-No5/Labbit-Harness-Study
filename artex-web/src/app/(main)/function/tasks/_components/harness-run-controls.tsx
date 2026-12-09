"use client";

import * as React from "react";

import { PauseIcon, PlayIcon, SquareIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  type HarnessRunSnapshot,
  isCliRun,
  isReadOnlyLiveRun,
  postRunControl,
  type RunControlAction,
  runControls,
} from "@/lib/harness-jobs";

/**
 * Run status label and lifecycle controls shared by the job list (`harness-jobs.tsx`) and the
 * run detail page (`harness-run-detail.tsx`). Neither of those imports the other's internals.
 */

export function statusLabel(status: string): string {
  switch (status) {
    case "queued":
      return "대기 중";
    case "running":
      return "진행 중";
    case "pause_requested":
      return "일시정지 요청됨";
    case "paused":
      return "일시정지";
    case "cancel_requested":
      return "취소 요청됨";
    case "completed":
      return "정상 종료";
    case "cancelled":
      return "취소됨";
    case "interrupted":
      return "중단됨";
    case "failed":
      return "실패";
    case "read_error":
      return "조회 오류";
    default:
      return status;
  }
}

const RUN_CONTROL_BUSY_KEY = {
  pause: "pausingRunId",
  resume: "resumingRunId",
  cancel: "stoppingRunId",
} as const;

interface RunControlBusy {
  pausingRunId: string | null;
  resumingRunId: string | null;
  stoppingRunId: string | null;
}

/** 일시정지/재개 and 중지 for one run; every control is disabled while any request is in flight. */
function RunControlButtons({
  run,
  busy,
  onAction,
}: {
  run: HarnessRunSnapshot | undefined;
  busy: RunControlBusy;
  onAction: (runId: string, action: RunControlAction) => void;
}) {
  const controls = runControls(run);
  const inFlight = [busy.pausingRunId, busy.resumingRunId, busy.stoppingRunId].some((id) => id !== null);
  const runId = run?.run_id ?? "";
  return (
    <div className="flex flex-wrap items-center gap-2">
      {controls.paused ? (
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={!controls.canResume || inFlight}
          onClick={() => {
            if (run) onAction(run.run_id, "resume");
          }}
        >
          <PlayIcon />
          {busy.resumingRunId === runId ? "재개 요청 중…" : "재개"}
        </Button>
      ) : (
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={!controls.canPause || inFlight}
          onClick={() => {
            if (run) onAction(run.run_id, "pause");
          }}
        >
          <PauseIcon />
          {busy.pausingRunId === runId ? "일시정지 요청 중…" : "일시정지"}
        </Button>
      )}
      <Button
        type="button"
        size="sm"
        variant="destructive"
        disabled={!controls.canStop || inFlight}
        onClick={() => {
          if (run) onAction(run.run_id, "cancel");
        }}
      >
        <SquareIcon />
        {busy.stoppingRunId === runId ? "중지 요청 중…" : "중지"}
      </Button>
    </div>
  );
}

/**
 * The control cell of one run: lifecycle buttons for a managed live run, a muted 읽기 전용 note
 * for a live run this server does not manage (CLI or unknown source), nothing otherwise.
 */
export function RunControlSlot(props: React.ComponentProps<typeof RunControlButtons>) {
  if (runControls(props.run).available) return <RunControlButtons {...props} />;
  if (isReadOnlyLiveRun(props.run)) return <span className="text-muted-foreground text-xs">읽기 전용</span>;
  return null;
}

/** Marks a run started from the CLI; the UI only reads such runs. */
export function RunSourceBadge({ run }: { run: Pick<HarnessRunSnapshot, "source"> | null | undefined }) {
  if (!isCliRun(run)) return null;
  return (
    <Badge variant="outline" title="CLI에서 실행됨 · 읽기 전용">
      CLI
    </Badge>
  );
}

/**
 * In-flight state and handler for run controls; errors (with the server's reason) land in the
 * caller's alert banner. `onSnapshot` receives the snapshot the control answered with, so the
 * new status shows at once; `onSettled` then refreshes from the server either way.
 */
export function useRunControl(
  onSettled: () => Promise<void> | void,
  onSnapshot?: (run: HarnessRunSnapshot) => void,
) {
  const [busy, setBusy] = React.useState<RunControlBusy>({
    pausingRunId: null,
    resumingRunId: null,
    stoppingRunId: null,
  });
  const [controlError, setControlError] = React.useState<string | null>(null);
  const inFlight = React.useRef(false);

  const runControl = React.useCallback(
    async (runId: string, action: RunControlAction) => {
      if (inFlight.current) return;
      inFlight.current = true;
      setBusy((prev) => ({ ...prev, [RUN_CONTROL_BUSY_KEY[action]]: runId }));
      setControlError(null);
      try {
        const result = await postRunControl(runId, action);
        if (!result.ok) setControlError(result.message);
        else if (result.run && onSnapshot) onSnapshot(result.run);
      } finally {
        try {
          await onSettled();
        } finally {
          setBusy({ pausingRunId: null, resumingRunId: null, stoppingRunId: null });
          inFlight.current = false;
        }
      }
    },
    [onSettled, onSnapshot],
  );
  return { busy, controlError, runControl };
}
