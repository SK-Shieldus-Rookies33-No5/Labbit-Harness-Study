
import { HarnessArchiveLink } from "@/components/harness-archive-link";
import { Button } from "@/components/ui/button";

const copy = {
  ko: {
    summaryTitle: "발견 요약 미제공",
    detailTitle: "이전 발견 항목의 보고서 연결 미제공",
    detailDescription: "이전 발견 항목을 개별 게시 보고서에 대응시킬 수 없습니다.",
    serverDescription: "현재 서버의 게시 보고서는 작업에서 등록된 실행을 선택해 확인할 수 있습니다.",
    tasks: "작업 목록 열기",
    archiveDescription: "마운트된 게시 보고서는 하네스 실행 기록에서 확인할 수 있습니다.",
    back: "취약점 목록으로 돌아가기",
  },
} as const;

export async function FindingsPublication({ legacyDetail = false }: { legacyDetail?: boolean }) {
  const messages = copy.ko;

  return (
    <div className="mx-auto w-full max-w-3xl space-y-5">
      <div className="space-y-2">
        <h1 className="font-semibold text-2xl tracking-tight">
          {legacyDetail ? messages.detailTitle : messages.summaryTitle}
        </h1>
        {legacyDetail && <p className="text-muted-foreground text-sm">{messages.detailDescription}</p>}
      </div>
      {legacyDetail && (
        <Button asChild size="sm" variant="outline">
          <a href="/function/findings/">{messages.back}</a>
        </Button>
      )}
      <div className="space-y-4 rounded-lg border bg-card p-4 text-card-foreground">
        <div className="space-y-2">
          <p className="text-muted-foreground text-sm">{messages.serverDescription}</p>
          <Button asChild size="sm" variant="outline">
            <a href="/function/tasks/">{messages.tasks}</a>
          </Button>
        </div>
        <div className="space-y-2">
          <p className="text-muted-foreground text-sm">{messages.archiveDescription}</p>
          <HarnessArchiveLink />
        </div>
      </div>
    </div>
  );
}
