import { getTranslations } from "next-intl/server";

import { HarnessArchiveLink } from "@/components/harness-archive-link";

import { overviewCopy } from "./_overview/copy";
import { RunList } from "./_overview/run-list";

export default async function OffensivePage() {
  const tAegis = await getTranslations("Aegis.nav");
  const language = "ko" as const;

  return (
    <div className="mx-auto w-full max-w-5xl space-y-5">
      <h1 id="offensive-overview-title" className="font-semibold text-2xl tracking-tight">
        {tAegis("offensive-overview")}
      </h1>
      <RunList locale={language} />
      <div className="flex flex-wrap items-center gap-3 border-t pt-4 text-muted-foreground text-sm">
        {overviewCopy[language].archive}
        <HarnessArchiveLink />
      </div>
    </div>
  );
}
