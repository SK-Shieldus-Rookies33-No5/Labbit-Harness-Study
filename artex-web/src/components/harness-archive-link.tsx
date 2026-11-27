import { ArrowUpRightIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { MOCK } from "@/lib/mock/enabled";

export function HarnessArchiveLink() {
  const t = useTranslations("harnessArchive");

  return (
    <div className="flex flex-wrap items-center gap-2">
      {MOCK && <Badge variant="secondary">{t("demoBadge")}</Badge>}
      <Button asChild size="sm" variant="outline">
        <a href="/harness-viewer/">
          {t("open")}
          <ArrowUpRightIcon aria-hidden="true" />
        </a>
      </Button>
    </div>
  );
}
