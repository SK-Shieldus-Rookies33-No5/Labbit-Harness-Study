import { ArrowUpRightIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";

export function HarnessArchiveLink() {
  const t = useTranslations("harnessArchive");

  return (
    <Button asChild size="sm" variant="outline">
      <a href="/harness-viewer/">
        {t("open")}
        <ArrowUpRightIcon aria-hidden="true" />
      </a>
    </Button>
  );
}
