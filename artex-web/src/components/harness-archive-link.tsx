import Link from "next/link";

import { ArrowUpRightIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { ARCHIVE_PAGE } from "@/lib/harness-read/run-routes.mjs";

export function HarnessArchiveLink() {
  const t = useTranslations("harnessArchive");

  return (
    <Button asChild size="sm" variant="outline">
      <Link href={ARCHIVE_PAGE}>
        {t("open")}
        <ArrowUpRightIcon aria-hidden="true" />
      </Link>
    </Button>
  );
}
