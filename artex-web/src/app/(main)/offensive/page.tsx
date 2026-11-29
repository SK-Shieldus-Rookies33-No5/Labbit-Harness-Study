import { getLocale, getTranslations } from "next-intl/server";

import { HarnessArchiveLink } from "@/components/harness-archive-link";

import { overviewCopy, overviewDescriptions } from "./_overview/copy";
import { RunList } from "./_overview/run-list";

const destinations = [
  { id: "dashboard", href: "/dashboard/" },
  { id: "tasks", href: "/function/tasks/" },
  { id: "assets", href: "/function/assets/" },
  { id: "findings", href: "/function/findings/" },
  { id: "traffic", href: "/function/traffic/" },
] as const;

export default async function OffensivePage() {
  const locale = await getLocale();
  const tAegis = await getTranslations("Aegis.nav");
  const tItem = await getTranslations("nav.item");
  const language = locale === "zh" ? "zh" : "ko";
  const descriptions = overviewDescriptions[language];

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
      <nav aria-labelledby="overview-menu">
        <h2 id="overview-menu" className="mb-2 font-semibold">
          {overviewCopy[language].nav}
        </h2>
        <ul className="grid gap-3 sm:grid-cols-2">
          {destinations.map(({ id, href }) => (
            <li key={id}>
              <a
                href={href}
                aria-labelledby={`overview-${id}-title`}
                aria-describedby={`overview-${id}-description`}
                className="block h-full space-y-1 rounded-lg border bg-card p-4 text-card-foreground hover:bg-accent focus-visible:outline-2 focus-visible:outline-ring focus-visible:outline-offset-2"
              >
                <span id={`overview-${id}-title`} className="block font-medium underline underline-offset-4">
                  {id === "dashboard" ? tAegis(id) : tItem(id)}
                </span>
                <span id={`overview-${id}-description`} className="block text-muted-foreground text-sm">
                  {descriptions[id]}
                </span>
              </a>
            </li>
          ))}
        </ul>
      </nav>
    </div>
  );
}
