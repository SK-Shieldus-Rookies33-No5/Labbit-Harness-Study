import { getLocale, getTranslations } from "next-intl/server";

import { overviewDescriptions } from "./_overview/copy";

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
  const descriptions = overviewDescriptions[locale === "zh" ? "zh" : "ko"];

  return (
    <div className="mx-auto w-full max-w-5xl space-y-5">
      <h1 id="offensive-overview-title" className="font-semibold text-2xl tracking-tight">
        {tAegis("offensive-overview")}
      </h1>
      <nav aria-labelledby="offensive-overview-title">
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
