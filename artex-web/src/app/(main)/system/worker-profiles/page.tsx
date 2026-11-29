"use client";

import { useEffect, useState } from "react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

type Profile = {
  id: string;
  allowed_tools: string[] | null;
  private_tools: string[];
  skill_paths: string[];
};

function isStringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isProfile(value: unknown): value is Profile {
  if (!value || typeof value !== "object") return false;
  const row = value as Record<string, unknown>;
  return (
    typeof row.id === "string" &&
    (row.allowed_tools === null || isStringList(row.allowed_tools)) &&
    isStringList(row.private_tools) &&
    isStringList(row.skill_paths)
  );
}

export default function WorkerProfilesPage() {
  const title = useTranslations("nav.item")("worker-profiles");
  const t = useTranslations("Aegis.workerProfiles");
  const [result, setResult] = useState<Profile[] | "loading" | "unavailable">("loading");
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch("/api/harness/worker-profiles", {
          credentials: "omit",
          signal: controller.signal,
        });
        if (!response.ok) throw new Error("Profile list unavailable");
        const body = await response.json();
        if (!Array.isArray(body?.profiles) || !body.profiles.every(isProfile)) {
          throw new Error("Invalid profile list");
        }
        if (!controller.signal.aborted) setResult(body.profiles);
      } catch {
        if (!controller.signal.aborted) setResult("unavailable");
      }
    }
    void load();
    return () => controller.abort();
  }, [refresh]);

  return (
    <section aria-labelledby="worker-profiles-title" className="mx-auto w-full max-w-5xl space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h1 id="worker-profiles-title" className="font-semibold text-2xl">
          {title}
        </h1>
        <Button
          variant="outline"
          disabled={result === "loading"}
          onClick={() => {
            setResult("loading");
            setRefresh((previous) => previous + 1);
          }}
        >
          {t("refresh")}
        </Button>
      </header>
      <p className="text-muted-foreground text-sm">{t("description")}</p>
      {typeof result === "string" && <p role="status">{t(result)}</p>}
      {Array.isArray(result) &&
        (result.length === 0 ? (
          <p role="status">{t("empty")}</p>
        ) : (
          <ul className="grid gap-4 md:grid-cols-2">
            {result.map((profile) => (
              <li key={profile.id} className="min-w-0">
                <Card className="h-full">
                  <CardHeader>
                    <CardTitle className="wrap-anywhere">{profile.id}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <dl className="space-y-3 text-sm">
                      <div>
                        <dt className="font-medium">{t("tools")}</dt>
                        <dd className="wrap-anywhere">
                          {profile.allowed_tools === null
                            ? t("noProfileFilter")
                            : profile.allowed_tools.join(", ") || t("none")}
                        </dd>
                      </div>
                      <div>
                        <dt className="font-medium">{t("privateTools")}</dt>
                        <dd className="wrap-anywhere">{profile.private_tools.join(", ") || t("none")}</dd>
                      </div>
                      <div>
                        <dt className="font-medium">{t("skills")}</dt>
                        <dd className="wrap-anywhere">{profile.skill_paths.join(", ") || t("none")}</dd>
                      </div>
                    </dl>
                  </CardContent>
                </Card>
              </li>
            ))}
          </ul>
        ))}
    </section>
  );
}
