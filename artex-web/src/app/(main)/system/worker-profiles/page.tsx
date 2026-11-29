"use client";

import { useEffect, useState } from "react";

import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

type Selection = { purpose: string; deliverable: string; prerequisites: string; not_for: string };
type Profile = {
  id: string;
  allowed_tools: string[] | null;
  private_tools: string[];
  skill_paths: string[];
  selection: Selection | null;
  deletable: boolean;
  editable: boolean;
};
type Draft = {
  id: string;
  unrestricted: boolean;
  tools: string;
  privateTools: string;
  skills: string;
  selection: Selection | null;
};
const emptyDraft = (): Draft => ({
  id: "",
  unrestricted: true,
  tools: "",
  privateTools: "",
  skills: "",
  selection: null,
});
const lines = (value: string) =>
  value
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter(Boolean);
const fromProfile = (p: Profile): Draft => ({
  id: p.id,
  unrestricted: p.allowed_tools === null,
  tools: (p.allowed_tools ?? []).join("\n"),
  privateTools: p.private_tools.join("\n"),
  skills: p.skill_paths.join("\n"),
  selection: p.selection,
});
function isProfile(value: unknown): value is Profile {
  if (!value || typeof value !== "object") return false;
  const p = value as Record<string, unknown>;
  const list = (x: unknown) => Array.isArray(x) && x.every((item) => typeof item === "string");
  return (
    typeof p.id === "string" &&
    typeof p.deletable === "boolean" &&
    typeof p.editable === "boolean" &&
    (p.allowed_tools === null || list(p.allowed_tools)) &&
    list(p.private_tools) &&
    list(p.skill_paths) &&
    (p.selection === null ||
      (typeof p.selection === "object" &&
        p.selection !== null &&
        ["purpose", "deliverable", "prerequisites", "not_for"].every(
          (key) => typeof (p.selection as Record<string, unknown>)[key] === "string",
        )))
  );
}

export default function WorkerProfilesPage() {
  const title = useTranslations("nav.item")("worker-profiles");
  const t = useTranslations("Aegis.workerProfiles");
  const [result, setResult] = useState<Profile[] | "loading" | "unavailable">("loading");
  const [refresh, setRefresh] = useState(0);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [creating, setCreating] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    void refresh;
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch("/api/harness/worker-profiles", {
          credentials: "omit",
          signal: controller.signal,
        });
        if (!response.ok) throw new Error("Profile list unavailable");
        const body = await response.json();
        if (!Array.isArray(body?.profiles) || !body.profiles.every(isProfile)) throw new Error("Invalid profile list");
        if (!controller.signal.aborted) setResult(body.profiles);
      } catch {
        if (!controller.signal.aborted) setResult("unavailable");
      }
    }
    void load();
    return () => controller.abort();
  }, [refresh]);

  function reload() {
    setResult("loading");
    setRefresh((previous) => previous + 1);
  }
  async function save() {
    if (!draft) return;
    setError("");
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(draft.id)) {
      setError(t("invalidId"));
      return;
    }
    const allowed = draft.unrestricted ? null : lines(draft.tools);
    if (
      draft.selection &&
      (allowed === null || allowed.length !== 0 || Object.values(draft.selection).some((value) => !value.trim()))
    ) {
      setError(t("invalidSelection"));
      return;
    }
    setBusy(true);
    try {
      const response = await fetch(
        `/api/harness/worker-profiles${creating ? "" : `/${encodeURIComponent(draft.id)}`}`,
        {
          method: creating ? "POST" : "PUT",
          credentials: "omit",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            id: draft.id,
            allowed_tools: allowed,
            private_tools: lines(draft.privateTools),
            skill_paths: lines(draft.skills),
            selection: draft.selection,
          }),
        },
      );
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        throw new Error(body?.error?.message || t("saveFailed"));
      }
      setDraft(null);
      reload();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : t("saveFailed"));
    } finally {
      setBusy(false);
    }
  }
  async function remove(profile: Profile) {
    if (!window.confirm(t("confirmDelete", { id: profile.id }))) return;
    setBusy(true);
    setError("");
    try {
      const response = await fetch(`/api/harness/worker-profiles/${encodeURIComponent(profile.id)}`, {
        method: "DELETE",
        credentials: "omit",
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        throw new Error(body?.error?.message || t("deleteFailed"));
      }
      if (draft?.id === profile.id) setDraft(null);
      reload();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : t("deleteFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="worker-profiles-title" className="mx-auto w-full max-w-5xl space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h1 id="worker-profiles-title" className="font-semibold text-2xl">
          {title}
        </h1>
        <div className="flex gap-2">
          <Button
            onClick={() => {
              setCreating(true);
              setDraft(emptyDraft());
              setError("");
            }}
            disabled={busy}
          >
            {t("add")}
          </Button>
          <Button variant="outline" disabled={result === "loading" || busy} onClick={reload}>
            {t("refresh")}
          </Button>
        </div>
      </header>
      <p className="text-muted-foreground text-sm">{t("description")}</p>
      {error && (
        <p role="alert" className="text-destructive text-sm">
          {error}
        </p>
      )}
      {draft && (
        <Card>
          <CardHeader>
            <CardTitle>{creating ? t("add") : t("editTitle", { id: draft.id })}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <label htmlFor="profile-id" className="block space-y-1 text-sm">
              <span>{t("profileId")}</span>
              <Input
                id="profile-id"
                value={draft.id}
                disabled={!creating || busy}
                maxLength={64}
                onChange={(e) => setDraft({ ...draft, id: e.target.value })}
              />
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={draft.unrestricted}
                disabled={busy || !!draft.selection}
                onChange={(e) => setDraft({ ...draft, unrestricted: e.target.checked })}
              />
              {t("unrestricted")}
            </label>
            <label htmlFor="profile-tools" className="block space-y-1 text-sm">
              <span>{t("tools")}</span>
              <Textarea
                id="profile-tools"
                value={draft.tools}
                disabled={busy || draft.unrestricted || !!draft.selection}
                onChange={(e) => setDraft({ ...draft, tools: e.target.value })}
                placeholder={t("onePerLine")}
              />
            </label>
            <label htmlFor="profile-private-tools" className="block space-y-1 text-sm">
              <span>{t("privateTools")}</span>
              <Textarea
                id="profile-private-tools"
                value={draft.privateTools}
                disabled={busy}
                onChange={(e) => setDraft({ ...draft, privateTools: e.target.value })}
                placeholder={t("onePerLine")}
              />
            </label>
            <label htmlFor="profile-skills" className="block space-y-1 text-sm">
              <span>{t("skills")}</span>
              <Textarea
                id="profile-skills"
                value={draft.skills}
                disabled={busy}
                onChange={(e) => setDraft({ ...draft, skills: e.target.value })}
                placeholder={t("onePerLine")}
              />
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={!!draft.selection}
                disabled={busy}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    unrestricted: e.target.checked ? false : draft.unrestricted,
                    tools: e.target.checked ? "" : draft.tools,
                    selection: e.target.checked
                      ? { purpose: "", deliverable: "", prerequisites: "", not_for: "" }
                      : null,
                  })
                }
              />
              {t("selectionCard")}
            </label>
            {draft.selection &&
              (["purpose", "deliverable", "prerequisites", "not_for"] as const).map((key) => (
                <label key={key} htmlFor={`profile-selection-${key}`} className="block space-y-1 text-sm">
                  <span>{t(key)}</span>
                  <Textarea
                    id={`profile-selection-${key}`}
                    value={draft.selection?.[key] ?? ""}
                    maxLength={320}
                    disabled={busy}
                    onChange={(e) =>
                      setDraft((current) =>
                        current?.selection
                          ? { ...current, selection: { ...current.selection, [key]: e.target.value } }
                          : current,
                      )
                    }
                  />
                </label>
              ))}
            <div className="flex gap-2">
              <Button disabled={busy} onClick={() => void save()}>
                {t("save")}
              </Button>
              <Button variant="outline" disabled={busy} onClick={() => setDraft(null)}>
                {t("cancel")}
              </Button>
            </div>
          </CardContent>
        </Card>
      )}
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
                  <CardContent className="space-y-4">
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
                      {profile.selection && (
                        <div>
                          <dt className="font-medium">{t("selectionCard")}</dt>
                          <dd className="space-y-1">
                            {(["purpose", "deliverable", "prerequisites", "not_for"] as const).map((key) => (
                              <p key={key} className="wrap-anywhere">
                                <strong>{t(key)}:</strong> {profile.selection?.[key]}
                              </p>
                            ))}
                          </dd>
                        </div>
                      )}
                    </dl>
                    <div className="flex gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy || !profile.editable}
                        onClick={() => {
                          setCreating(false);
                          setDraft(fromProfile(profile));
                          setError("");
                        }}
                      >
                        {t("edit")}
                      </Button>
                      <Button
                        variant="destructive"
                        size="sm"
                        disabled={busy || !profile.deletable}
                        onClick={() => void remove(profile)}
                      >
                        {t("delete")}
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              </li>
            ))}
          </ul>
        ))}
    </section>
  );
}
