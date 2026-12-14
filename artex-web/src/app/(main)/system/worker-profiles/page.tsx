"use client";

import { useEffect, useState } from "react";

import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  buildWorkerProfilePayload,
  canonicalLayers,
  draftFromProfile,
  emptyDraft,
  emptySelection,
  groupProfiles,
  LEGACY_FULL,
  PROMPT_LAYER_IDS,
  parseWorkerProfileCatalog,
  promptLayersLocked,
  SELECTION_KEYS,
  SELECTION_MAX_LENGTH,
  sectionDomId,
  sectionKey,
  type WorkerGroup,
  type WorkerProfile,
  type WorkerProfileCatalog,
  type WorkerProfileDraft,
} from "@/lib/worker-profiles";

type Profile = WorkerProfile;
type Draft = WorkerProfileDraft;

export default function WorkerProfilesPage() {
  const title = useTranslations("nav.item")("worker-profiles");
  const t = useTranslations("Aegis.workerProfiles");
  const [result, setResult] = useState<WorkerProfileCatalog | "loading" | "unavailable">("loading");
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
        const catalog = parseWorkerProfileCatalog(await response.json());
        if (!catalog) throw new Error("Invalid profile list");
        if (!controller.signal.aborted) setResult(catalog);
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
    const built = buildWorkerProfilePayload(draft);
    if (!built.ok) {
      setError(t(built.error));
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
          body: JSON.stringify(built.payload),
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

  function renderProfile(profile: Profile) {
    return (
      <li key={profile.id} className="min-w-0">
        <Card className="h-full">
          <CardHeader>
            <CardTitle className="wrap-anywhere">{profile.id}</CardTitle>
            {!profile.editable && <p className="text-muted-foreground text-xs">{t("readOnlyProfile")}</p>}
            {profile.comparison_arm && <p className="text-muted-foreground text-xs">{t("comparisonArm")}</p>}
            {profile.requires_recording_proxy && (
              <p className="text-muted-foreground text-xs">{t("requiresRecordingProxy")}</p>
            )}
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
              <div>
                <dt className="font-medium">{t("promptLayers")}</dt>
                <dd className="wrap-anywhere">
                  {profile.prompt_layers === LEGACY_FULL ? t("promptLayersLegacy") : profile.prompt_layers.join(", ")}
                  {promptLayersLocked(profile.id, profile.editable) && (
                    <span className="ml-2 text-muted-foreground text-xs">({t("readOnly")})</span>
                  )}
                </dd>
              </div>
              {profile.selection && (
                <div>
                  <dt className="font-medium">{t("selectionCard")}</dt>
                  <dd className="space-y-1">
                    {SELECTION_KEYS.map((key) => (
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
                  setDraft(draftFromProfile(profile));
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
    );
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
            <label htmlFor="profile-group" className="block space-y-1 text-sm">
              <span>{t("group")}</span>
              <select
                id="profile-group"
                className="h-9 w-full rounded-md border bg-transparent px-2 text-sm"
                value={draft.group}
                disabled={busy}
                onChange={(e) => setDraft({ ...draft, group: e.target.value })}
              >
                <option value="">{t("ungrouped")}</option>
                {groupOptions(typeof result === "string" ? [] : result.groups, draft.group).map((group) => (
                  <option key={group.id} value={group.id}>
                    {group.title} ({group.id})
                  </option>
                ))}
              </select>
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={draft.unrestricted}
                disabled={busy}
                onChange={(e) => setDraft({ ...draft, unrestricted: e.target.checked })}
              />
              {t("unrestricted")}
            </label>
            <label htmlFor="profile-tools" className="block space-y-1 text-sm">
              <span>{t("tools")}</span>
              <Textarea
                id="profile-tools"
                value={draft.tools}
                disabled={busy || draft.unrestricted}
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
                onChange={(e) => setDraft({ ...draft, selection: e.target.checked ? emptySelection() : null })}
              />
              {t("selectionCard")}
            </label>
            {draft.selection &&
              SELECTION_KEYS.map((key) => (
                <label key={key} htmlFor={`profile-selection-${key}`} className="block space-y-1 text-sm">
                  <span>{t(key)}</span>
                  <Textarea
                    id={`profile-selection-${key}`}
                    value={draft.selection?.[key] ?? ""}
                    maxLength={SELECTION_MAX_LENGTH}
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
            <PromptLayersEditor draft={draft} busy={busy} onChange={setDraft} />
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
      {typeof result !== "string" &&
        (result.profiles.length === 0 ? (
          <p role="status">{t("empty")}</p>
        ) : (
          groupProfiles(result.profiles, result.groups).map((section) => (
            <section
              key={sectionKey(section.group)}
              aria-labelledby={sectionDomId(section.group)}
              className="space-y-2"
            >
              <header className="space-y-1">
                <h2 id={sectionDomId(section.group)} className="font-semibold text-lg">
                  {section.group ? section.group.title : t("ungrouped")}
                  {section.group && <code className="ml-2 text-muted-foreground text-xs">{section.group.id}</code>}
                  {section.group?.suggested_tier && (
                    <span className="ml-2 rounded border px-1.5 py-0.5 font-normal text-muted-foreground text-xs">
                      {t("suggestedTier")}: {section.group.suggested_tier}
                    </span>
                  )}
                </h2>
                <p className="text-muted-foreground text-sm">
                  {section.group ? section.group.description : t("ungroupedDescription")}
                </p>
              </header>
              <ul className="grid gap-4 md:grid-cols-2">{section.profiles.map(renderProfile)}</ul>
            </section>
          ))
        ))}
    </section>
  );
}

function PromptLayersEditor({
  draft,
  busy,
  onChange,
}: {
  draft: Draft;
  busy: boolean;
  onChange: (draft: Draft) => void;
}) {
  const t = useTranslations("Aegis.workerProfiles");
  const locked = promptLayersLocked(draft.id);
  const custom = !locked && draft.layerMode === "custom";
  return (
    <fieldset className="space-y-2 text-sm">
      <legend className="font-medium">{t("promptLayers")}</legend>
      {locked ? (
        <p className="text-muted-foreground">
          {t("promptLayersLegacy")} — {t("promptLayersGeneralLocked")}
        </p>
      ) : (
        <>
          <div className="flex flex-wrap gap-4">
            <label className="flex items-center gap-2">
              <input
                type="radio"
                name="profile-layer-mode"
                value="legacy_full"
                checked={draft.layerMode === "legacy_full"}
                disabled={busy}
                onChange={() => onChange({ ...draft, layerMode: "legacy_full" })}
              />
              {t("promptLayersLegacy")}
            </label>
            <label className="flex items-center gap-2">
              <input
                type="radio"
                name="profile-layer-mode"
                value="custom"
                checked={draft.layerMode === "custom"}
                disabled={busy}
                onChange={() => onChange({ ...draft, layerMode: "custom", layers: canonicalLayers(draft.layers) })}
              />
              {t("promptLayersCustom")}
            </label>
          </div>
          {custom && (
            <div className="grid gap-1 sm:grid-cols-2">
              {PROMPT_LAYER_IDS.map((layer) => (
                <label key={layer} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={layer === "base" || draft.layers.includes(layer)}
                    disabled={busy || layer === "base"}
                    onChange={(e) =>
                      onChange({
                        ...draft,
                        layers: canonicalLayers(
                          e.target.checked ? [...draft.layers, layer] : draft.layers.filter((item) => item !== layer),
                        ),
                      })
                    }
                  />
                  <code>{layer}</code>
                  {layer === "base" && (
                    <span className="text-muted-foreground text-xs">({t("promptLayerBaseRequired")})</span>
                  )}
                </label>
              ))}
            </div>
          )}
        </>
      )}
    </fieldset>
  );
}

/** Catalog groups for the editor, keeping a stored group the catalog no longer lists. */
function groupOptions(groups: readonly WorkerGroup[], current: string): Pick<WorkerGroup, "id" | "title">[] {
  if (!current || groups.some((group) => group.id === current)) return [...groups];
  return [...groups, { id: current, title: current }];
}
