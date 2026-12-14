/**
 * Worker profile client contract for `/api/harness/worker-profiles`.
 *
 * Mirrors the backend rules in `base_harness/ui_jobs.py` (save_worker_profile) and
 * `base_harness/prompts.py` (normalize_prompt_layers) so the editor rejects the same
 * payloads before they reach the server.
 */

export const LEGACY_FULL = "legacy_full";
/** Canonical worker prompt layer order (backend `LAYER_ORDER`). `base` is mandatory. */
export const PROMPT_LAYER_IDS = [
  "base",
  "web_common",
  "xss",
  "file_download",
  "sqli_core",
  "sqli_source_review",
  "sqli_live",
  "oracle_live",
] as const;
export type PromptLayerId = (typeof PROMPT_LAYER_IDS)[number];
export type PromptLayers = typeof LEGACY_FULL | PromptLayerId[];

export const SELECTION_KEYS = ["purpose", "deliverable", "prerequisites", "not_for"] as const;
export const SELECTION_MAX_LENGTH = 320;
export type Selection = { purpose: string; deliverable: string; prerequisites: string; not_for: string };

/** Task-nature group from `profiles/groups/*.json` (backend `WorkerGroupDefinition`). */
export type WorkerGroup = {
  id: string;
  title: string;
  description: string;
  display_order: number;
  suggested_tier: string | null;
  members: string[];
};

export type WorkerProfile = {
  id: string;
  /** Task-nature group id; null for an ungrouped (custom) leaf or an older server. */
  group: string | null;
  allowed_tools: string[] | null;
  private_tools: string[];
  skill_paths: string[];
  prompt_layers: PromptLayers;
  selection: Selection | null;
  deletable: boolean;
  editable: boolean;
  /**
   * Opt-in comparison arm (backend `STANDALONE_PROFILE_IDS`, e.g. sandbox_only): left out of a
   * run that omits worker_profiles, and valid when selected alone. False on older servers.
   */
  comparison_arm: boolean;
  /**
   * Sandbox-first profile (backend `SANDBOX_PROXY_PROFILE_IDS`): its code_sandbox network needs
   * run-plan's recording proxy, which the jobs server never starts. False on older servers.
   */
  requires_recording_proxy: boolean;
};

export type LayerMode = "legacy_full" | "custom";
export type WorkerProfileDraft = {
  id: string;
  unrestricted: boolean;
  tools: string;
  privateTools: string;
  skills: string;
  selection: Selection | null;
  layerMode: LayerMode;
  layers: PromptLayerId[];
  /** Group id ("" = ungrouped). */
  group: string;
  /** Group the profile had when the draft was opened ("" for none or a new profile). */
  initialGroup: string;
};

export type WorkerProfilePayload = {
  id: string;
  allowed_tools: string[] | null;
  private_tools: string[];
  skill_paths: string[];
  selection: Selection | null;
  prompt_layers?: PromptLayers;
  /** Sent only when a group is set or cleared, so older servers keep accepting the payload. */
  group?: string | null;
};

export type DraftError = "invalidId" | "invalidSelection" | "invalidPromptLayers";

const PROFILE_ID = /^[A-Za-z0-9_-]{1,64}$/;
const isStringList = (x: unknown): x is string[] => Array.isArray(x) && x.every((item) => typeof item === "string");
const isLayerId = (x: unknown): x is PromptLayerId =>
  typeof x === "string" && (PROMPT_LAYER_IDS as readonly string[]).includes(x);

/** Orders known layers canonically, always including `base` (it cannot be deselected). */
export function canonicalLayers(layers: readonly string[]): PromptLayerId[] {
  return PROMPT_LAYER_IDS.filter((layer) => layer === "base" || layers.includes(layer));
}

/** Profiles whose prompt layers the UI must not change: `general` always uses the full prompt. */
export function promptLayersLocked(id: string, editable = true): boolean {
  return id === "general" || !editable;
}

function parsePromptLayers(value: unknown): PromptLayers | null {
  // Older servers omit the key; their profiles all use the full worker prompt.
  if (value === undefined || value === LEGACY_FULL) return LEGACY_FULL;
  if (!Array.isArray(value) || value.length === 0 || !value.every(isLayerId)) return null;
  if (new Set(value).size !== value.length || !value.includes("base")) return null;
  return canonicalLayers(value);
}

function parseSelection(value: unknown): Selection | null | undefined {
  if (value === null) return null;
  if (!value || typeof value !== "object") return undefined;
  const item = value as Record<string, unknown>;
  if (!SELECTION_KEYS.every((key) => typeof item[key] === "string")) return undefined;
  return {
    purpose: item.purpose as string,
    deliverable: item.deliverable as string,
    prerequisites: item.prerequisites as string,
    not_for: item.not_for as string,
  };
}

/** Validates one profile from the list response; returns null when the shape is wrong. */
export function parseWorkerProfile(value: unknown): WorkerProfile | null {
  if (!value || typeof value !== "object") return null;
  const p = value as Record<string, unknown>;
  if (
    typeof p.id !== "string" ||
    typeof p.deletable !== "boolean" ||
    typeof p.editable !== "boolean" ||
    !(p.allowed_tools === null || isStringList(p.allowed_tools)) ||
    !isStringList(p.private_tools) ||
    !isStringList(p.skill_paths)
  )
    return null;
  const selection = parseSelection(p.selection);
  const promptLayers = parsePromptLayers(p.prompt_layers);
  if (selection === undefined || promptLayers === null) return null;
  // Older servers omit the key; their profiles are all ungrouped.
  if (!(p.group === undefined || p.group === null || (typeof p.group === "string" && PROFILE_ID.test(p.group))))
    return null;
  // Older servers omit both flags.
  if (![p.comparison_arm, p.requires_recording_proxy].every((flag) => flag === undefined || typeof flag === "boolean"))
    return null;
  return {
    id: p.id,
    group: typeof p.group === "string" ? p.group : null,
    allowed_tools: p.allowed_tools,
    private_tools: p.private_tools,
    skill_paths: p.skill_paths,
    prompt_layers: promptLayers,
    selection,
    deletable: p.deletable,
    editable: p.editable,
    comparison_arm: p.comparison_arm === true,
    requires_recording_proxy: p.requires_recording_proxy === true,
  };
}

/** Parses `{ profiles: [...] }`; returns null if any profile is malformed. */
export function parseWorkerProfileList(body: unknown): WorkerProfile[] | null {
  const list = (body as { profiles?: unknown } | null)?.profiles;
  if (!Array.isArray(list)) return null;
  const profiles = list.map(parseWorkerProfile);
  return profiles.every((profile): profile is WorkerProfile => profile !== null) ? profiles : null;
}

function parseWorkerGroup(value: unknown): WorkerGroup | null {
  if (!value || typeof value !== "object") return null;
  const g = value as Record<string, unknown>;
  if (
    typeof g.id !== "string" ||
    !PROFILE_ID.test(g.id) ||
    typeof g.title !== "string" ||
    typeof g.description !== "string" ||
    typeof g.display_order !== "number" ||
    !Number.isInteger(g.display_order) ||
    !(g.suggested_tier === null || g.suggested_tier === undefined || typeof g.suggested_tier === "string") ||
    !(g.members === undefined || isStringList(g.members))
  )
    return null;
  return {
    id: g.id,
    title: g.title,
    description: g.description,
    display_order: g.display_order,
    suggested_tier: typeof g.suggested_tier === "string" ? g.suggested_tier : null,
    members: g.members ?? [],
  };
}

export type WorkerProfileCatalog = { profiles: WorkerProfile[]; groups: WorkerGroup[] };

/**
 * Parses `{ groups?: [...], profiles: [...] }`. Groups come back sorted by `display_order`;
 * an older server without `groups` yields an empty list. Returns null when anything is malformed.
 */
export function parseWorkerProfileCatalog(body: unknown): WorkerProfileCatalog | null {
  const profiles = parseWorkerProfileList(body);
  if (!profiles) return null;
  const raw = (body as { groups?: unknown }).groups;
  if (raw === undefined) return { profiles, groups: [] };
  if (!Array.isArray(raw)) return null;
  const groups = raw.map(parseWorkerGroup);
  if (!groups.every((group): group is WorkerGroup => group !== null)) return null;
  return { profiles, groups: sortGroups(groups) };
}

export function sortGroups(groups: readonly WorkerGroup[]): WorkerGroup[] {
  return [...groups].sort((a, b) => a.display_order - b.display_order || a.id.localeCompare(b.id));
}

export type ProfileSection<P extends Pick<WorkerProfile, "id" | "group">> = {
  /** null for the fallback section of ungrouped or unknown-group leaves. */
  group: WorkerGroup | null;
  profiles: P[];
};

/**
 * Leaves under their task-nature group headings (groups in display order, leaves by id), then
 * one fallback section for ungrouped/custom leaves and leaves naming a group the catalog lacks.
 * Groups without leaves are omitted.
 */
export function groupProfiles<P extends Pick<WorkerProfile, "id" | "group">>(
  profiles: readonly P[],
  groups: readonly WorkerGroup[],
): ProfileSection<P>[] {
  const byId = (a: P, b: P) => a.id.localeCompare(b.id);
  const known = new Set(groups.map((group) => group.id));
  const sections: ProfileSection<P>[] = sortGroups(groups)
    .map((group) => ({ group, profiles: profiles.filter((p) => p.group === group.id).sort(byId) }))
    .filter((section) => section.profiles.length > 0);
  const rest = profiles.filter((p) => !p.group || !known.has(p.group)).sort(byId);
  if (rest.length > 0) sections.push({ group: null, profiles: rest });
  return sections;
}

/**
 * React key / DOM id of a profile section. Group ids share the profile-id alphabet (no ":"),
 * so the "group:" / "section-group-" namespaces never meet the fallback section's values, even
 * for a user-added group named "ungrouped".
 */
export function sectionKey(group: Pick<WorkerGroup, "id"> | null): string {
  return group ? `group:${group.id}` : "__ungrouped__";
}

export function sectionDomId(group: Pick<WorkerGroup, "id"> | null): string {
  return group ? `section-group-${group.id}` : "section-ungrouped";
}

export const emptySelection = (): Selection => ({ purpose: "", deliverable: "", prerequisites: "", not_for: "" });

export const emptyDraft = (): WorkerProfileDraft => ({
  id: "",
  unrestricted: true,
  tools: "",
  privateTools: "",
  skills: "",
  selection: null,
  layerMode: "legacy_full",
  layers: ["base"],
  group: "",
  initialGroup: "",
});

export function draftFromProfile(p: WorkerProfile): WorkerProfileDraft {
  return {
    id: p.id,
    unrestricted: p.allowed_tools === null,
    tools: (p.allowed_tools ?? []).join("\n"),
    privateTools: p.private_tools.join("\n"),
    skills: p.skill_paths.join("\n"),
    selection: p.selection ? { ...p.selection } : null,
    layerMode: p.prompt_layers === LEGACY_FULL ? "legacy_full" : "custom",
    layers: p.prompt_layers === LEGACY_FULL ? ["base"] : canonicalLayers(p.prompt_layers),
    group: p.group ?? "",
    initialGroup: p.group ?? "",
  };
}

export const splitLines = (value: string) =>
  value
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter(Boolean);

/** Python `len()` counts code points; match it rather than UTF-16 units. */
const codePoints = (value: string) => Array.from(value).length;

export function selectionIsValid(selection: Selection): boolean {
  return SELECTION_KEYS.every((key) => {
    const value = selection[key];
    return typeof value === "string" && value.trim() !== "" && codePoints(value) <= SELECTION_MAX_LENGTH;
  });
}

/**
 * Validates a draft and builds the POST/PUT body. Selection cards are allowed on any
 * profile (including ones with public tools); `prompt_layers` is omitted for locked
 * profiles so the server keeps the stored value (always `legacy_full` for `general`).
 */
export function buildWorkerProfilePayload(
  draft: WorkerProfileDraft,
): { ok: true; payload: WorkerProfilePayload } | { ok: false; error: DraftError } {
  if (!PROFILE_ID.test(draft.id)) return { ok: false, error: "invalidId" };
  if (draft.selection && !selectionIsValid(draft.selection)) return { ok: false, error: "invalidSelection" };
  const payload: WorkerProfilePayload = {
    id: draft.id,
    allowed_tools: draft.unrestricted ? null : splitLines(draft.tools),
    private_tools: splitLines(draft.privateTools),
    skill_paths: splitLines(draft.skills),
    selection: draft.selection,
  };
  if (draft.group && !PROFILE_ID.test(draft.group)) return { ok: false, error: "invalidId" };
  if (draft.group || draft.initialGroup) payload.group = draft.group || null;
  if (!promptLayersLocked(draft.id)) {
    if (draft.layerMode === "legacy_full") {
      payload.prompt_layers = LEGACY_FULL;
    } else {
      if (draft.layers.some((layer) => !isLayerId(layer))) return { ok: false, error: "invalidPromptLayers" };
      payload.prompt_layers = canonicalLayers(draft.layers);
    }
  }
  return { ok: true, payload };
}
