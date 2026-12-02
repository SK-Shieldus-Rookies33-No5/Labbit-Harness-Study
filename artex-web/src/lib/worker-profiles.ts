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
] as const;
export type PromptLayerId = (typeof PROMPT_LAYER_IDS)[number];
export type PromptLayers = typeof LEGACY_FULL | PromptLayerId[];

export const SELECTION_KEYS = ["purpose", "deliverable", "prerequisites", "not_for"] as const;
export const SELECTION_MAX_LENGTH = 320;
export type Selection = { purpose: string; deliverable: string; prerequisites: string; not_for: string };

export type WorkerProfile = {
  id: string;
  allowed_tools: string[] | null;
  private_tools: string[];
  skill_paths: string[];
  prompt_layers: PromptLayers;
  selection: Selection | null;
  deletable: boolean;
  editable: boolean;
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
};

export type WorkerProfilePayload = {
  id: string;
  allowed_tools: string[] | null;
  private_tools: string[];
  skill_paths: string[];
  selection: Selection | null;
  prompt_layers?: PromptLayers;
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
  return {
    id: p.id,
    allowed_tools: p.allowed_tools,
    private_tools: p.private_tools,
    skill_paths: p.skill_paths,
    prompt_layers: promptLayers,
    selection,
    deletable: p.deletable,
    editable: p.editable,
  };
}

/** Parses `{ profiles: [...] }`; returns null if any profile is malformed. */
export function parseWorkerProfileList(body: unknown): WorkerProfile[] | null {
  const list = (body as { profiles?: unknown } | null)?.profiles;
  if (!Array.isArray(list)) return null;
  const profiles = list.map(parseWorkerProfile);
  return profiles.every((profile): profile is WorkerProfile => profile !== null) ? profiles : null;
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
