import {
  buildWorkerProfilePayload,
  canonicalLayers,
  draftFromProfile,
  emptyDraft,
  LEGACY_FULL,
  PROMPT_LAYER_IDS,
  parseWorkerProfile,
  parseWorkerProfileList,
  promptLayersLocked,
} from "./worker-profiles.ts";
import assert from "node:assert/strict";
import test from "node:test";

const card = {
  purpose: "Prove one reflected XSS sink.",
  deliverable: "A verifier-recorded verdict.",
  prerequisites: "An observed request.",
  not_for: "Discovery.",
};
const profile = (overrides = {}) => ({
  id: "xss_proof",
  allowed_tools: ["http_request", "xss_probe_plan"],
  private_tools: [],
  skill_paths: ["xss-prove/SKILL.md"],
  prompt_layers: ["base", "web_common", "xss"],
  selection: card,
  deletable: false,
  editable: false,
  ...overrides,
});

test("seven canonical prompt layers with base first", () => {
  assert.deepEqual(PROMPT_LAYER_IDS, [
    "base",
    "web_common",
    "xss",
    "file_download",
    "sqli_core",
    "sqli_source_review",
    "sqli_live",
  ]);
  assert.deepEqual(canonicalLayers(["sqli_live", "xss"]), ["base", "xss", "sqli_live"]);
  assert.deepEqual(canonicalLayers(["unknown"]), ["base"]);
});

test("list parsing accepts legacy_full and layer lists, rejects malformed layers", () => {
  assert.deepEqual(parseWorkerProfile(profile())?.prompt_layers, ["base", "web_common", "xss"]);
  assert.equal(parseWorkerProfile(profile({ id: "general", prompt_layers: LEGACY_FULL }))?.prompt_layers, LEGACY_FULL);
  // Older servers without the key are treated as legacy_full.
  const { prompt_layers: _omit, ...legacy } = profile();
  assert.equal(parseWorkerProfile(legacy)?.prompt_layers, LEGACY_FULL);
  for (const bad of [[], ["web_common"], ["base", "base"], ["base", "nope"], "full", null, 3]) {
    assert.equal(parseWorkerProfile(profile({ prompt_layers: bad })), null, JSON.stringify(bad));
  }
  assert.equal(parseWorkerProfile(profile({ selection: { purpose: "x" } })), null);
  assert.equal(parseWorkerProfileList({ profiles: [profile(), { id: 1 }] }), null);
  assert.equal(parseWorkerProfileList({ profiles: [profile()] })?.length, 1);
  assert.equal(parseWorkerProfileList(null), null);
});

test("prompt layers are read-only for general and non-editable profiles", () => {
  assert.equal(promptLayersLocked("general"), true);
  assert.equal(promptLayersLocked("xss_proof", false), true);
  assert.equal(promptLayersLocked("custom_one", true), false);
});

test("selection card is allowed on a profile with public tools", () => {
  const draft = { ...draftFromProfile(parseWorkerProfile(profile({ id: "custom_xss", editable: true }))) };
  assert.equal(draft.unrestricted, false);
  assert.equal(draft.layerMode, "custom");
  const built = buildWorkerProfilePayload(draft);
  assert.equal(built.ok, true);
  assert.deepEqual(built.payload, {
    id: "custom_xss",
    allowed_tools: ["http_request", "xss_probe_plan"],
    private_tools: [],
    skill_paths: ["xss-prove/SKILL.md"],
    selection: card,
    prompt_layers: ["base", "web_common", "xss"],
  });
});

test("selection fields must be nonblank and at most 320 code points", () => {
  const base = { ...emptyDraft(), id: "p1" };
  assert.equal(buildWorkerProfilePayload({ ...base, selection: { ...card, not_for: "  " } }).error, "invalidSelection");
  assert.equal(
    buildWorkerProfilePayload({ ...base, selection: { ...card, purpose: "a".repeat(321) } }).error,
    "invalidSelection",
  );
  assert.equal(buildWorkerProfilePayload({ ...base, selection: { ...card, purpose: "a".repeat(320) } }).ok, true);
  // Astral characters count once, as in Python len().
  assert.equal(buildWorkerProfilePayload({ ...base, selection: { ...card, purpose: "😀".repeat(320) } }).ok, true);
  assert.equal(buildWorkerProfilePayload({ ...base, id: "bad id" }).error, "invalidId");
});

test("prompt_layers serialization for legacy, custom and locked drafts", () => {
  const base = { ...emptyDraft(), id: "p1" };
  assert.equal(buildWorkerProfilePayload(base).payload.prompt_layers, LEGACY_FULL);
  assert.deepEqual(
    buildWorkerProfilePayload({ ...base, layerMode: "custom", layers: ["sqli_core", "web_common"] }).payload
      .prompt_layers,
    ["base", "web_common", "sqli_core"],
  );
  assert.deepEqual(buildWorkerProfilePayload({ ...base, layerMode: "custom", layers: [] }).payload.prompt_layers, [
    "base",
  ]);
  assert.equal(
    buildWorkerProfilePayload({ ...base, layerMode: "custom", layers: ["base", "evil"] }).error,
    "invalidPromptLayers",
  );
  const general = buildWorkerProfilePayload({ ...base, id: "general", layerMode: "custom", layers: ["base", "xss"] });
  assert.equal(general.ok, true);
  assert.equal("prompt_layers" in general.payload, false);
  assert.equal(buildWorkerProfilePayload({ ...base, unrestricted: true }).payload.allowed_tools, null);
});
