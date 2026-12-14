import {
  buildWorkerProfilePayload,
  canonicalLayers,
  draftFromProfile,
  emptyDraft,
  groupProfiles,
  LEGACY_FULL,
  PROMPT_LAYER_IDS,
  parseWorkerProfile,
  parseWorkerProfileCatalog,
  parseWorkerProfileList,
  promptLayersLocked,
  sectionDomId,
  sectionKey,
} from "./worker-profiles.ts";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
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

// The backend is the source of truth: `base_harness/prompts.py` LAYER_ORDER and the shipped
// `profiles/workers/*.json`. A layer missing here makes the whole catalog unparseable (Iter81:
// pentest_oracle's `oracle_live` broke the Worker Profiles page and the job sheet's catalog).
const repoRoot = new URL("../../../", import.meta.url);

function backendLayerOrder() {
  const source = readFileSync(new URL("src/base_harness/prompts.py", repoRoot), "utf-8");
  const block = /^LAYER_ORDER: tuple\[str, \.\.\.\] = \(([\s\S]*?)^\)/m.exec(source);
  assert.ok(block, "LAYER_ORDER not found in prompts.py");
  return [...block[1].matchAll(/"([a-z_]+)"/g)].map((match) => match[1]);
}

test("canonical prompt layers match the backend LAYER_ORDER with base first", () => {
  assert.deepEqual(PROMPT_LAYER_IDS, backendLayerOrder());
  assert.deepEqual(PROMPT_LAYER_IDS, [
    "base",
    "web_common",
    "xss",
    "file_download",
    "sqli_core",
    "sqli_source_review",
    "sqli_live",
    "oracle_live",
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

const catalogBody = {
  groups: [
    { id: "late", title: "Late", description: "l", display_order: 5, suggested_tier: null, members: ["b"] },
    { id: "early", title: "Early", description: "e", display_order: 1, suggested_tier: "strong", members: ["a"] },
    { id: "empty", title: "Empty", description: "x", display_order: 3, suggested_tier: null, members: [] },
  ],
  profiles: [
    profile({ id: "b", group: "late" }),
    profile({ id: "custom" }),
    profile({ id: "a", group: "early" }),
    profile({ id: "stale", group: "removed_group" }),
  ],
};

test("catalog parses groups in display order and leaf group labels", () => {
  const catalog = parseWorkerProfileCatalog(catalogBody);
  assert.deepEqual(
    catalog.groups.map((g) => g.id),
    ["early", "empty", "late"],
  );
  assert.equal(catalog.groups[0].suggested_tier, "strong");
  assert.equal(catalog.profiles.find((p) => p.id === "a").group, "early");
  assert.equal(catalog.profiles.find((p) => p.id === "custom").group, null);
});

test("an older server without groups still parses", () => {
  const catalog = parseWorkerProfileCatalog({ profiles: [profile()] });
  assert.deepEqual(catalog.groups, []);
  assert.equal(catalog.profiles[0].group, null);
  assert.equal(parseWorkerProfileCatalog({ profiles: [profile()], groups: [{ id: "x" }] }), null);
  assert.equal(parseWorkerProfile(profile({ group: 5 })), null);
});

test("groupProfiles lists leaves under group headings with an ungrouped fallback last", () => {
  const catalog = parseWorkerProfileCatalog(catalogBody);
  const sections = groupProfiles(catalog.profiles, catalog.groups);
  assert.deepEqual(
    sections.map((s) => [s.group?.id ?? null, s.profiles.map((p) => p.id)]),
    [
      ["early", ["a"]],
      ["late", ["b"]],
      [null, ["custom", "stale"]],
    ],
  );
  assert.deepEqual(
    groupProfiles([profile({ id: "x", group: null })], []).map((s) => s.group),
    [null],
  );
});

test("payload sends group only when set or cleared", () => {
  const grouped = draftFromProfile(parseWorkerProfile(profile({ id: "c", group: "early" })));
  assert.equal(buildWorkerProfilePayload(grouped).payload.group, "early");
  assert.equal(buildWorkerProfilePayload({ ...grouped, group: "" }).payload.group, null);
  const plain = draftFromProfile(parseWorkerProfile(profile({ id: "c" })));
  assert.equal("group" in buildWorkerProfilePayload(plain).payload, false);
  assert.equal("group" in buildWorkerProfilePayload({ ...emptyDraft(), id: "n" }).payload, false);
});

test("section keys and DOM ids never collide with a group named like the fallback", () => {
  const groups = [{ id: "ungrouped" }, { id: "__ungrouped__" }, { id: "section-ungrouped" }];
  const keys = [...groups.map(sectionKey), sectionKey(null)];
  const ids = [...groups.map(sectionDomId), sectionDomId(null)];
  assert.equal(new Set(keys).size, keys.length);
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(sectionKey({ id: "ungrouped" }), "group:ungrouped");
  assert.equal(sectionDomId(null), "section-ungrouped");
});

test("every shipped worker profile parses as the server lists it", () => {
  const dir = new URL("profiles/workers/", repoRoot);
  const files = readdirSync(dir).filter((name) => name.endsWith(".json"));
  assert.ok(files.length > 0);
  for (const name of files) {
    const raw = JSON.parse(readFileSync(new URL(name, dir), "utf-8"));
    // The shape `list_worker_profiles` sends for a file (prompt_layers absent = legacy_full).
    const listed = {
      id: raw.id,
      group: raw.group ?? null,
      allowed_tools: raw.allowed_tools ?? null,
      private_tools: raw.private_tools ?? [],
      skill_paths: raw.skill_paths ?? [],
      prompt_layers: raw.prompt_layers ?? LEGACY_FULL,
      selection: raw.selection ?? null,
      deletable: false,
      editable: true,
    };
    assert.notEqual(parseWorkerProfile(listed), null, name);
  }
});

test("comparison-arm and recording-proxy flags default to false for older servers", () => {
  const parsed = parseWorkerProfile(profile());
  assert.equal(parsed?.comparison_arm, false);
  assert.equal(parsed?.requires_recording_proxy, false);
  const arm = parseWorkerProfile(profile({ id: "sandbox_only", comparison_arm: true, requires_recording_proxy: true }));
  assert.equal(arm?.comparison_arm, true);
  assert.equal(arm?.requires_recording_proxy, true);
  assert.equal(parseWorkerProfile(profile({ comparison_arm: "yes" })), null);
  assert.equal(parseWorkerProfile(profile({ requires_recording_proxy: 1 })), null);
});
