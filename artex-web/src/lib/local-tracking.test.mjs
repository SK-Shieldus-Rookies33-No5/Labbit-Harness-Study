import { currentTrackingStatus, mutateTrackingRecords, parseTrackingRecords, STORAGE_KEY } from "./local-tracking.ts";
import assert from "node:assert/strict";
import test from "node:test";

function storage() {
  const data = new Map();
  return {
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => data.set(key, value),
  };
}

const fields = { name: "Review notes", goal: "Organize the checklist", description: "Discuss with the team" };

test("profile changes and deletion preserve the task's original model preference and status history", () => {
  const store = storage();
  mutateTrackingRecords(store, {
    type: "saveProfile",
    fields: { name: "Planning", format: "ollama", model: "example-model", apiKey: "ignored" },
  });
  const initial = parseTrackingRecords(store.getItem(STORAGE_KEY));
  const profileId = initial.defaultProfileId;
  assert.ok(profileId);
  assert.deepEqual(initial.profiles, [{ id: profileId, name: "Planning", format: "ollama", model: "example-model" }]);

  mutateTrackingRecords(store, { type: "createTask", fields, profileId });
  const [created] = parseTrackingRecords(store.getItem(STORAGE_KEY)).tasks;
  assert.match(created.id, /^local-/);
  assert.equal(currentTrackingStatus(created).status, "open");
  mutateTrackingRecords(store, { type: "setStatus", id: created.id, status: "in_progress" });
  mutateTrackingRecords(store, { type: "setStatus", id: created.id, status: "in_progress" });
  mutateTrackingRecords(store, { type: "setStatus", id: created.id, status: "completed" });
  mutateTrackingRecords(store, {
    type: "editTask",
    id: created.id,
    fields: { ...fields, goal: "Finish the checklist" },
  });
  mutateTrackingRecords(store, {
    type: "saveProfile",
    id: profileId,
    fields: { name: "Planning", format: "ollama", model: "updated-model" },
  });
  mutateTrackingRecords(store, { type: "deleteProfile", id: profileId });

  const restored = parseTrackingRecords(store.getItem(STORAGE_KEY));
  assert.deepEqual(restored.profiles, []);
  assert.equal(restored.defaultProfileId, null);
  assert.deepEqual(restored.tasks[0].profile, initial.profiles[0]);
  assert.equal(restored.tasks[0].goal, "Finish the checklist");
  assert.deepEqual(
    restored.tasks[0].history.map((entry) => entry.status),
    ["open", "in_progress", "completed"],
  );
  assert.equal(currentTrackingStatus(restored.tasks[0]).status, "completed");

  mutateTrackingRecords(store, { type: "deleteTask", id: created.id });
  assert.deepEqual(parseTrackingRecords(store.getItem(STORAGE_KEY)).tasks, []);
});

test("invalid changes and an unwritable store do not change existing records", () => {
  const store = storage();
  const write = (command) => mutateTrackingRecords(store, command);
  write({ type: "createTask", fields, profileId: null });
  const before = store.getItem(STORAGE_KEY);
  const [task] = parseTrackingRecords(before).tasks;
  assert.equal(task.profile, null);
  assert.throws(() => write({ type: "createTask", fields: { ...fields, name: " " }, profileId: null }));
  assert.throws(() => write({ type: "createTask", fields, profileId: "missing" }));
  assert.throws(() => write({ type: "setStatus", id: task.id, status: "running" }));
  assert.throws(
    () =>
      mutateTrackingRecords(
        {
          getItem: store.getItem,
          setItem: () => {
            throw new Error("quota exceeded");
          },
        },
        { type: "setStatus", id: task.id, status: "in_progress" },
      ),
    /quota exceeded/,
  );
  assert.equal(store.getItem(STORAGE_KEY), before);
});

test("a corrupt document is surfaced and preserved", () => {
  const store = storage();
  store.setItem(STORAGE_KEY, '{"tasks":[]}');
  assert.throws(() => parseTrackingRecords(store.getItem(STORAGE_KEY)));
  assert.throws(() => mutateTrackingRecords(store, { type: "createTask", fields, profileId: null }));
  assert.equal(store.getItem(STORAGE_KEY), '{"tasks":[]}');
});
